package chattools

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DefaultFileTimeout   = 10 * time.Second
	MaxReadBytes         = 64 * 1024
	MaxReadScanBytes     = 4 * 1024 * 1024
	MaxReadLines         = 2000
	MaxWriteBytes        = 256 * 1024
	MaxListEntries       = 200
	MaxListScan          = 4000
	MaxSearchMatches     = 50
	MaxSearchQueryBytes  = 256
	MaxSearchDepth       = 16
	MaxSearchFiles       = 1000
	MaxSearchFileBytes   = 512 * 1024
	MaxSearchTotalBytes  = 8 * 1024 * 1024
	MaxSearchResultBytes = 64 * 1024

	tempFilePrefix = ".hs-tmp-"
)

// WriteMode selects how WriteFile updates the target file.
type WriteMode string

const (
	WriteModeOverwrite WriteMode = "overwrite"
	WriteModeAppend    WriteMode = "append"
)

// ReadFileRequest describes one read_file call.
type ReadFileRequest struct {
	Path       string
	OffsetLine int // 1-based; 0 or 1 starts at the first line
	MaxLines   int // 0 uses MaxReadLines
}

// ReadFileResult is the bounded output of ReadFile.
type ReadFileResult struct {
	Path      string
	Content   string
	StartLine int
	EndLine   int
	LinesRead int
	BytesRead int
	Truncated bool
}

// ListDirRequest describes one list_dir call.
type ListDirRequest struct {
	Path       string // empty or "." lists workspace root
	MaxEntries int    // 0 uses MaxListEntries (200)
}

// DirEntry is one entry returned by ListDir.
type DirEntry struct {
	Name string
	Kind string // "file", "dir", or "other"
	Size int64
}

// ListDirResult is the bounded output of ListDir.
type ListDirResult struct {
	Path         string
	Entries      []DirEntry
	Truncated    bool
	TotalScanned int
}

// SearchFilesRequest describes one search_files call.
type SearchFilesRequest struct {
	Query      string
	Path       string // empty or "." searches workspace root
	MaxMatches int    // 0 uses MaxSearchMatches (50)
}

// SearchMatch is one literal match returned by SearchFiles.
type SearchMatch struct {
	Path string
	Line int
	Text string
}

// SearchFilesResult is the bounded output of SearchFiles.
type SearchFilesResult struct {
	Path         string
	Matches      []SearchMatch
	FilesScanned int
	Truncated    bool
}

// WriteFileRequest describes one write_file call.
type WriteFileRequest struct {
	Path    string
	Content string
	Mode    WriteMode
}

// WriteFileResult is the result of WriteFile.
type WriteFileResult struct {
	Path         string
	Mode         WriteMode
	BytesWritten int
	TotalBytes   int
	ArgHash      string
}

// testWriteChunkHook is used exclusively by unit tests in this package to
// deterministically simulate interrupted writes and ENOSPC disk-full failures.
var testWriteChunkHook func(written int, chunk []byte) error

// testBeforeRenameHook is used exclusively by unit tests in this package to
// deterministically simulate a symlink swap between write and rename.
var testBeforeRenameHook func(relPath string)

func withFileTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= DefaultFileTimeout {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, DefaultFileTimeout)
}

// ReadFile reads UTF-8 text from a regular file inside ws through os.Root.
func ReadFile(ctx context.Context, ws *Workspace, req ReadFileRequest) (ReadFileResult, error) {
	if err := ws.checkOpen(); err != nil {
		return ReadFileResult{}, err
	}
	ctx, cancel := withFileTimeout(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return ReadFileResult{}, refuse(CodeTimeout, "operation timed out or was canceled")
	}

	canonPath, err := ValidateRelPath(req.Path, false)
	if err != nil {
		return ReadFileResult{}, err
	}
	offsetLine := req.OffsetLine
	if offsetLine < 0 {
		return ReadFileResult{}, refuse(CodeInvalidArgument, "offset_line cannot be negative")
	}
	if offsetLine == 0 {
		offsetLine = 1
	}
	maxLines := req.MaxLines
	if maxLines < 0 {
		return ReadFileResult{}, refuse(CodeInvalidArgument, "max_lines cannot be negative")
	}
	if maxLines == 0 || maxLines > MaxReadLines {
		maxLines = MaxReadLines
	}

	f, _, err := openRegularNoFollow(ws.root, canonPath)
	if err != nil {
		return ReadFileResult{}, err
	}
	defer f.Close()

	// Read a bounded slice up to MaxReadScanBytes (+1 to detect truncation).
	limit := int64(MaxReadBytes + 1)
	if offsetLine > 1 {
		limit = int64(MaxReadScanBytes + 1)
	}
	raw, err := readBoundedCtx(ctx, f, limit)
	if err != nil {
		return ReadFileResult{}, err
	}
	hitReadLimit := int64(len(raw)) > limit-1
	if hitReadLimit {
		raw = raw[:limit-1]
	}

	// Binary check on up to the first 8 KiB (and any data we will return).
	sampleLen := len(raw)
	if sampleLen > 8192 {
		sampleLen = 8192
	}
	if isBinarySample(raw[:sampleLen], hitReadLimit || sampleLen < len(raw)) {
		return ReadFileResult{}, refuse(CodeBinaryFile, "binary files cannot be read as text")
	}

	// Trim trailing partial UTF-8 rune if we hit a byte cap.
	if hitReadLimit {
		raw = trimTrailingIncompleteUTF8(raw)
	}
	if !utf8.Valid(raw) {
		return ReadFileResult{}, refuse(CodeBinaryFile, "file is not valid UTF-8 text")
	}

	if len(raw) == 0 {
		return ReadFileResult{
			Path:      canonPath,
			Content:   "",
			StartLine: offsetLine,
			EndLine:   offsetLine - 1,
			LinesRead: 0,
			BytesRead: 0,
			Truncated: false,
		}, nil
	}

	// Slice lines starting at offsetLine, enforcing both maxLines and MaxReadBytes.
	var out bytes.Buffer
	lineNum := 1
	linesRead := 0
	endLine := offsetLine - 1
	truncated := false
	pos := 0
	for pos < len(raw) {
		if err := ctx.Err(); err != nil {
			return ReadFileResult{}, refuse(CodeTimeout, "operation timed out or was canceled")
		}
		nl := bytes.IndexByte(raw[pos:], '\n')
		var seg []byte
		if nl >= 0 {
			seg = raw[pos : pos+nl+1]
			pos += nl + 1
		} else {
			seg = raw[pos:]
			pos = len(raw)
		}
		if lineNum < offsetLine {
			lineNum++
			continue
		}
		if linesRead >= maxLines {
			truncated = true
			break
		}
		if out.Len()+len(seg) > MaxReadBytes {
			rem := MaxReadBytes - out.Len()
			if rem > 0 {
				part := trimTrailingIncompleteUTF8(seg[:rem])
				if len(part) > 0 {
					out.Write(part)
					linesRead++
					endLine = lineNum
				}
			}
			truncated = true
			break
		}
		out.Write(seg)
		linesRead++
		endLine = lineNum
		lineNum++
	}
	if hitReadLimit && pos >= len(raw) {
		truncated = true
	}

	return ReadFileResult{
		Path:      canonPath,
		Content:   out.String(),
		StartLine: offsetLine,
		EndLine:   endLine,
		LinesRead: linesRead,
		BytesRead: out.Len(),
		Truncated: truncated,
	}, nil
}

// ListDir lists entries in a directory inside ws through os.Root.
func ListDir(ctx context.Context, ws *Workspace, req ListDirRequest) (ListDirResult, error) {
	if err := ws.checkOpen(); err != nil {
		return ListDirResult{}, err
	}
	ctx, cancel := withFileTimeout(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return ListDirResult{}, refuse(CodeTimeout, "operation timed out or was canceled")
	}

	canonPath, err := ValidateRelPath(req.Path, true)
	if err != nil {
		return ListDirResult{}, err
	}
	maxEntries := req.MaxEntries
	if maxEntries < 0 {
		return ListDirResult{}, refuse(CodeInvalidArgument, "max_entries cannot be negative")
	}
	if maxEntries == 0 || maxEntries > MaxListEntries {
		maxEntries = MaxListEntries
	}

	f, _, err := openDirNoFollow(ws.root, canonPath)
	if err != nil {
		return ListDirResult{}, err
	}
	defer f.Close()

	var entries []DirEntry
	totalScanned := 0
	truncated := false
	for {
		if err := ctx.Err(); err != nil {
			return ListDirResult{}, refuse(CodeTimeout, "operation timed out or was canceled")
		}
		batch, rerr := f.ReadDir(256)
		for _, de := range batch {
			name := de.Name()
			if strings.HasPrefix(name, tempFilePrefix) || isForbiddenVCSName(name) {
				continue
			}
			totalScanned++
			if totalScanned > MaxListScan {
				truncated = true
				break
			}
			kind := "other"
			mode := de.Type()
			var size int64
			if mode&os.ModeSymlink != 0 {
				kind = "other"
			} else if mode.IsDir() {
				kind = "dir"
			} else if mode.IsRegular() {
				kind = "file"
				if info, ierr := de.Info(); ierr == nil {
					size = info.Size()
				}
			}
			entries = append(entries, DirEntry{
				Name: name,
				Kind: kind,
				Size: size,
			})
		}
		if truncated {
			break
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return ListDirResult{}, refuse(CodeWorkspaceError, "failed to read directory entries")
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name < entries[j].Name
	})
	if len(entries) > maxEntries {
		entries = entries[:maxEntries]
		truncated = true
	}

	return ListDirResult{
		Path:         canonPath,
		Entries:      entries,
		Truncated:    truncated,
		TotalScanned: totalScanned,
	}, nil
}

// SearchFiles performs a bounded literal substring search inside ws through os.Root.
func SearchFiles(ctx context.Context, ws *Workspace, req SearchFilesRequest) (SearchFilesResult, error) {
	if err := ws.checkOpen(); err != nil {
		return SearchFilesResult{}, err
	}
	ctx, cancel := withFileTimeout(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return SearchFilesResult{}, refuse(CodeTimeout, "operation timed out or was canceled")
	}

	if req.Query == "" {
		return SearchFilesResult{}, refuse(CodeInvalidArgument, "search query is required")
	}
	if len(req.Query) > MaxSearchQueryBytes {
		return SearchFilesResult{}, refuse(CodeInvalidArgument, "search query exceeds maximum length")
	}
	if !utf8.ValidString(req.Query) || strings.ContainsRune(req.Query, 0) {
		return SearchFilesResult{}, refuse(CodeInvalidArgument, "search query must be valid UTF-8 without NUL bytes")
	}

	canonPath, err := ValidateRelPath(req.Path, true)
	if err != nil {
		return SearchFilesResult{}, err
	}
	maxMatches := req.MaxMatches
	if maxMatches < 0 {
		return SearchFilesResult{}, refuse(CodeInvalidArgument, "max_matches cannot be negative")
	}
	if maxMatches == 0 || maxMatches > MaxSearchMatches {
		maxMatches = MaxSearchMatches
	}

	type walkItem struct {
		rel   string
		depth int
	}

	var queue []walkItem
	// Determine whether canonPath is a directory or a single regular file.
	if canonPath == "." {
		queue = append(queue, walkItem{rel: ".", depth: 0})
	} else {
		if err := ensureNoSymlinkParents(ws.root, canonPath); err != nil {
			return SearchFilesResult{}, err
		}
		info, err := ws.root.Lstat(canonPath)
		if err != nil {
			return SearchFilesResult{}, mapOpenErr(err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return SearchFilesResult{}, refuse(CodeSymlinkForbidden, "symbolic links are forbidden")
		}
		if info.IsDir() {
			queue = append(queue, walkItem{rel: canonPath, depth: 0})
		} else if info.Mode().IsRegular() {
			// Single-file search.
			res := SearchFilesResult{Path: canonPath}
			var totalBytes, resultBytes int
			truncated := false
			if err := searchOneFile(ctx, ws.root, canonPath, req.Query, maxMatches, &res, &totalBytes, &resultBytes, &truncated); err != nil {
				return SearchFilesResult{}, err
			}
			res.Truncated = truncated
			return res, nil
		} else {
			return SearchFilesResult{}, refuse(CodeSpecialFile, "special files are forbidden")
		}
	}

	res := SearchFilesResult{Path: canonPath}
	totalBytes := 0
	resultBytes := 0
	truncated := false

	for len(queue) > 0 && !truncated {
		if err := ctx.Err(); err != nil {
			return SearchFilesResult{}, refuse(CodeTimeout, "operation timed out or was canceled")
		}
		item := queue[0]
		queue = queue[1:]

		df, _, err := openDirNoFollow(ws.root, item.rel)
		if err != nil {
			// Skip unreadable or racing subdirectories; only error on the root target.
			if item.rel == canonPath {
				return SearchFilesResult{}, err
			}
			continue
		}
		var names []os.DirEntry
		for {
			batch, rerr := df.ReadDir(256)
			names = append(names, batch...)
			if len(names) >= MaxListScan {
				truncated = true
				break
			}
			if errors.Is(rerr, io.EOF) || rerr != nil {
				break
			}
		}
		_ = df.Close()

		sort.Slice(names, func(i, j int) bool {
			return names[i].Name() < names[j].Name()
		})

		for _, de := range names {
			if err := ctx.Err(); err != nil {
				return SearchFilesResult{}, refuse(CodeTimeout, "operation timed out or was canceled")
			}
			name := de.Name()
			if strings.HasPrefix(name, tempFilePrefix) || isForbiddenVCSName(name) {
				continue
			}
			if err := validateSegment(name); err != nil {
				continue
			}
			childRel := name
			if item.rel != "." {
				childRel = item.rel + "/" + name
			}
			mode := de.Type()
			if mode&os.ModeSymlink != 0 {
				continue
			}
			if mode.IsDir() {
				if item.depth+1 <= MaxSearchDepth {
					queue = append(queue, walkItem{rel: childRel, depth: item.depth + 1})
				} else {
					truncated = true
				}
				continue
			}
			if !mode.IsRegular() {
				// Skip FIFOs, sockets, devices without opening them.
				continue
			}
			if res.FilesScanned >= MaxSearchFiles {
				truncated = true
				break
			}
			if err := searchOneFile(ctx, ws.root, childRel, req.Query, maxMatches, &res, &totalBytes, &resultBytes, &truncated); err != nil {
				if IsCode(err, CodeTimeout) {
					return SearchFilesResult{}, err
				}
				// Skip symlinks/hardlinks/binary/special files encountered mid-walk.
				continue
			}
			if truncated {
				break
			}
		}
	}

	res.Truncated = truncated
	return res, nil
}

func searchOneFile(
	ctx context.Context,
	root *os.Root,
	rel string,
	query string,
	maxMatches int,
	res *SearchFilesResult,
	totalBytes *int,
	resultBytes *int,
	truncated *bool,
) error {
	f, _, err := openRegularNoFollow(root, rel)
	if err != nil {
		return err
	}
	defer f.Close()

	res.FilesScanned++
	remTotal := MaxSearchTotalBytes - *totalBytes
	if remTotal <= 0 {
		*truncated = true
		return nil
	}
	limit := int64(MaxSearchFileBytes)
	if int64(remTotal) < limit {
		limit = int64(remTotal)
	}
	data, err := readBoundedCtx(ctx, f, limit)
	if err != nil {
		return err
	}
	*totalBytes += len(data)
	if len(data) == 0 {
		return nil
	}
	sampleLen := len(data)
	if sampleLen > 8192 {
		sampleLen = 8192
	}
	if isBinarySample(data[:sampleLen], true) {
		return nil
	}

	qBytes := []byte(query)
	lineNum := 1
	pos := 0
	for pos < len(data) {
		nl := bytes.IndexByte(data[pos:], '\n')
		var line []byte
		if nl >= 0 {
			line = data[pos : pos+nl]
			pos += nl + 1
		} else {
			line = data[pos:]
			pos = len(data)
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if bytes.Contains(line, qBytes) {
			if len(res.Matches) >= maxMatches {
				*truncated = true
				return nil
			}
			snippet := string(line)
			if len(snippet) > 400 {
				snippet = string(trimTrailingIncompleteUTF8([]byte(snippet[:400])))
			}
			entryCost := len(rel) + len(snippet) + 16
			if *resultBytes+entryCost > MaxSearchResultBytes {
				*truncated = true
				return nil
			}
			*resultBytes += entryCost
			res.Matches = append(res.Matches, SearchMatch{
				Path: rel,
				Line: lineNum,
				Text: snippet,
			})
		}
		lineNum++
	}
	return nil
}

// WriteFile atomically writes or appends UTF-8 text inside ws through os.Root.
// Callers MUST supply an Authorization obtained from AuthorizeWriteFile for
// this exact workspace and request.
func WriteFile(ctx context.Context, ws *Workspace, req WriteFileRequest, auth Authorization) (WriteFileResult, error) {
	if err := ws.checkOpen(); err != nil {
		return WriteFileResult{}, err
	}
	wantDigest, err := canonicalWriteFileDigest(ws.BotID(), req)
	if err != nil {
		// Still refuse unauthorized if auth itself is missing, or return validation error.
		if !auth.Valid() {
			return WriteFileResult{}, refuse(CodeUnauthorized, "missing tool authorization")
		}
		return WriteFileResult{}, err
	}
	if err := auth.verify(toolWriteFile, ws.BotID(), wantDigest); err != nil {
		return WriteFileResult{}, err
	}

	ctx, cancel := withFileTimeout(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return WriteFileResult{}, refuse(CodeTimeout, "operation timed out or was canceled")
	}

	canonPath, err := ValidateRelPath(req.Path, false)
	if err != nil {
		return WriteFileResult{}, err
	}

	// Ensure parent directories exist safely through os.Root without following symlinks.
	dirRel := path.Dir(canonPath)
	if dirRel != "." {
		if err := ensureParentDirs(ws.root, dirRel); err != nil {
			return WriteFileResult{}, err
		}
	}

	// Validate existing target (if any): no symlinks, dirs, special files, or hard links.
	if err := checkExistingTargetBeforeWrite(ws.root, canonPath); err != nil {
		return WriteFileResult{}, err
	}

	// Build final payload; for append, read existing content atomically and enforce total cap.
	var payload []byte
	if req.Mode == WriteModeAppend {
		f, _, oerr := openRegularNoFollow(ws.root, canonPath)
		if oerr != nil {
			if !IsCode(oerr, CodeNotFound) {
				return WriteFileResult{}, oerr
			}
			payload = []byte(req.Content)
		} else {
			existing, rerr := readBoundedCtx(ctx, f, MaxWriteBytes+1)
			_ = f.Close()
			if rerr != nil {
				return WriteFileResult{}, rerr
			}
			if len(existing)+len(req.Content) > MaxWriteBytes {
				return WriteFileResult{}, refuse(CodeSizeExceeded, "appended file would exceed maximum size")
			}
			payload = make([]byte, 0, len(existing)+len(req.Content))
			payload = append(payload, existing...)
			payload = append(payload, req.Content...)
		}
	} else {
		payload = []byte(req.Content)
	}

	// Atomic write: write full payload to a same-directory temp file, fsync,
	// close, re-verify target, and rename into place.
	tmpRel, err := makeTempRelPath(dirRel)
	if err != nil {
		return WriteFileResult{}, refuse(CodeWorkspaceError, "cannot allocate temporary file name")
	}

	tf, err := openTempForWrite(ws.root, tmpRel)
	if err != nil {
		return WriteFileResult{}, err
	}
	cleanupTmp := func() {
		_ = ws.root.Remove(tmpRel)
	}

	if err := writeAllCtx(ctx, tf, payload); err != nil {
		_ = tf.Close()
		cleanupTmp()
		return WriteFileResult{}, err
	}
	if err := tf.Sync(); err != nil {
		_ = tf.Close()
		cleanupTmp()
		if isDiskFullErr(err) {
			return WriteFileResult{}, refuse(CodeDiskFull, "insufficient disk space while syncing file")
		}
		return WriteFileResult{}, refuse(CodeWorkspaceError, "failed to sync written file")
	}
	if err := tf.Close(); err != nil {
		cleanupTmp()
		if isDiskFullErr(err) {
			return WriteFileResult{}, refuse(CodeDiskFull, "insufficient disk space while closing file")
		}
		return WriteFileResult{}, refuse(CodeWorkspaceError, "failed to close written file")
	}

	if testBeforeRenameHook != nil {
		testBeforeRenameHook(canonPath)
	}

	// Re-check destination right before rename to defend against mid-write symlink swaps.
	if err := ensureNoSymlinkParents(ws.root, canonPath); err != nil {
		cleanupTmp()
		return WriteFileResult{}, err
	}
	if err := checkExistingTargetBeforeWrite(ws.root, canonPath); err != nil {
		cleanupTmp()
		return WriteFileResult{}, err
	}

	if err := ws.root.Rename(tmpRel, canonPath); err != nil {
		cleanupTmp()
		if isDiskFullErr(err) {
			return WriteFileResult{}, refuse(CodeDiskFull, "insufficient disk space during atomic rename")
		}
		return WriteFileResult{}, mapOpenErr(err)
	}

	return WriteFileResult{
		Path:         canonPath,
		Mode:         req.Mode,
		BytesWritten: len(req.Content),
		TotalBytes:   len(payload),
		ArgHash:      auth.Digest(),
	}, nil
}

func ensureParentDirs(root *os.Root, dirRel string) error {
	parts := strings.Split(dirRel, "/")
	for i := 1; i <= len(parts); i++ {
		prefix := strings.Join(parts[:i], "/")
		info, err := root.Lstat(prefix)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return refuse(CodeSymlinkForbidden, "symbolic links are forbidden inside the workspace")
			}
			if !info.IsDir() {
				return refuse(CodeNotDirectory, "parent path component is not a directory")
			}
			continue
		}
		if !os.IsNotExist(err) {
			return mapPathErr(err)
		}
		if err := root.Mkdir(prefix, 0o700); err != nil {
			if os.IsExist(err) {
				// Re-check race.
				i--
				continue
			}
			return mapOpenErr(err)
		}
	}
	return nil
}

func makeTempRelPath(dirRel string) (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	name := tempFilePrefix + hex.EncodeToString(buf[:])
	if dirRel == "." || dirRel == "" {
		return name, nil
	}
	return dirRel + "/" + name, nil
}

func readBoundedCtx(ctx context.Context, r io.Reader, maxBytes int64) ([]byte, error) {
	var buf bytes.Buffer
	chunk := make([]byte, 8192)
	var total int64
	for total < maxBytes {
		if err := ctx.Err(); err != nil {
			return nil, refuse(CodeTimeout, "operation timed out or was canceled")
		}
		toRead := int64(len(chunk))
		if maxBytes-total < toRead {
			toRead = maxBytes - total
		}
		n, err := r.Read(chunk[:toRead])
		if n > 0 {
			buf.Write(chunk[:n])
			total += int64(n)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, mapOpenErr(err)
		}
	}
	return buf.Bytes(), nil
}

func writeAllCtx(ctx context.Context, w io.Writer, data []byte) error {
	const chunkSize = 8192
	written := 0
	for written < len(data) {
		if err := ctx.Err(); err != nil {
			return refuse(CodeTimeout, "operation timed out or was canceled")
		}
		end := written + chunkSize
		if end > len(data) {
			end = len(data)
		}
		chunk := data[written:end]
		if testWriteChunkHook != nil {
			if err := testWriteChunkHook(written, chunk); err != nil {
				if isDiskFullErr(err) {
					return refuse(CodeDiskFull, "insufficient disk space while writing file")
				}
				return refuse(CodeWorkspaceError, "write interrupted before completion")
			}
		}
		n, err := w.Write(chunk)
		written += n
		if err != nil {
			if isDiskFullErr(err) {
				return refuse(CodeDiskFull, "insufficient disk space while writing file")
			}
			return refuse(CodeWorkspaceError, "failed while writing file")
		}
		if n != len(chunk) {
			return refuse(CodeWorkspaceError, "short write while writing file")
		}
	}
	return nil
}

func isBinarySample(b []byte, mayBeTruncated bool) bool {
	if len(b) == 0 {
		return false
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return true
	}
	check := b
	if mayBeTruncated {
		check = trimTrailingIncompleteUTF8(b)
	}
	return !utf8.Valid(check)
}

func trimTrailingIncompleteUTF8(b []byte) []byte {
	// At most 3 trailing bytes can be the start of an incomplete UTF-8 sequence.
	n := len(b)
	for cut := 0; cut < 4 && cut < n; cut++ {
		if utf8.Valid(b[:n-cut]) {
			return b[:n-cut]
		}
	}
	return b
}
