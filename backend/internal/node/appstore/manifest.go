// Package appstore holds the Gate 9 app manifest format: parsing, validation
// and the no-weights check (D135). Nothing here approves anything: a
// manifest is only a description, and every restriction it names is a refusal
// until a signed action lifts it.
package appstore

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
)

// FormatVersion is the only manifest format this node understands.
const FormatVersion = 1

// App kinds.
const (
	KindUIPanel              = "ui-panel"
	KindService              = "service"
	KindModelSource          = "model-source"
	KindAgentAdapter         = "agent-adapter"
	KindRecommendationSource = "recommendation-source"
)

// Prices.
const (
	PriceFree = "free"
	PricePaid = "paid"
)

// Limits.
const (
	MinAppIDLen = 3
	MaxAppIDLen = 64

	// MaxFileBytes is the largest file a reviewer will look at. Anything
	// bigger is refused as unreviewed rather than trusted.
	MaxFileBytes = int64(256) << 20
	// BinWeightBytes is the size above which a .bin file is treated as a
	// weight file rather than data.
	BinWeightBytes = int64(64) << 20

	// MaxSafetensorsHeader bounds the header length a safetensors file may
	// claim before the check gives up on it.
	MaxSafetensorsHeader = int64(1) << 24

	// peekBytes is how many leading bytes of a file the check looks at. It
	// must cover the longest marker the check knows (8 length bytes plus the
	// opening brace of a safetensors header).
	peekBytes = 16

	sha256Len = 64
)

// Kinds is the fixed set of app kinds.
var Kinds = []string{
	KindUIPanel,
	KindService,
	KindModelSource,
	KindAgentAdapter,
	KindRecommendationSource,
}

// Prices is the fixed set of prices.
var Prices = []string{PriceFree, PricePaid}

// Permissions is the fixed set of permission names an app may ask for. Any
// other name is refused: default deny.
var Permissions = []string{
	"inventory.read",
	"results.read",
	"catalog.read",
	"catalog.propose",
	"settings.propose",
	"net.named",
	"net.tor",
	"storage.quota",
	"ui.panel",
	"dock.health.read",
}

// weightExts are file extensions that are always a weight file.
var weightExts = map[string]bool{
	".gguf":        true,
	".safetensors": true,
	".pt":          true,
	".pth":         true,
	".ckpt":        true,
	".onnx":        true,
	".pkl":         true,
	".pickle":      true,
	".h5":          true,
	".keras":       true,
	".tflite":      true,
	".npz":         true,
}

// File is one file in an app package.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// ModelRequest is a model an app wants fetched, with the evidence a reviewer
// needs: an https source, a licence and a digest.
type ModelRequest struct {
	Name      string `json:"name"`
	SourceURL string `json:"source_url"`
	Licence   string `json:"licence"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

// Manifest is the parsed app.json.
type Manifest struct {
	Format       int            `json:"format"`
	AppID        string         `json:"app_id"`
	Version      string         `json:"version"`
	Kind         string         `json:"kind"`
	ProductRange string         `json:"product_range"`
	OS           string         `json:"os"`
	Arch         string         `json:"arch"`
	Files        []File         `json:"files"`
	Permissions  []string       `json:"permissions"`
	Models       []ModelRequest `json:"models"`
	Licence      string         `json:"licence"`
	Publisher    string         `json:"publisher"`
	Price        string         `json:"price"`
}

// ParseManifest decodes app.json. Unknown fields are refused, trailing data is
// refused, and a manifest that decodes but does not validate is refused.
func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("appstore: manifest does not parse: %w", err)
	}
	if dec.More() {
		return Manifest{}, errors.New("appstore: manifest has trailing data")
	}
	if err := Validate(m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Validate refuses every malformed field. It never approves anything.
func Validate(m Manifest) error {
	if m.Format != FormatVersion {
		return fmt.Errorf("appstore: format must be %d", FormatVersion)
	}
	if !validAppID(m.AppID) {
		return fmt.Errorf("appstore: app_id must be %d..%d characters of lowercase letters, digits, dots and dashes", MinAppIDLen, MaxAppIDLen)
	}
	if !validVersion(m.Version) {
		return errors.New("appstore: version must be semver MAJOR.MINOR.PATCH")
	}
	if !known(m.Kind, Kinds) {
		return errors.New("appstore: kind is not one of the known kinds")
	}
	if !known(m.Price, Prices) {
		return errors.New("appstore: price is not one of the known prices")
	}
	if strings.TrimSpace(m.ProductRange) == "" {
		return errors.New("appstore: product_range is empty")
	}
	if strings.TrimSpace(m.OS) == "" {
		return errors.New("appstore: os is empty")
	}
	if strings.TrimSpace(m.Arch) == "" {
		return errors.New("appstore: arch is empty")
	}
	if strings.TrimSpace(m.Licence) == "" {
		return errors.New("appstore: licence is empty")
	}
	if strings.TrimSpace(m.Publisher) == "" {
		return errors.New("appstore: publisher is empty")
	}
	if len(m.Files) == 0 {
		return errors.New("appstore: an app package with no files is malformed")
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if !validFilePath(f.Path) {
			return fmt.Errorf("appstore: file path %q is not a clean relative path", f.Path)
		}
		if seen[f.Path] {
			return fmt.Errorf("appstore: file path %q is listed twice", f.Path)
		}
		seen[f.Path] = true
		if !validSHA256(f.SHA256) {
			return fmt.Errorf("appstore: file %q has a malformed sha-256", f.Path)
		}
		if f.Size < 0 {
			return fmt.Errorf("appstore: file %q has a negative size", f.Path)
		}
	}
	seenPerm := map[string]bool{}
	for _, p := range m.Permissions {
		if !known(p, Permissions) {
			return fmt.Errorf("appstore: permission %q is not in the fixed set", p)
		}
		if seenPerm[p] {
			return fmt.Errorf("appstore: permission %q is listed twice", p)
		}
		seenPerm[p] = true
	}
	seenModel := map[string]bool{}
	for _, mr := range m.Models {
		if strings.TrimSpace(mr.Name) == "" {
			return errors.New("appstore: a model request has no name")
		}
		if seenModel[mr.Name] {
			return fmt.Errorf("appstore: model %q is requested twice", mr.Name)
		}
		seenModel[mr.Name] = true
		if !validSourceURL(mr.SourceURL) {
			return fmt.Errorf("appstore: model %q has no https source url", mr.Name)
		}
		if strings.TrimSpace(mr.Licence) == "" {
			return fmt.Errorf("appstore: model %q has no licence", mr.Name)
		}
		if !validSHA256(mr.SHA256) {
			return fmt.Errorf("appstore: model %q has a malformed sha-256", mr.Name)
		}
		if mr.SizeBytes <= 0 {
			return fmt.Errorf("appstore: model %q has no positive size", mr.Name)
		}
	}
	return nil
}

func known(s string, set []string) bool {
	for _, v := range set {
		if v == s {
			return true
		}
	}
	return false
}

func validAppID(s string) bool {
	if len(s) < MinAppIDLen || len(s) > MaxAppIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '.' || c == '-':
		default:
			return false
		}
	}
	return true
}

func validVersion(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 20 {
			return false
		}
		if len(p) > 1 && p[0] == '0' {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func validSHA256(s string) bool {
	if len(s) != sha256Len {
		return false
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != sha256Len/2 {
		return false
	}
	return hex.EncodeToString(raw) == s
}

// validFilePath refuses absolute paths, ".." segments, empty segments,
// backslashes and control characters.
func validFilePath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func validSourceURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	if u.Host == "" {
		return false
	}
	if u.User != nil {
		return false
	}
	return true
}

// CheckNoWeights refuses any file that carries model weights, and any file too
// large for a reviewer to have looked at. open returns a reader for a manifest
// path; it is called once per file that passes the name and size checks.
func CheckNoWeights(files []File, open func(path string) (io.Reader, error)) error {
	if open == nil {
		return errors.New("appstore: no file source was given")
	}
	for _, f := range files {
		if f.Size > MaxFileBytes {
			return fmt.Errorf("appstore: %s is over the reviewed size limit and is refused as unreviewed", f.Path)
		}
		if weightName(f.Path, f.Size) {
			return fmt.Errorf("appstore: %s is a weight file and is refused", f.Path)
		}
		r, err := open(f.Path)
		if err != nil {
			return fmt.Errorf("appstore: %s cannot be read: %w", f.Path, err)
		}
		head, err := readHead(r, peekBytes)
		if err != nil {
			return fmt.Errorf("appstore: %s cannot be read: %w", f.Path, err)
		}
		if form, ok := weightForm(head); ok {
			return fmt.Errorf("appstore: %s carries a %s payload and is refused", f.Path, form)
		}
		if isZip(head) {
			entries, err := scanZipEntries(r)
			if err != nil {
				return fmt.Errorf("appstore: %s cannot be inspected: %w", f.Path, err)
			}
			for _, e := range entries {
				if weightName(e.name, e.size) {
					return fmt.Errorf("appstore: %s contains %s, which is a weight file, and is refused", f.Path, e.name)
				}
			}
		}
	}
	return nil
}

func weightName(p string, size int64) bool {
	ext := strings.ToLower(extOf(p))
	if weightExts[ext] {
		return true
	}
	if ext == ".bin" && size > BinWeightBytes {
		return true
	}
	return false
}

func extOf(p string) string {
	i := strings.LastIndexByte(p, '/')
	base := p
	if i >= 0 {
		base = p[i+1:]
	}
	j := strings.LastIndexByte(base, '.')
	if j < 0 {
		return ""
	}
	return base[j:]
}

func isZip(head []byte) bool {
	if len(head) < 4 {
		return false
	}
	switch {
	case head[0] == 'P' && head[1] == 'K' && head[2] == 0x03 && head[3] == 0x04:
		return true
	case head[0] == 'P' && head[1] == 'K' && head[2] == 0x05 && head[3] == 0x06:
		return true
	}
	return false
}

// weightForm recognises the leading bytes of the common weight containers.
func weightForm(head []byte) (string, bool) {
	if len(head) >= 4 && head[0] == 'G' && head[1] == 'G' && head[2] == 'U' && head[3] == 'F' {
		return "GGUF", true
	}
	if len(head) >= 9 {
		n := int64(binary.LittleEndian.Uint64(head[:8]))
		if n > 0 && n <= MaxSafetensorsHeader && head[8] == '{' {
			return "safetensors", true
		}
	}
	if len(head) >= 2 && head[0] == 0x80 && head[1] >= 2 && head[1] <= 5 {
		return "pickle", true
	}
	if len(head) >= 3 && head[0] == 0x08 && head[1] >= 1 && head[1] <= 9 && head[2] == 0x12 {
		return "ONNX", true
	}
	return "", false
}

func readHead(r io.Reader, n int) ([]byte, error) {
	buf := make([]byte, n)
	got, err := io.ReadFull(r, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:got], nil
}

type zipEntry struct {
	name string
	size int64
}

var zipCentralSig = [4]byte{'P', 'K', 0x01, 0x02}

// zipCentralHeaderLen is the fixed size of a central directory file header,
// before the variable-length name, extra and comment fields.
const zipCentralHeaderLen = 46

// scanZipEntries walks the central directory of a zip stream. The central
// directory is fixed-size and carries the real entry sizes, so no entry data
// has to be read or held. A stream that claims to be a zip but has no central
// directory is refused rather than trusted.
func scanZipEntries(r io.Reader) ([]zipEntry, error) {
	br := bufio.NewReader(r)
	var out []zipEntry
	found := false
	for {
		ok, err := findSig(br, zipCentralSig)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return out, err
		}
		if !ok {
			break
		}
		found = true
		hdr := make([]byte, zipCentralHeaderLen-len(zipCentralSig)) // the signature is already consumed
		if _, err := io.ReadFull(br, hdr); err != nil {
			return out, err
		}
		// Central directory file header offsets, counted from the signature:
		// uncompressed size at 24..27, name length at 28..29, extra length at
		// 30..31, comment length at 32..33. hdr starts after the signature.
		size := int64(binary.LittleEndian.Uint32(hdr[20:24]))
		nlen := int(binary.LittleEndian.Uint16(hdr[24:26]))
		elen := int(binary.LittleEndian.Uint16(hdr[26:28]))
		clen := int(binary.LittleEndian.Uint16(hdr[28:30]))
		if nlen <= 0 || nlen > 8192 {
			return out, errors.New("zip entry name length is malformed")
		}
		name := make([]byte, nlen)
		if _, err := io.ReadFull(br, name); err != nil {
			return out, err
		}
		if skip := elen + clen; skip > 0 {
			if _, err := br.Discard(skip); err != nil {
				return out, err
			}
		}
		out = append(out, zipEntry{name: string(name), size: size})
	}
	if !found {
		return nil, errors.New("zip has no central directory")
	}
	return out, nil
}

func findSig(br *bufio.Reader, sig [4]byte) (bool, error) {
	match := 0
	for {
		b, err := br.ReadByte()
		if err != nil {
			return false, err
		}
		if b == sig[match] {
			match++
			if match == len(sig) {
				return true, nil
			}
			continue
		}
		if match > 0 && b == sig[0] {
			match = 1
			continue
		}
		match = 0
	}
}
