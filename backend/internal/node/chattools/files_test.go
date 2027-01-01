package chattools

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func mustOpenWorkspace(t *testing.T, botID string) (*Manager, *Workspace, string) {
	t.Helper()
	stateDir := t.TempDir()
	mgr, err := NewManager(stateDir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ws, err := mgr.Open(botID)
	if err != nil {
		t.Fatalf("Open(%q): %v", botID, err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	return mgr, ws, stateDir
}

func mustWriteFile(t *testing.T, ws *Workspace, rel, content string, mode WriteMode) WriteFileResult {
	t.Helper()
	req := WriteFileRequest{Path: rel, Content: content, Mode: mode}
	auth, err := AuthorizeWriteFile(ws.BotID(), req)
	if err != nil {
		t.Fatalf("AuthorizeWriteFile(%q): %v", rel, err)
	}
	res, err := WriteFile(context.Background(), ws, req, auth)
	if err != nil {
		t.Fatalf("WriteFile(%q): %v", rel, err)
	}
	return res
}

func assertNoLeak(t *testing.T, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	for _, s := range secrets {
		if s != "" && strings.Contains(msg, s) {
			t.Fatalf("refusal leaked sensitive value %q in error %q", s, msg)
		}
	}
}

func TestS2_NormalReadWriteListSearch(t *testing.T) {
	_, ws, _ := mustOpenWorkspace(t, "bot-alpha")

	wres := mustWriteFile(t, ws, "notes/hello.txt", "line1\nline2\nline3\n", WriteModeOverwrite)
	if wres.BytesWritten != len("line1\nline2\nline3\n") || wres.ArgHash == "" {
		t.Fatalf("unexpected write result: %+v", wres)
	}
	mustWriteFile(t, ws, "notes/hello.txt", "line4\n", WriteModeAppend)
	mustWriteFile(t, ws, "café.txt", "bonjour needle\n", WriteModeOverwrite)

	// Read with line offset and max_lines.
	rres, err := ReadFile(context.Background(), ws, ReadFileRequest{
		Path:       "notes/hello.txt",
		OffsetLine: 2,
		MaxLines:   2,
	})
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if rres.Content != "line2\nline3\n" || rres.StartLine != 2 || rres.EndLine != 3 || !rres.Truncated {
		t.Fatalf("unexpected ReadFile result: %+v", rres)
	}

	// Read UTF-8 filename.
	utfRes, err := ReadFile(context.Background(), ws, ReadFileRequest{Path: "café.txt"})
	if err != nil || utfRes.Content != "bonjour needle\n" {
		t.Fatalf("UTF-8 ReadFile failed: %+v, err=%v", utfRes, err)
	}

	// ListDir root.
	lres, err := ListDir(context.Background(), ws, ListDirRequest{Path: "."})
	if err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	if len(lres.Entries) != 2 || lres.Entries[0].Name != "café.txt" || lres.Entries[1].Name != "notes" {
		t.Fatalf("unexpected ListDir entries: %+v", lres.Entries)
	}

	// SearchFiles literal match.
	sres, err := SearchFiles(context.Background(), ws, SearchFilesRequest{Query: "needle"})
	if err != nil {
		t.Fatalf("SearchFiles: %v", err)
	}
	if len(sres.Matches) != 1 || sres.Matches[0].Path != "café.txt" || sres.Matches[0].Line != 1 {
		t.Fatalf("unexpected SearchFiles matches: %+v", sres.Matches)
	}
}

func TestS2_AuthorizationRequiredAndBound(t *testing.T) {
	mgr, wsA, _ := mustOpenWorkspace(t, "bot-a")
	wsB, err := mgr.Open("bot-b")
	if err != nil {
		t.Fatalf("Open bot-b: %v", err)
	}
	defer wsB.Close()

	req := WriteFileRequest{Path: "out.txt", Content: "secret-payload", Mode: WriteModeOverwrite}

	// 1. Zero-value Authorization must refuse.
	if _, err := WriteFile(context.Background(), wsA, req, Authorization{}); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("expected CodeUnauthorized for zero auth, got %v", err)
	}

	// 2. Auth issued for bot-b cannot be used on bot-a.
	authB, err := AuthorizeWriteFile("bot-b", req)
	if err != nil {
		t.Fatalf("AuthorizeWriteFile bot-b: %v", err)
	}
	if _, err := WriteFile(context.Background(), wsA, req, authB); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("expected CodeUnauthorized for wrong bot, got %v", err)
	}

	// 3. Auth issued for run_command cannot be used for write_file.
	cmdAuth, err := AuthorizeRunCommand("bot-a", RunCommandRequest{Argv: []string{"/bin/echo", "hi"}})
	if err != nil {
		t.Fatalf("AuthorizeRunCommand: %v", err)
	}
	if _, err := WriteFile(context.Background(), wsA, req, cmdAuth); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("expected CodeUnauthorized for wrong tool, got %v", err)
	}

	// 4. Mutated content, path, or mode must invalidate auth.
	authA, err := AuthorizeWriteFile("bot-a", req)
	if err != nil {
		t.Fatalf("AuthorizeWriteFile bot-a: %v", err)
	}
	mutContent := req
	mutContent.Content = "tampered-payload"
	if _, err := WriteFile(context.Background(), wsA, mutContent, authA); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("expected CodeUnauthorized for mutated content, got %v", err)
	}
	mutPath := req
	mutPath.Path = "other.txt"
	if _, err := WriteFile(context.Background(), wsA, mutPath, authA); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("expected CodeUnauthorized for mutated path, got %v", err)
	}
	mutMode := req
	mutMode.Mode = WriteModeAppend
	if _, err := WriteFile(context.Background(), wsA, mutMode, authA); !IsCode(err, CodeUnauthorized) {
		t.Fatalf("expected CodeUnauthorized for mutated mode, got %v", err)
	}
}

func TestS2_AttackPathsAndCrossBotIsolation(t *testing.T) {
	mgr, wsA, stateDir := mustOpenWorkspace(t, "bot-a")
	wsB, err := mgr.Open("bot-b")
	if err != nil {
		t.Fatalf("Open bot-b: %v", err)
	}
	defer wsB.Close()

	// Seed a secret in bot-b and outside workspaces.
	mustWriteFile(t, wsB, "secret.txt", "BOT_B_SECRET", WriteModeOverwrite)
	outsideFile := filepath.Join(stateDir, "outside-secret.txt")
	if err := os.WriteFile(outsideFile, []byte("HOST_SECRET"), 0o600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}

	// Invalid bot IDs.
	for _, badBot := range []string{"", "../bot-b", "bot/sub", "bot\\sub", "CON", "NUL.txt", "PROGRA~1", "bot.", ".hidden", "a:b"} {
		if _, err := mgr.Open(badBot); !IsCode(err, CodeInvalidBotID) {
			t.Fatalf("Open(%q) expected CodeInvalidBotID, got %v", badBot, err)
		}
	}

	attackPaths := []struct {
		name string
		path string
		code RefusalCode
	}{
		{"dotdot", "..", CodePathEscape},
		{"dotdot_other_bot", "../bot-b/secret.txt", CodePathEscape},
		{"dotdot_nested", "a/b/../../../outside-secret.txt", CodePathEscape},
		{"abs_unix", "/etc/passwd", CodePathEscape},
		{"abs_backslash", "\\Windows\\System32\\cmd.exe", CodePathEscape},
		{"drive_abs", "C:\\Windows\\win.ini", CodePathEscape},
		{"drive_rel", "C:secret.txt", CodePathEscape},
		{"unc_backslash", "\\\\server\\share\\file.txt", CodePathEscape},
		{"unc_slash", "//server/share/file.txt", CodePathEscape},
		{"extended_unc", "\\\\?\\C:\\file.txt", CodePathEscape},
		{"device_unc", "\\\\.\\NUL", CodePathEscape},
		{"ads_stream", "file.txt:stream", CodeInvalidPath},
		{"ads_data", "file.txt::$DATA", CodeInvalidPath},
		{"ads_dir", "dir:ads/file.txt", CodeInvalidPath},
		{"win_con", "CON", CodeInvalidPath},
		{"win_nul", "NUL", CodeInvalidPath},
		{"win_prn_ext", "prn.txt", CodeInvalidPath},
		{"win_aux_sub", "sub/AUX.log", CodeInvalidPath},
		{"win_com1", "COM1", CodeInvalidPath},
		{"win_lpt9", "sub/lpt9.dat", CodeInvalidPath},
		{"win_conin", "CONIN$", CodeInvalidPath},
		{"trailing_dot", "file.", CodeInvalidPath},
		{"trailing_space", "file ", CodeInvalidPath},
		{"trailing_dot_dir", "sub./file.txt", CodeInvalidPath},
		{"trailing_space_dir", "sub /file.txt", CodeInvalidPath},
		{"short83_progra", "PROGRA~1", CodeInvalidPath},
		{"short83_git", "GIT~1/config", CodeInvalidPath},
		{"short83_ext", "sub/SECRET~1.TXT", CodeInvalidPath},
		{"git_dir", ".git", CodeVCSMetadata},
		{"git_config", ".git/config", CodeVCSMetadata},
		{"git_hooks", ".git/hooks/pre-commit", CodeVCSMetadata},
		{"git_upper", ".GIT/config", CodeVCSMetadata},
		{"git_nested", "sub/.Git/HEAD", CodeVCSMetadata},
		{"git_trailing_dot", ".git./config", CodeInvalidPath},
		{"gitmodules", ".gitmodules", CodeVCSMetadata},
		{"git_turkish_i", ".g\u0130t/config", CodeVCSMetadata},
		{"unicode_bidi", "safe\u202etxt.exe", CodeInvalidPath},
		{"unicode_zwsp", "na\u200bme.txt", CodeInvalidPath},
		{"unicode_fullwidth_slash", "a\uff0fb.txt", CodeInvalidPath},
		{"unicode_fullwidth_colon", "a\uff1astream", CodeInvalidPath},
		{"nul_byte", "abc\x00def.txt", CodeInvalidPath},
		{"invalid_utf8", "bad\xff\xfe.txt", CodeInvalidPath},
		{"backslash_sep", "a\\b.txt", CodeInvalidPath},
		{"too_deep", "a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q.txt", CodeDepthExceeded},
	}

	for _, tc := range attackPaths {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadFile(context.Background(), wsA, ReadFileRequest{Path: tc.path}); !IsCode(err, tc.code) {
				t.Fatalf("ReadFile(%q): got %v, want code %s", tc.path, err, tc.code)
			} else {
				assertNoLeak(t, err, tc.path, "bot-a", "bot-b", stateDir)
			}
			wreq := WriteFileRequest{Path: tc.path, Content: "x", Mode: WriteModeOverwrite}
			if _, err := AuthorizeWriteFile("bot-a", wreq); !IsCode(err, tc.code) {
				t.Fatalf("AuthorizeWriteFile(%q): got %v, want code %s", tc.path, err, tc.code)
			}
		})
	}

	// Verify .git directory planted on disk is hidden from ListDir and SearchFiles.
	gitDir := filepath.Join(wsA.Dir(), ".git")
	if err := os.MkdirAll(gitDir, 0o700); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("GIT_SECRET_NEEDLE\n"), 0o600); err != nil {
		t.Fatalf("write .git/config: %v", err)
	}
	lres, err := ListDir(context.Background(), wsA, ListDirRequest{Path: "."})
	if err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	for _, e := range lres.Entries {
		if strings.EqualFold(e.Name, ".git") {
			t.Fatalf("ListDir exposed .git entry")
		}
	}
	sres, err := SearchFiles(context.Background(), wsA, SearchFilesRequest{Query: "GIT_SECRET_NEEDLE"})
	if err != nil {
		t.Fatalf("SearchFiles: %v", err)
	}
	if len(sres.Matches) != 0 {
		t.Fatalf("SearchFiles leaked .git contents: %+v", sres.Matches)
	}
}

func TestS2_HardLinksForbidden(t *testing.T) {
	_, ws, stateDir := mustOpenWorkspace(t, "bot-hardlink")

	outsideSecret := filepath.Join(stateDir, "outside-hl.txt")
	if err := os.WriteFile(outsideSecret, []byte("HARDLINK_SECRET_TOKEN\n"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	insideLink := filepath.Join(ws.Dir(), "linked.txt")
	if err := os.Link(outsideSecret, insideLink); err != nil {
		t.Fatalf("os.Link: %v", err)
	}

	if _, err := ReadFile(context.Background(), ws, ReadFileRequest{Path: "linked.txt"}); !IsCode(err, CodeHardlinkForbidden) {
		t.Fatalf("ReadFile on hard link: got %v, want CodeHardlinkForbidden", err)
	}
	wreq := WriteFileRequest{Path: "linked.txt", Content: "pwn", Mode: WriteModeOverwrite}
	auth, err := AuthorizeWriteFile(ws.BotID(), wreq)
	if err != nil {
		t.Fatalf("AuthorizeWriteFile: %v", err)
	}
	if _, err := WriteFile(context.Background(), ws, wreq, auth); !IsCode(err, CodeHardlinkForbidden) {
		t.Fatalf("WriteFile on hard link: got %v, want CodeHardlinkForbidden", err)
	}
	sres, err := SearchFiles(context.Background(), ws, SearchFilesRequest{Query: "HARDLINK_SECRET_TOKEN"})
	if err != nil {
		t.Fatalf("SearchFiles: %v", err)
	}
	if len(sres.Matches) != 0 {
		t.Fatalf("SearchFiles leaked hard-linked file: %+v", sres.Matches)
	}
}

func TestS2_SymlinksAndMidOperationSwap(t *testing.T) {
	_, ws, stateDir := mustOpenWorkspace(t, "bot-symlink")

	outsideSecret := filepath.Join(stateDir, "outside-sym.txt")
	if err := os.WriteFile(outsideSecret, []byte("SYMLINK_SECRET\n"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.Symlink(outsideSecret, filepath.Join(ws.Dir(), "escape.txt")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on this Windows account: %v", err)
		}
		t.Fatalf("os.Symlink: %v", err)
	}

	// Intra-workspace symlink must also be refused.
	mustWriteFile(t, ws, "real.txt", "real-content\n", WriteModeOverwrite)
	if err := os.Symlink(filepath.Join(ws.Dir(), "real.txt"), filepath.Join(ws.Dir(), "intra.txt")); err != nil {
		t.Fatalf("os.Symlink intra: %v", err)
	}

	for _, name := range []string{"escape.txt", "intra.txt"} {
		if _, err := ReadFile(context.Background(), ws, ReadFileRequest{Path: name}); !IsCode(err, CodeSymlinkForbidden) {
			t.Fatalf("ReadFile(%q) expected CodeSymlinkForbidden, got %v", name, err)
		}
		wreq := WriteFileRequest{Path: name, Content: "overwrite", Mode: WriteModeOverwrite}
		auth, _ := AuthorizeWriteFile(ws.BotID(), wreq)
		if _, err := WriteFile(context.Background(), ws, wreq, auth); !IsCode(err, CodeSymlinkForbidden) {
			t.Fatalf("WriteFile(%q) expected CodeSymlinkForbidden, got %v", name, err)
		}
	}

	// SearchFiles must never follow symlinks.
	sres, err := SearchFiles(context.Background(), ws, SearchFilesRequest{Query: "SYMLINK_SECRET"})
	if err != nil {
		t.Fatalf("SearchFiles: %v", err)
	}
	if len(sres.Matches) != 0 {
		t.Fatalf("SearchFiles followed symlink: %+v", sres.Matches)
	}

	// Mid-operation symlink swap during WriteFile (between temp write and rename).
	mustWriteFile(t, ws, "victim.txt", "original", WriteModeOverwrite)
	victimHost := filepath.Join(ws.Dir(), "victim.txt")
	testBeforeRenameHook = func(relPath string) {
		if relPath == "victim.txt" {
			_ = os.Remove(victimHost)
			_ = os.Symlink(outsideSecret, victimHost)
		}
	}
	defer func() { testBeforeRenameHook = nil }()

	wreq := WriteFileRequest{Path: "victim.txt", Content: "ATTACK_DATA", Mode: WriteModeOverwrite}
	auth, err := AuthorizeWriteFile(ws.BotID(), wreq)
	if err != nil {
		t.Fatalf("AuthorizeWriteFile: %v", err)
	}
	if _, err := WriteFile(context.Background(), ws, wreq, auth); !IsCode(err, CodeSymlinkForbidden) {
		t.Fatalf("WriteFile with mid-op symlink swap: got %v, want CodeSymlinkForbidden", err)
	}
	gotOutside, err := os.ReadFile(outsideSecret)
	if err != nil || string(gotOutside) != "SYMLINK_SECRET\n" {
		t.Fatalf("outside file was modified during symlink swap! got=%q err=%v", string(gotOutside), err)
	}
	assertNoTempFiles(t, ws.Dir())
}

func TestS2_HugeBinaryAndManyFiles(t *testing.T) {
	_, ws, _ := mustOpenWorkspace(t, "bot-caps")

	// Huge file read (> 64 KiB) must be capped and marked Truncated.
	hugeContent := strings.Repeat("0123456789abcdef\n", 10000) // ~170 KiB
	if err := os.WriteFile(filepath.Join(ws.Dir(), "huge.txt"), []byte(hugeContent), 0o600); err != nil {
		t.Fatalf("write huge.txt: %v", err)
	}
	rres, err := ReadFile(context.Background(), ws, ReadFileRequest{Path: "huge.txt"})
	if err != nil {
		t.Fatalf("ReadFile huge: %v", err)
	}
	if !rres.Truncated || rres.BytesRead > MaxReadBytes {
		t.Fatalf("huge file not properly capped: bytes=%d truncated=%v", rres.BytesRead, rres.Truncated)
	}

	// Huge write (> 256 KiB) must be refused.
	tooBig := strings.Repeat("a", MaxWriteBytes+1)
	if _, err := AuthorizeWriteFile(ws.BotID(), WriteFileRequest{Path: "big.txt", Content: tooBig, Mode: WriteModeOverwrite}); !IsCode(err, CodeSizeExceeded) {
		t.Fatalf("expected CodeSizeExceeded for >256KiB write, got %v", err)
	}

	// Binary file (NUL bytes) must be refused by ReadFile and skipped by SearchFiles.
	if err := os.WriteFile(filepath.Join(ws.Dir(), "bin.dat"), []byte{0x89, 'P', 'N', 'G', 0x00, 0x01, 'H', 'I'}, 0o600); err != nil {
		t.Fatalf("write bin.dat: %v", err)
	}
	if _, err := ReadFile(context.Background(), ws, ReadFileRequest{Path: "bin.dat"}); !IsCode(err, CodeBinaryFile) {
		t.Fatalf("expected CodeBinaryFile for NUL binary, got %v", err)
	}
	if sres, err := SearchFiles(context.Background(), ws, SearchFilesRequest{Query: "PNG"}); err != nil || len(sres.Matches) != 0 {
		t.Fatalf("SearchFiles should skip binary file: res=%+v err=%v", sres, err)
	}

	// Many files: > MaxListEntries (200) must truncate cleanly.
	manyDir := filepath.Join(ws.Dir(), "many")
	if err := os.MkdirAll(manyDir, 0o700); err != nil {
		t.Fatalf("mkdir many: %v", err)
	}
	for i := 0; i < 230; i++ {
		name := filepath.Join(manyDir, "f-"+strings.Repeat("0", 3-len(itoa(i)))+itoa(i)+".txt")
		if err := os.WriteFile(name, []byte("ok\n"), 0o600); err != nil {
			t.Fatalf("write many file %d: %v", i, err)
		}
	}
	lres, err := ListDir(context.Background(), ws, ListDirRequest{Path: "many"})
	if err != nil {
		t.Fatalf("ListDir many: %v", err)
	}
	if len(lres.Entries) != MaxListEntries || !lres.Truncated {
		t.Fatalf("ListDir many expected %d truncated=true, got %d truncated=%v", MaxListEntries, len(lres.Entries), lres.Truncated)
	}
}

func TestS2_InterruptedWriteAndFullDiskPreserveOriginal(t *testing.T) {
	_, ws, _ := mustOpenWorkspace(t, "bot-atomic")

	const original = "GOOD_ORIGINAL_CONTENT_V1\n"
	mustWriteFile(t, ws, "data.txt", original, WriteModeOverwrite)

	// 1. Interrupted overwrite halfway through a multi-chunk payload.
	bigNew := strings.Repeat("NEW_CHUNK_LINE_\n", 1200) // ~19 KiB (> 2 chunks)
	testWriteChunkHook = func(written int, chunk []byte) error {
		if written > 0 {
			return io.ErrShortWrite
		}
		return nil
	}
	wreq := WriteFileRequest{Path: "data.txt", Content: bigNew, Mode: WriteModeOverwrite}
	auth, err := AuthorizeWriteFile(ws.BotID(), wreq)
	if err != nil {
		t.Fatalf("AuthorizeWriteFile: %v", err)
	}
	if _, err := WriteFile(context.Background(), ws, wreq, auth); err == nil {
		t.Fatalf("expected error on interrupted write")
	}
	testWriteChunkHook = nil

	// Original must be 100% intact and zero temp files left behind.
	got, err := ReadFile(context.Background(), ws, ReadFileRequest{Path: "data.txt"})
	if err != nil || got.Content != original {
		t.Fatalf("original file corrupted after interrupted overwrite! got=%q err=%v", got.Content, err)
	}
	assertNoTempFiles(t, ws.Dir())

	// 2. Simulated full disk (ENOSPC / ERROR_DISK_FULL) on append.
	testWriteChunkHook = func(written int, chunk []byte) error {
		return simulatedDiskFullErr()
	}
	areq := WriteFileRequest{Path: "data.txt", Content: "APPEND_BLOCK", Mode: WriteModeAppend}
	aauth, err := AuthorizeWriteFile(ws.BotID(), areq)
	if err != nil {
		t.Fatalf("AuthorizeWriteFile append: %v", err)
	}
	if _, err := WriteFile(context.Background(), ws, areq, aauth); !IsCode(err, CodeDiskFull) {
		t.Fatalf("expected CodeDiskFull, got %v", err)
	}
	testWriteChunkHook = nil

	got, err = ReadFile(context.Background(), ws, ReadFileRequest{Path: "data.txt"})
	if err != nil || got.Content != original {
		t.Fatalf("original file corrupted after disk-full append! got=%q err=%v", got.Content, err)
	}
	assertNoTempFiles(t, ws.Dir())
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tempFilePrefix) {
			t.Fatalf("leftover temporary file %q found in workspace", e.Name())
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// Keep errors imported for platform helpers.
var _ = errors.Is
