package modelverify

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Every helper and test in this file is prefixed pdTest so nothing here can
// collide with the names in verify.go and verify_test.go, which this slice does
// not own.

func pdTestWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func pdTestSHA(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func pdTestExists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err == nil {
		return true
	}
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	t.Fatalf("lstat: %v", err)
	return false
}

func pdTestDirMode(t *testing.T, dir string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat quarantine dir: %v", err)
	}
	return fi.Mode().Perm()
}

func pdTestFileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat file: %v", err)
	}
	return fi.Mode().Perm()
}

// pdTestNoScan is a scanner that always passes. It has the same shape as the
// scan function VerifyDownloaded takes.
func pdTestNoScan(string) error { return nil }

func TestG3ModelVerifyPostDL_MatchOk(t *testing.T) {
	dir := t.TempDir()
	model := filepath.Join(dir, "model-a.bin")
	quar := filepath.Join(dir, "quarantine")
	body := "synthetic model bytes for node-a"
	pdTestWrite(t, model, body)

	out, err := VerifyDownloaded(model, PlanInfo{
		ExpectedSHA256: pdTestSHA(body),
		Licence:        "mit",
		QuarantineDir:  quar,
	}, pdTestNoScan)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if out != OutcomeVerified {
		t.Fatalf("outcome = %q, want %q", out, OutcomeVerified)
	}
	if !pdTestExists(t, model) {
		t.Fatal("the verified file was moved")
	}
	if pdTestExists(t, quar) {
		t.Fatal("a quarantine directory was created for a file that passed")
	}
	if w := LicenceWarning("mit"); w != "" {
		t.Fatalf("open licence warned: %q", w)
	}
}

func TestG3ModelVerifyPostDL_MismatchQuarantines(t *testing.T) {
	dir := t.TempDir()
	model := filepath.Join(dir, "model-a.bin")
	quar := filepath.Join(dir, "quarantine")
	pdTestWrite(t, model, "downloaded bytes")

	out, err := VerifyDownloaded(model, PlanInfo{
		ExpectedSHA256: pdTestSHA("different bytes"),
		Licence:        "mit",
		QuarantineDir:  quar,
	}, pdTestNoScan)
	if !errors.Is(err, ErrDownloadMismatch) {
		t.Fatalf("err = %v, want ErrDownloadMismatch", err)
	}
	if out != OutcomeQuarantined {
		t.Fatalf("outcome = %q, want %q", out, OutcomeQuarantined)
	}
	if pdTestExists(t, model) {
		t.Fatal("the mismatched file was left in place")
	}
	if !pdTestExists(t, filepath.Join(quar, "model-a.bin")) {
		t.Fatal("the mismatched file was not moved into the quarantine directory")
	}
	if mode := pdTestDirMode(t, quar); mode != 0o700 {
		t.Fatalf("quarantine dir mode = %o, want 700", mode)
	}
}

func TestG3ModelVerifyPostDL_NoHashUnverifiedRecordsHash(t *testing.T) {
	dir := t.TempDir()
	model := filepath.Join(dir, "model-b.bin")
	body := "no hash in the plan"
	pdTestWrite(t, model, body)

	out, err := VerifyDownloaded(model, PlanInfo{Licence: "mit"}, pdTestNoScan)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if out != OutcomeUnverified {
		t.Fatalf("outcome = %q, want %q", out, OutcomeUnverified)
	}
	got, ok, err := RecordedSHA256(model)
	if err != nil {
		t.Fatalf("recorded: %v", err)
	}
	if !ok {
		t.Fatal("no hash was recorded for an unverified download")
	}
	if got != pdTestSHA(body) {
		t.Fatalf("recorded hash = %q, want %q", got, pdTestSHA(body))
	}
	if mode := pdTestFileMode(t, model+pdRecordSuffix); mode != 0o600 {
		t.Fatalf("record mode = %o, want 600", mode)
	}
	match, err := RecordMatches(model)
	if err != nil {
		t.Fatalf("record matches: %v", err)
	}
	if !match {
		t.Fatal("the recorded hash does not match the file that was just written")
	}
}

func TestG3ModelVerifyPostDL_RecordDetectsLaterChange(t *testing.T) {
	dir := t.TempDir()
	model := filepath.Join(dir, "model-c.bin")
	pdTestWrite(t, model, "first bytes")
	if _, err := VerifyDownloaded(model, PlanInfo{}, pdTestNoScan); err != nil {
		t.Fatalf("verify: %v", err)
	}
	pdTestWrite(t, model, "replaced bytes")
	match, err := RecordMatches(model)
	if err != nil {
		t.Fatalf("record matches: %v", err)
	}
	if match {
		t.Fatal("a changed file still matches its recorded hash")
	}
}

func TestG3ModelVerifyPostDL_ScanFailureQuarantines(t *testing.T) {
	dir := t.TempDir()
	model := filepath.Join(dir, "model-d.bin")
	quar := filepath.Join(dir, "quarantine")
	body := "scanned bytes"
	pdTestWrite(t, model, body)

	scanErr := errors.New("synthetic scanner refusal")
	out, err := VerifyDownloaded(model, PlanInfo{
		ExpectedSHA256: pdTestSHA(body),
		QuarantineDir:  quar,
	}, func(string) error { return scanErr })
	var sf *ScanFailure
	if !errors.As(err, &sf) {
		t.Fatalf("err = %v, want a *ScanFailure", err)
	}
	if !errors.Is(sf, scanErr) {
		t.Fatal("the scan failure does not wrap the scanner error")
	}
	if out != OutcomeQuarantined {
		t.Fatalf("outcome = %q, want %q", out, OutcomeQuarantined)
	}
	if pdTestExists(t, model) {
		t.Fatal("the refused file was left in place")
	}
	if !pdTestExists(t, filepath.Join(quar, "model-d.bin")) {
		t.Fatal("the refused file was not quarantined")
	}
}

func TestG3ModelVerifyPostDL_ScanFailureErrorHidesScannerText(t *testing.T) {
	dir := t.TempDir()
	model := filepath.Join(dir, "model-s.bin")
	quar := filepath.Join(dir, "quarantine")
	pdTestWrite(t, model, "bytes")

	scanErr := errors.New("scanner said: found something private in a folder")
	_, err := VerifyDownloaded(model, PlanInfo{QuarantineDir: quar}, func(string) error { return scanErr })
	if err == nil {
		t.Fatal("the scan refusal was accepted")
	}
	if err.Error() != "modelverify: the scan refused the file" {
		t.Fatalf("the error string leaked scanner text: %q", err.Error())
	}
}

func TestG3ModelVerifyPostDL_SymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "model-e.bin")
	link := filepath.Join(dir, "link.bin")
	pdTestWrite(t, real, "real bytes")
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	out, err := VerifyDownloaded(link, PlanInfo{QuarantineDir: filepath.Join(dir, "quarantine")}, pdTestNoScan)
	if !errors.Is(err, ErrDownloadSymlink) {
		t.Fatalf("err = %v, want ErrDownloadSymlink", err)
	}
	if out != OutcomeNone {
		t.Fatalf("outcome = %q, want %q", out, OutcomeNone)
	}
	if !pdTestExists(t, real) {
		t.Fatal("the symlink target was touched")
	}
}

func TestG3ModelVerifyPostDL_QuarantineDirSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real-quarantine")
	linkDir := filepath.Join(dir, "quarantine")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	model := filepath.Join(dir, "model-f.bin")
	pdTestWrite(t, model, "bytes that will not match")

	out, err := VerifyDownloaded(model, PlanInfo{
		ExpectedSHA256: pdTestSHA("other bytes"),
		QuarantineDir:  linkDir,
	}, pdTestNoScan)
	if !errors.Is(err, ErrDownloadSymlink) {
		t.Fatalf("err = %v, want ErrDownloadSymlink", err)
	}
	if out != OutcomeNone {
		t.Fatalf("outcome = %q, want %q", out, OutcomeNone)
	}
	if !pdTestExists(t, model) {
		t.Fatal("the file was moved although the quarantine directory was refused")
	}
	if pdTestExists(t, filepath.Join(realDir, "model-f.bin")) {
		t.Fatal("a file was written through the symlinked quarantine directory")
	}
}

func TestG3ModelVerifyPostDL_QuarantineDirIsAFile(t *testing.T) {
	dir := t.TempDir()
	quar := filepath.Join(dir, "quarantine")
	pdTestWrite(t, quar, "not a directory")
	model := filepath.Join(dir, "model-g.bin")
	pdTestWrite(t, model, "bytes that will not match")

	out, err := VerifyDownloaded(model, PlanInfo{
		ExpectedSHA256: pdTestSHA("other bytes"),
		QuarantineDir:  quar,
	}, pdTestNoScan)
	if !errors.Is(err, ErrQuarantineNotDir) {
		t.Fatalf("err = %v, want ErrQuarantineNotDir", err)
	}
	if out != OutcomeNone {
		t.Fatalf("outcome = %q, want %q", out, OutcomeNone)
	}
}

func TestG3ModelVerifyPostDL_NoQuarantineDirRefuses(t *testing.T) {
	dir := t.TempDir()
	model := filepath.Join(dir, "model-h.bin")
	pdTestWrite(t, model, "bytes that will not match")

	out, err := VerifyDownloaded(model, PlanInfo{ExpectedSHA256: pdTestSHA("other bytes")}, pdTestNoScan)
	if !errors.Is(err, ErrNoQuarantineDir) {
		t.Fatalf("err = %v, want ErrNoQuarantineDir", err)
	}
	if out != OutcomeNone {
		t.Fatalf("outcome = %q, want %q", out, OutcomeNone)
	}
	if !pdTestExists(t, model) {
		t.Fatal("the file was deleted although it could not be quarantined")
	}
}

func TestG3ModelVerifyPostDL_MalformedExpectedHash(t *testing.T) {
	dir := t.TempDir()
	model := filepath.Join(dir, "model-i.bin")
	pdTestWrite(t, model, "bytes")

	for _, bad := range []string{"deadbeef", "zz", string(make([]byte, 64))} {
		out, err := VerifyDownloaded(model, PlanInfo{
			ExpectedSHA256: bad,
			QuarantineDir:  filepath.Join(dir, "quarantine"),
		}, pdTestNoScan)
		if !errors.Is(err, ErrBadPlanHash) {
			t.Fatalf("err for %q = %v, want ErrBadPlanHash", bad, err)
		}
		if out != OutcomeNone {
			t.Fatalf("outcome = %q, want %q", out, OutcomeNone)
		}
	}
}

func TestG3ModelVerifyPostDL_EmptyPathRefused(t *testing.T) {
	out, err := VerifyDownloaded("", PlanInfo{}, pdTestNoScan)
	if !errors.Is(err, ErrEmptyDownloadPath) {
		t.Fatalf("err = %v, want ErrEmptyDownloadPath", err)
	}
	if out != OutcomeNone {
		t.Fatalf("outcome = %q, want %q", out, OutcomeNone)
	}
}

func TestG3ModelVerifyPostDL_NoScannerRefused(t *testing.T) {
	dir := t.TempDir()
	model := filepath.Join(dir, "model-j.bin")
	pdTestWrite(t, model, "bytes")

	out, err := VerifyDownloaded(model, PlanInfo{ExpectedSHA256: pdTestSHA("bytes")}, nil)
	if !errors.Is(err, ErrNoScanFunc) {
		t.Fatalf("err = %v, want ErrNoScanFunc", err)
	}
	if out != OutcomeNone {
		t.Fatalf("outcome = %q, want %q", out, OutcomeNone)
	}
	if !pdTestExists(t, model) {
		t.Fatal("the file was moved although no scan ran")
	}
}

func TestG3ModelVerifyPostDL_DirectoryRefused(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "subdir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	out, err := VerifyDownloaded(sub, PlanInfo{QuarantineDir: filepath.Join(dir, "quarantine")}, pdTestNoScan)
	if !errors.Is(err, ErrDownloadNotRegular) {
		t.Fatalf("err = %v, want ErrDownloadNotRegular", err)
	}
	if out != OutcomeNone {
		t.Fatalf("outcome = %q, want %q", out, OutcomeNone)
	}
}

func TestG3ModelVerifyPostDL_MissingFileRefused(t *testing.T) {
	dir := t.TempDir()
	out, err := VerifyDownloaded(filepath.Join(dir, "absent.bin"), PlanInfo{
		QuarantineDir: filepath.Join(dir, "quarantine"),
	}, pdTestNoScan)
	if err == nil {
		t.Fatal("a missing file was accepted")
	}
	if out != OutcomeNone {
		t.Fatalf("outcome = %q, want %q", out, OutcomeNone)
	}
}

func TestG3ModelVerifyPostDL_QuarantineNameCollisionKeepsBoth(t *testing.T) {
	dir := t.TempDir()
	quar := filepath.Join(dir, "quarantine")
	first := filepath.Join(dir, "model-k.bin")
	second := filepath.Join(dir, "model-l.bin")
	pdTestWrite(t, first, "first bytes")
	pdTestWrite(t, second, "second bytes")

	if _, err := VerifyDownloaded(first, PlanInfo{
		ExpectedSHA256: pdTestSHA("nope"),
		QuarantineDir:  quar,
	}, pdTestNoScan); err == nil {
		t.Fatal("the first mismatch was not refused")
	}
	if _, err := VerifyDownloaded(second, PlanInfo{
		ExpectedSHA256: pdTestSHA("nope"),
		QuarantineDir:  quar,
	}, pdTestNoScan); err == nil {
		t.Fatal("the second mismatch was not refused")
	}
	if !pdTestExists(t, filepath.Join(quar, "model-k.bin")) {
		t.Fatal("the first quarantined file is missing")
	}
	if !pdTestExists(t, filepath.Join(quar, "model-l.bin")) {
		t.Fatal("the second quarantined file is missing")
	}
}

func TestG3ModelVerifyPostDL_LicenceWarningCases(t *testing.T) {
	cases := []struct {
		licence string
		want    string
	}{
		{"", WarnLicenceUnknown},
		{"   ", WarnLicenceUnknown},
		{"MIT", ""},
		{"Apache-2.0", ""},
		{"proprietary", WarnLicenceClosed},
		{"Research-Only", WarnLicenceClosed},
		{"a licence nobody has heard of", WarnLicenceUnknown},
	}
	for _, c := range cases {
		if got := LicenceWarning(c.licence); got != c.want {
			t.Fatalf("LicenceWarning(%q) = %q, want %q", c.licence, got, c.want)
		}
	}
}

func TestG3ModelVerifyPostDL_LicenceWarningNeverBlocks(t *testing.T) {
	dir := t.TempDir()
	model := filepath.Join(dir, "model-m.bin")
	quar := filepath.Join(dir, "quarantine")
	body := "bytes under a closed licence"
	pdTestWrite(t, model, body)

	for _, licence := range []string{"proprietary", "research-only", "", "unknown-licence"} {
		out, err := VerifyDownloaded(model, PlanInfo{
			ExpectedSHA256: pdTestSHA(body),
			Licence:        licence,
			QuarantineDir:  quar,
		}, pdTestNoScan)
		if err != nil {
			t.Fatalf("licence %q: verify: %v", licence, err)
		}
		if out != OutcomeVerified {
			t.Fatalf("licence %q: outcome = %q, want %q", licence, out, OutcomeVerified)
		}
		if !pdTestExists(t, model) {
			t.Fatalf("licence %q: the file was quarantined over a licence", licence)
		}
	}
}

func TestG3ModelVerifyPostDL_QuarantinedFileDropsItsRecord(t *testing.T) {
	dir := t.TempDir()
	model := filepath.Join(dir, "model-n.bin")
	quar := filepath.Join(dir, "quarantine")
	pdTestWrite(t, model, "first bytes")
	if _, err := VerifyDownloaded(model, PlanInfo{}, pdTestNoScan); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !pdTestExists(t, model+pdRecordSuffix) {
		t.Fatal("no record was written for the unverified download")
	}
	pdTestWrite(t, model, "replaced bytes")
	if _, err := VerifyDownloaded(model, PlanInfo{
		ExpectedSHA256: pdTestSHA("other bytes"),
		QuarantineDir:  quar,
	}, pdTestNoScan); err == nil {
		t.Fatal("the replaced file was not refused")
	}
	if pdTestExists(t, model+pdRecordSuffix) {
		t.Fatal("a stale record survived the quarantine")
	}
}
