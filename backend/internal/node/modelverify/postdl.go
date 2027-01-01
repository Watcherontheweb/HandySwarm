package modelverify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Post-download verification (G8-08i).
//
// A file that has just been downloaded is not trusted. VerifyDownloaded hashes
// it, compares the hash with the plan when the plan carries one, runs the scan
// and quarantines the file when either check fails. Nothing here approves
// anything: the model is never added to the approved catalog, and a licence
// problem is only ever a warning string.
//
// Every unexported name in this file is prefixed pd so it cannot collide with
// the helpers in verify.go, which this slice does not own.

// Outcome is what post-download verification decided about a file.
type Outcome string

const (
	// OutcomeNone means nothing was decided; the call failed.
	OutcomeNone Outcome = ""
	// OutcomeVerified means the file matched the plan's sha-256 and the scan passed.
	OutcomeVerified Outcome = "verified"
	// OutcomeUnverified means the plan carried no hash; the local hash was recorded.
	OutcomeUnverified Outcome = "unverified"
	// OutcomeQuarantined means the file was moved out of the way.
	OutcomeQuarantined Outcome = "quarantined"
)

// PlanInfo is what the download plan says about one file.
type PlanInfo struct {
	// ExpectedSHA256 is the hex sha-256 the plan promises. Empty means the
	// plan carries no hash, so the file can only be recorded, not verified.
	ExpectedSHA256 string
	// Licence is the licence string from the plan, used for the warning only.
	Licence string
	// QuarantineDir is the directory a refused file is moved into. It is
	// created 0700 if it does not exist and a symlink there is refused.
	QuarantineDir string
}

// Refusals of post-download verification. Each one has its own negative test.
var (
	ErrEmptyDownloadPath    = errors.New("modelverify: no file was given")
	ErrDownloadSymlink      = errors.New("modelverify: refusing a symlink")
	ErrDownloadNotRegular   = errors.New("modelverify: the download is not a regular file")
	ErrQuarantineNotDir     = errors.New("modelverify: the quarantine directory is not a directory")
	ErrNoQuarantineDir      = errors.New("modelverify: no quarantine directory was given")
	ErrBadPlanHash          = errors.New("modelverify: the expected sha-256 is malformed")
	ErrNoScanFunc           = errors.New("modelverify: no scan function was given")
	ErrDownloadMismatch     = errors.New("modelverify: the sha-256 does not match the plan")
	ErrBadQuarantineName    = errors.New("modelverify: the file name cannot be used in the quarantine directory")
	ErrNoFreeQuarantineName = errors.New("modelverify: no free name in the quarantine directory")
	ErrBadHashRecord        = errors.New("modelverify: the recorded hash is unreadable")
)

// ScanFailure says the scan refused the file. The underlying error is reachable
// with errors.Is and errors.As but is never printed, so nothing the scanner
// read can leak through an error string.
type ScanFailure struct{ Err error }

func (e *ScanFailure) Error() string { return "modelverify: the scan refused the file" }
func (e *ScanFailure) Unwrap() error { return e.Err }

const (
	pdRecordSuffix                  = ".modelverify"
	pdQuarantineDirMode os.FileMode = 0o700
	pdRecordMode        os.FileMode = 0o600
	pdMaxNameTries                  = 1000
)

// pdRecord is the sidecar written next to a file that arrived without an
// expected hash. It holds a public digest and nothing else.
type pdRecord struct {
	SHA256 string `json:"sha256"`
}

// VerifyDownloaded hashes the file at path, checks it against plan, runs scan
// and quarantines the file when a check fails. The quarantine directory comes
// from plan.QuarantineDir; without one a refusal is an error and the file is
// left where it is, never silently accepted.
//
// The model is never added to the approved catalog here: an OutcomeVerified
// result is not an approval and says nothing about who may load the model.
func VerifyDownloaded(path string, plan PlanInfo, scan func(string) error) (Outcome, error) {
	return VerifyDownloadedTo(path, plan.QuarantineDir, plan, scan)
}

// VerifyDownloadedTo is VerifyDownloaded with the quarantine directory given
// explicitly instead of through the plan.
func VerifyDownloadedTo(path, quarantineDir string, plan PlanInfo, scan func(string) error) (Outcome, error) {
	if strings.TrimSpace(path) == "" {
		return OutcomeNone, ErrEmptyDownloadPath
	}
	if scan == nil {
		return OutcomeNone, ErrNoScanFunc
	}
	info, err := os.Lstat(path)
	if err != nil {
		return OutcomeNone, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return OutcomeNone, ErrDownloadSymlink
	}
	if !info.Mode().IsRegular() {
		return OutcomeNone, ErrDownloadNotRegular
	}
	want := strings.TrimSpace(plan.ExpectedSHA256)
	if want != "" && !pdValidSHA256(want) {
		return OutcomeNone, ErrBadPlanHash
	}

	got, err := pdHashFile(path)
	if err != nil {
		return OutcomeNone, err
	}

	outcome := OutcomeUnverified
	if want != "" {
		if !strings.EqualFold(got, want) {
			if _, qerr := pdQuarantineFile(path, quarantineDir); qerr != nil {
				return OutcomeNone, qerr
			}
			pdDropRecord(path)
			return OutcomeQuarantined, ErrDownloadMismatch
		}
		outcome = OutcomeVerified
	} else {
		if err := pdRecordSHA256(path, got); err != nil {
			return OutcomeNone, err
		}
	}

	if err := scan(path); err != nil {
		if _, qerr := pdQuarantineFile(path, quarantineDir); qerr != nil {
			return OutcomeNone, qerr
		}
		pdDropRecord(path)
		return OutcomeQuarantined, &ScanFailure{Err: err}
	}
	return outcome, nil
}

// pdHashFile streams the file through sha-256 so a large model never has to fit
// in memory.
func pdHashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 32*1024)
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func pdValidSHA256(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(strings.ToLower(s))
	return err == nil
}

// pdQuarantineFile moves path into dir, creating dir 0700 when it is missing and
// refusing a dir or a target that is a symlink.
func pdQuarantineFile(path, dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", ErrNoQuarantineDir
	}
	if err := pdPrepareQuarantineDir(dir); err != nil {
		return "", err
	}
	target, err := pdFreeName(dir, filepath.Base(path))
	if err != nil {
		return "", err
	}
	if err := os.Rename(path, target); err != nil {
		return "", err
	}
	return target, nil
}

func pdPrepareQuarantineDir(dir string) error {
	li, err := os.Lstat(dir)
	if err == nil {
		if li.Mode()&os.ModeSymlink != 0 {
			return ErrDownloadSymlink
		}
		if !li.IsDir() {
			return ErrQuarantineNotDir
		}
		return os.Chmod(dir, pdQuarantineDirMode)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, pdQuarantineDirMode); err != nil {
		return err
	}
	return os.Chmod(dir, pdQuarantineDirMode)
}

// pdFreeName picks a name in dir that nothing occupies yet, so quarantining
// twice never overwrites an earlier refusal.
func pdFreeName(dir, base string) (string, error) {
	if base == "" || base == "." || base == ".." || strings.ContainsRune(base, os.PathSeparator) {
		return "", ErrBadQuarantineName
	}
	cand := filepath.Join(dir, base)
	_, err := os.Lstat(cand)
	if err == nil {
		for i := 1; i < pdMaxNameTries; i++ {
			cand = filepath.Join(dir, fmt.Sprintf("%s.%d", base, i))
			_, err = os.Lstat(cand)
			if errors.Is(err, os.ErrNotExist) {
				return cand, nil
			}
			if err != nil {
				return "", err
			}
		}
		return "", ErrNoFreeQuarantineName
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return cand, nil
}

func pdRecordPathFor(path string) string { return path + pdRecordSuffix }

func pdRecordSHA256(path, sum string) error {
	b, err := json.Marshal(pdRecord{SHA256: sum})
	if err != nil {
		return err
	}
	rec := pdRecordPathFor(path)
	if err := os.WriteFile(rec, b, pdRecordMode); err != nil {
		return err
	}
	return os.Chmod(rec, pdRecordMode)
}

func pdDropRecord(path string) {
	if err := os.Remove(pdRecordPathFor(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
}

// RecordedSHA256 returns the hash recorded when the file was downloaded without
// an expected hash. The second result is false when nothing was recorded.
func RecordedSHA256(path string) (string, bool, error) {
	b, err := os.ReadFile(pdRecordPathFor(path))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	var r pdRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return "", false, ErrBadHashRecord
	}
	if !pdValidSHA256(r.SHA256) {
		return "", false, ErrBadHashRecord
	}
	return strings.ToLower(r.SHA256), true, nil
}

// RecordMatches reports whether the file still hashes to the value recorded for
// it, so a later load can tell that the file changed after the download. It
// returns false when nothing was recorded.
func RecordMatches(path string) (bool, error) {
	want, ok, err := RecordedSHA256(path)
	if err != nil || !ok {
		return false, err
	}
	got, err := pdHashFile(path)
	if err != nil {
		return false, err
	}
	return strings.EqualFold(got, want), nil
}

// Licence warnings follow G8-08c: an unknown or non-open licence is a warning
// string and never a block.
const (
	WarnLicenceUnknown = "the licence of this model is not known: read the terms before you run it"
	WarnLicenceClosed  = "the licence of this model is not open: it may restrict use, change or sharing"
)

var pdOpenLicences = map[string]bool{
	"mit":           true,
	"apache-2.0":    true,
	"bsd-2-clause":  true,
	"bsd-3-clause":  true,
	"isc":           true,
	"mpl-2.0":       true,
	"lgpl-3.0":      true,
	"gpl-3.0":       true,
	"the-unlicense": true,
}

var pdClosedLicences = map[string]bool{
	"proprietary":         true,
	"all-rights-reserved": true,
	"research-only":       true,
	"cc-by-nc-4.0":        true,
}

// LicenceWarning returns "" for an open licence and a warning string otherwise.
func LicenceWarning(licence string) string {
	l := strings.ToLower(strings.TrimSpace(licence))
	if l == "" {
		return WarnLicenceUnknown
	}
	if pdOpenLicences[l] {
		return ""
	}
	if pdClosedLicences[l] {
		return WarnLicenceClosed
	}
	return WarnLicenceUnknown
}
