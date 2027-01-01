// Package modeldl: local model import (G8-08b).
package modeldl

import "errors"

// ActionModelImport is the journal action recorded for every local import.
const ActionModelImport = "model_import"

// Result is the outcome of a local import.
type Result string

const (
	// ResultAccepted means the file passed the scan and is held locally.
	ResultAccepted Result = "accepted"
	// ResultRefused means the import was refused and the file is not added.
	ResultRefused Result = "refused"
	// ResultQuarantined means the scan failed and the file is quarantined.
	ResultQuarantined Result = "quarantined"
)

// FormatPickle marks a scan result whose file uses the pickle format.
const FormatPickle = "pickle"

var (
	// ErrUnsigned is returned when the import action is not signed.
	ErrUnsigned = errors.New("modeldl: import needs a signed action")
	// ErrPickle is returned when a pickle-format file has no approval for its exact hash.
	ErrPickle = errors.New("modeldl: pickle-format file is refused without an approval for its exact hash")
)

// ImportRequest describes one local model import.
type ImportRequest struct {
	// Signed must be true: the import runs under a signed user action.
	Signed bool
	// Signer is the principal that signed the action; it must be non-empty.
	Signer string
	// Hash is the sha-256 hex digest of the file being imported.
	Hash string
	// PickleApproved maps a file hash to a pickle approval. An approval
	// counts only for the exact hash it is recorded against.
	PickleApproved map[string]bool
}

// ScanResult is what a Scanner reports about a file.
type ScanResult struct {
	// Format is the container format the scan found, for example "pickle".
	Format string
}

// Scanner runs the same scan as downloads. Production wraps the modelverify
// scan; tests use a fake.
type Scanner interface {
	Scan(hash string) (ScanResult, error)
}

// JournalEntry is one journal record. It carries no file path and no file
// content, only the action, the file hash and the outcome.
type JournalEntry struct {
	Action  string `json:"action"`
	Hash    string `json:"hash"`
	Outcome string `json:"outcome"`
}

// Journal appends import records.
type Journal interface {
	Append(e JournalEntry) error
}

// ImportResult is the outcome of ImportLocal.
type ImportResult struct {
	// Outcome is accepted, refused or quarantined.
	Outcome Result
	// InCatalog is always false: an imported model is not added to the
	// approved catalog; that is a separate signed admin action.
	InCatalog bool
	// Note explains the outcome for the user.
	Note string
}

// ImportLocal imports a local weight file under a signed action. The same
// scan as downloads runs; a failed scan quarantines the file and never adds
// it. Pickle-format files are refused unless an approval exists for the exact
// file hash. Every outcome appends exactly one journal entry. The imported
// model is never added to the approved catalog.
func ImportLocal(req ImportRequest, scan Scanner, journal Journal) (ImportResult, error) {
	if !req.Signed || req.Signer == "" {
		note(journal, req.Hash, ResultRefused)
		return ImportResult{
			Outcome: ResultRefused,
			Note:    "the import action is not signed; nothing was added",
		}, ErrUnsigned
	}
	res, err := scan.Scan(req.Hash)
	if err != nil {
		note(journal, req.Hash, ResultQuarantined)
		return ImportResult{
			Outcome: ResultQuarantined,
			Note:    "the scan failed; the file is quarantined and was not added",
		}, nil
	}
	if res.Format == FormatPickle && !req.PickleApproved[req.Hash] {
		note(journal, req.Hash, ResultRefused)
		return ImportResult{
			Outcome: ResultRefused,
			Note:    "pickle-format files need an approval for this exact file hash; nothing was added",
		}, ErrPickle
	}
	note(journal, req.Hash, ResultAccepted)
	return ImportResult{
		Outcome:   ResultAccepted,
		InCatalog: false,
		Note:      "imported locally; it is not in the approved catalog, which needs a separate signed admin action",
	}, nil
}

func note(j Journal, hash string, outcome Result) {
	if j == nil {
		return
	}
	_ = j.Append(JournalEntry{
		Action:  ActionModelImport,
		Hash:    hash,
		Outcome: string(outcome),
	})
}
