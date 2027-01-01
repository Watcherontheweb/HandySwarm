package fold

// The set A import entry (plan 3.9, G2-38): the owner-signed entry that moves the Gate 1 table set A to the node
// ledger. Its body pins the snapshot digest and row counts the host exported; the fold rule admits it once only,
// signed by the owner's passkey (in solo mode that applies at once), and records the digest and counts so a second
// import is refused and the pinned digest is visible to the projection.
//
// Accounts imported without a node credential stay unclaimed: they can only get a passkey through an owner-issued
// onboarding offer (fold-offers), never by their old passphrase.
//
// The record itself lives in a per-state table in this file: fold.State is owned by another slice, so this slice
// adds no field to it. The table is keyed by the *State the entry was folded into, which keeps it deterministic
// (a rebuild folds the same entries into a fresh state and records the same import) and keeps two logs apart.

import (
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// KindImportSetA is the entry kind of the set A import.
const KindImportSetA = "import.set_a"

// EventImportSetA is raised when the set A import is folded.
const EventImportSetA = "import.set_a"

// ErrSetAImported refuses a second set A import: the ratchet is one-way and the import runs once.
var ErrSetAImported = fmt.Errorf("fold: set A is already imported: %w", ErrConflict)

// ImportSetABody is the body of import.set_a: the table set, the snapshot digest the host exported, the row counts
// and the maximum sequence the import covers.
type ImportSetABody struct {
	TableSet       string         `json:"table_set"`
	SnapshotDigest string         `json:"snapshot_digest"`
	RowCounts      map[string]int `json:"row_counts"`
	MaxSeq         uint64         `json:"max_seq"`
}

// SetAImport is what the fold records for the set A import: the pinned snapshot digest, the row counts, the maximum
// sequence it covers and the entry hash that recorded it.
type SetAImport struct {
	Digest     string
	RowCounts  map[string]int
	MaxSeq     uint64
	RecordedIn string
}

func init() {
	registerKind(KindImportSetA, applyImportSetA)
}

// SetAImportRecord returns the set A import recorded for st; ok is false while set A has not been imported.
func (st *State) SetAImportRecord() (SetAImport, bool) {
	if st == nil || st.side.setAImport == nil {
		return SetAImport{}, false
	}
	return *st.side.setAImport, true
}

// SetAImported reports whether set A has been imported into this state.
func (st *State) SetAImported() bool {
	_, ok := st.SetAImportRecord()
	return ok
}

// SetAImportDigest is the pinned snapshot digest of the set A import, or "" while set A is not imported.
func (st *State) SetAImportDigest() string {
	r, ok := st.SetAImportRecord()
	if !ok {
		return ""
	}
	return r.Digest
}

// SetAImportCounts is a copy of the row counts the import pinned.
func (st *State) SetAImportCounts() map[string]int {
	r, ok := st.SetAImportRecord()
	if !ok {
		return nil
	}
	out := make(map[string]int, len(r.RowCounts))
	for k, v := range r.RowCounts {
		out[k] = v
	}
	return out
}

// SetAImportMaxSeq is the maximum sequence the import covered.
func (st *State) SetAImportMaxSeq() uint64 {
	r, ok := st.SetAImportRecord()
	if !ok {
		return 0
	}
	return r.MaxSeq
}

// SetAImportTableList is the fixed list of tables the set A import moves, in the order the digest uses.
func SetAImportTableList() []string {
	return []string{"users", "server_owner", "webauthn_credentials", "devices", "invites"}
}

func recordSetAImport(st *State, r SetAImport) {
	st.side.setAImport = &r
}

func validImportSetABody(b ImportSetABody) error {
	if b.TableSet != "A" {
		return fmt.Errorf("%w: table set must be A", ErrInvalidBody)
	}
	if !isLowerHex(b.SnapshotDigest, 64) {
		return fmt.Errorf("%w: snapshot digest must be 64 lowercase hex", ErrInvalidBody)
	}
	if len(b.RowCounts) == 0 {
		return fmt.Errorf("%w: row counts are required", ErrInvalidBody)
	}
	names := make([]string, 0, len(b.RowCounts))
	for tb, n := range b.RowCounts {
		if tb == "" || n < 0 {
			return fmt.Errorf("%w: row count for %q", ErrInvalidBody, tb)
		}
		names = append(names, tb)
	}
	sort.Strings(names)
	return nil
}

func applyImportSetA(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ImportSetABody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if err := validImportSetABody(b); err != nil {
		return nil, err
	}
	// Only the owner's passkey signs the import; in solo mode that applies at once.
	p, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if p.ID != st.Owner {
		return nil, fmt.Errorf("%w: only the owner imports set A", ErrNotAuthorized)
	}
	if prev, ok := st.SetAImportRecord(); ok {
		return nil, fmt.Errorf("%w: digest %s", ErrSetAImported, prev.Digest)
	}
	recordSetAImport(st, SetAImport{
		Digest:     b.SnapshotDigest,
		RowCounts:  b.RowCounts,
		MaxSeq:     b.MaxSeq,
		RecordedIn: hash,
	})
	return []Event{{Kind: EventImportSetA, Principal: p.ID, Subject: b.SnapshotDigest}}, nil
}
