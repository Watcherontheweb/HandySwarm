package fold

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/entry"
)

// G3-52: the set B import entry (plan 3.9 import bullet, 2), the node-side
// counterpart of import.set_a. The owner's passkey signs one import.set_b
// carrying the canonical, non-secret rows of the Gate 1 set B tables from a
// VACUUM INTO snapshot, their row counts, the maximum sequence and a SHA-256
// digest of the canonical rows. The fold checks the digest and counts, applies
// the rows into the set B state maps (G3-17 shapes) exactly once and records
// SetBImport. Approvals are imported as read-only history: counted, pinned
// by the digest and archived in st.ImportedApprovals, which has no authority
// effect (G3-52b). Messages and jobs are never in this entry, and nothing here produces a conversation-log entry: pre-Gate-3
// messages stay a read-only local archive (G3-53).

// EventImportSetB is raised when the set B import is folded.
const EventImportSetB = "import.set_b"

// ImportSetBBody is the body of import.set_b.
type ImportSetBBody struct {
	Tables         []string                       `json:"tables"`
	RowCounts      map[string]int                 `json:"row_counts"`
	SnapshotDigest string                         `json:"snapshot_digest"`
	MaxSeq         uint64                         `json:"max_seq"`
	SnapshotRows   map[string][]map[string]string `json:"snapshot_rows"`
}

// importSetBTables maps each importable set B table to its state map; nil
// marks read-only history (approvals).
func importSetBTables(tb *SetBTables) map[string]map[string]map[string]string {
	return map[string]map[string]map[string]string{
		"workspaces":         tb.Workspaces,
		"members":            tb.Members,
		"roles":              tb.Roles,
		"role_permissions":   tb.RolePermissions,
		"member_roles":       tb.MemberRoles,
		"channels":           tb.Channels,
		"channel_recipients": tb.ChannelRecipients,
		"channel_agents":     tb.ChannelAgents,
		"agent_profiles":     tb.AgentProfiles,
		"approvals":          nil,
	}
}

// ImportSetBTableList is the set of tables the set B import may carry.
func ImportSetBTableList() []string {
	out := []string{}
	for k := range importSetBTables(&SetBTables{}) {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// importSecretColumn reports whether a column name may carry secret material
// or message content; such a column is never imported.
func importSecretColumn(col string) bool {
	c := strings.ToLower(col)
	for _, bad := range []string{"secret", "token", "password", "passphrase", "seed", "private", "plaintext", "cipher"} {
		if strings.Contains(c, bad) {
			return true
		}
	}
	if strings.HasSuffix(c, "key") {
		return true
	}
	for _, f := range forbiddenBodyFields {
		if c == f {
			return true
		}
	}
	return false
}

// ImportSetBDigest is the lower case hex SHA-256 of the canonical rows: each
// table's rows sorted by id, the tables in canonical (sorted key) order.
func ImportSetBDigest(rows map[string][]map[string]string) string {
	sorted := make(map[string][]map[string]string, len(rows))
	for tb, rs := range rows {
		c := append([]map[string]string{}, rs...)
		sort.SliceStable(c, func(i, j int) bool { return c[i]["id"] < c[j]["id"] })
		sorted[tb] = c
	}
	raw, err := canon.Marshal(sorted)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func validImportSetBBody(b ImportSetBBody) error {
	allowed := importSetBTables(&SetBTables{})
	if len(b.Tables) == 0 {
		return fmt.Errorf("%w: no tables", ErrInvalidBody)
	}
	seen := map[string]bool{}
	for _, tb := range b.Tables {
		if _, ok := allowed[tb]; !ok {
			return fmt.Errorf("%w: table %q is not in set B (messages and jobs are never imported)", ErrInvalidBody, tb)
		}
		if seen[tb] {
			return fmt.Errorf("%w: table %q listed twice", ErrInvalidBody, tb)
		}
		seen[tb] = true
	}
	if len(b.RowCounts) != len(seen) || len(b.SnapshotRows) != len(seen) {
		return fmt.Errorf("%w: tables, row counts and rows disagree", ErrInvalidBody)
	}
	for tb := range seen {
		rows, ok := b.SnapshotRows[tb]
		n, okc := b.RowCounts[tb]
		if !ok || !okc || n != len(rows) {
			return fmt.Errorf("%w: row count for %q", ErrInvalidBody, tb)
		}
		ids := map[string]bool{}
		for _, r := range rows {
			id := r["id"]
			if id == "" || ids[id] {
				return fmt.Errorf("%w: rows of %q need distinct ids", ErrInvalidBody, tb)
			}
			ids[id] = true
			for col := range r {
				if importSecretColumn(col) {
					return fmt.Errorf("%w: column %q of %q is not importable", ErrInvalidBody, col, tb)
				}
			}
		}
	}
	if !isLowerHex(b.SnapshotDigest, 64) {
		return fmt.Errorf("%w: snapshot digest must be 64 lowercase hex", ErrInvalidBody)
	}
	if ImportSetBDigest(b.SnapshotRows) != b.SnapshotDigest {
		return fmt.Errorf("%w: snapshot digest does not match the rows", ErrInvalidBody)
	}
	return nil
}

func init() {
	registerKind(KindImportSetB, applyImportSetB)
}

func applyImportSetB(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b ImportSetBBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if err := validImportSetBBody(b); err != nil {
		return nil, err
	}
	p, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if p.ID != st.Owner {
		return nil, fmt.Errorf("%w: only the owner imports set B", ErrNotAuthorized)
	}
	if st.SetBImport != nil {
		return nil, fmt.Errorf("%w: set B is already imported (digest %s)", ErrConflict, st.SetBImport.Digest)
	}
	// Check every row against the live set B before changing anything.
	var existing *SetBTables
	if st.SetB != nil {
		existing = st.SetB
	} else {
		existing = &SetBTables{}
	}
	cur := importSetBTables(existing)
	for tb, rows := range b.SnapshotRows {
		m := cur[tb]
		for _, r := range rows {
			if _, dup := m[r["id"]]; m != nil && dup {
				return nil, fmt.Errorf("%w: %s row %s already exists", ErrConflict, tb, r["id"])
			}
		}
	}
	dst := importSetBTables(st.setBTables())
	for tb, rows := range b.SnapshotRows {
		m := dst[tb]
		if tb == "approvals" {
			// Read-only history (G3-52b): archived, no authority effect.
			if len(rows) == 0 {
				continue
			}
			if st.ImportedApprovals == nil {
				st.ImportedApprovals = map[string]map[string]string{}
			}
			m = st.ImportedApprovals
		}
		for _, r := range rows {
			row := make(map[string]string, len(r))
			for k, v := range r {
				row[k] = v
			}
			m[r["id"]] = row
		}
	}
	counts := make(map[string]int, len(b.RowCounts))
	for k, v := range b.RowCounts {
		counts[k] = v
	}
	st.SetBImport = &SetBImport{Digest: b.SnapshotDigest, RowCounts: counts, MaxSeq: b.MaxSeq, RecordedIn: hash}
	return []Event{{Kind: EventImportSetB, Principal: p.ID, Subject: b.SnapshotDigest}}, nil
}
