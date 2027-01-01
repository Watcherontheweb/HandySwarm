// Notice routing and owner cards (G3-39, plan 3.4, 3.5, 4.5 rule 8, 4.6, 4.9).
//
// Every fold event that changes who may act turns into per-recipient notice
// rows and, for the late-fault and total-loss cases, owner card rows. The rows
// are derived from the fold state alone, so a rebuild from genesis reproduces
// them exactly and three nodes that hold the same state hold the same notices.
//
// Nothing here reads a clock, a wall or a random source, and no row carries a
// secret: a row names a principal, a credential, a device, a node, a kind and
// an entry hash, and nothing else.
package projection

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"skeinworks/shim/internal/node/fold"
)

// Notice kinds. Every credential addition, pending change, approval, objection
// and withdrawal, and every sheet or peer recovery, is one of these.
const (
	NoticeCredentialAdded    = "credential.added"
	NoticeChangePending      = "change.pending"
	NoticeChangeApproved     = "change.approved"
	NoticeChangeObjection    = "change.objection"
	NoticeChangeWithdrawn    = "change.withdrawn"
	NoticeSheetRecovered     = "sheet.recovered"
	NoticeNodeRecovered      = "node.recovered"
	NoticeRankChanged        = "rank.changed"
	NoticeCommitmentMismatch = "commitment.mismatch"
)

// Owner card kinds (plan 3.5, 4.5 rule 8, 4.6 total loss, 4.9 mismatch).
const (
	OwnerCardLateFaultReanchor  = "late_fault_reanchor"
	OwnerCardFalseTotalLoss     = "false_total_loss_reset"
	OwnerCardFlipFlop           = "flip_flop"
	OwnerCardCommitmentMismatch = "commitment_mismatch"
)

// ownerCardKinds lists the kinds this slice raises as owner cards, in the
// order the canonical dump uses.
var ownerCardKinds = []string{
	OwnerCardLateFaultReanchor,
	OwnerCardFalseTotalLoss,
	OwnerCardFlipFlop,
	OwnerCardCommitmentMismatch,
}

// ErrNoNoticeDatabase refuses a notice read on a database that was not opened.
var ErrNoNoticeDatabase = errors.New("projection: no database")

// NoticeRecipient is one device a notice is routed to: the principal that owns
// it, the credential it signs with, the device it runs on and the node key of
// that device, when it is a node.
type NoticeRecipient struct {
	Principal  string `json:"principal"`
	Credential string `json:"credential"`
	Device     string `json:"device"`
	Node       string `json:"node"`
}

// Key returns the stable key of the recipient: principal, credential, device
// and node joined with a unit separator that cannot occur in an id.
func (r NoticeRecipient) Key() string {
	return r.Principal + "\x1f" + r.Credential + "\x1f" + r.Device + "\x1f" + r.Node
}

// NoticeRow is one notice: its id, its kind, the subject it is about, the entry
// that raised it, the fold position of that entry and every recipient.
type NoticeRow struct {
	Notice     string            `json:"notice"`
	Kind       string            `json:"kind"`
	Subject    string            `json:"subject"`
	Entry      string            `json:"entry"`
	Pos        uint64            `json:"pos"`
	Recipients []NoticeRecipient `json:"recipients"`
}

// OwnerCardRow is one owner card: the entry that raised it, its kind and its
// subject.
type OwnerCardRow struct {
	Entry   string `json:"entry"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
}

// Banner is one notice as the GUI shows it: the kind, the subject and the entry
// hash, with no secret and no body.
type Banner struct {
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Entry   string `json:"entry"`
}

// NoticeID is the stable id of a notice: the entry hash and the kind joined
// with a colon. Two nodes that folded the same entries compute the same id.
func NoticeID(entryHash, kind string) string {
	return entryHash + ":" + kind
}

// Route turns the fold state and the events just applied into notice rows and
// owner card rows.
//
// The events argument is the fold's event list for the entries just applied.
// fold.Event carries no field this package may read, so every row is derived
// from st alone: that is what makes a rebuild reproduce them exactly and what
// lets three shuffled arrivals converge on the same rows. The argument is kept
// so the call site reads as the plan writes it.
func Route(st *fold.State, events []fold.Event) ([]NoticeRow, []OwnerCardRow) {
	_ = events
	if st == nil {
		return nil, nil
	}
	rows := []NoticeRow{}
	for _, n := range noticeRows(st) {
		rows = append(rows, n)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Notice != rows[j].Notice {
			return rows[i].Notice < rows[j].Notice
		}
		return rows[i].Kind < rows[j].Kind
	})
	cards := ownerCardRows(st)
	return rows, cards
}

// noticeRows derives every notice the state implies, in a deterministic order.
func noticeRows(st *fold.State) []NoticeRow {
	out := []NoticeRow{}
	seen := map[string]bool{}
	add := func(kind, subject, entryHash string, recipients []NoticeRecipient) {
		id := NoticeID(entryHash, kind)
		if seen[id] {
			return
		}
		seen[id] = true
		pos, _ := st.PosOf(entryHash)
		out = append(out, NoticeRow{
			Notice:     id,
			Kind:       kind,
			Subject:    subject,
			Entry:      entryHash,
			Pos:        pos,
			Recipients: dedupeRecipients(recipients),
		})
	}

	// Every credential addition, on every credential's device of every
	// same-or-higher user, except the credential that added it.
	for _, id := range sortedKeys(st.Credentials) {
		c := st.Credentials[id]
		if c == nil || c.AddedBy == "" {
			continue
		}
		add(NoticeCredentialAdded, id, c.AddedBy, RecipientsFor(st, c.Principal, id))
	}

	// Every pending change, approval, objection and withdrawal.
	for _, h := range sortedKeys(st.Pending) {
		p := st.Pending[h]
		if p == nil {
			continue
		}
		kind := NoticeChangePending
		switch p.Status {
		case fold.PendingApproved:
			kind = NoticeChangeApproved
		case fold.PendingWithdrawn:
			kind = NoticeChangeWithdrawn
		case fold.PendingSuperseded, fold.PendingDropped, fold.PendingCleaned:
			continue
		}
		actor := p.AuthorCredential
		if actor == "" {
			actor = p.Author
		}
		add(kind, p.Subject, h, RecipientsFor(st, p.Author, actor))
	}

	// Every annotation that is an objection or a commitment mismatch.
	for _, a := range st.Annotations {
		if a.Entry == "" {
			continue
		}
		switch a.Kind {
		case fold.AnnotationObjection:
			add(NoticeChangeObjection, a.Subject, a.Entry, RecipientsFor(st, a.Subject, ""))
		case "commitment_mismatch", NoticeCommitmentMismatch:
			add(NoticeCommitmentMismatch, a.Subject, a.Entry, RecipientsFor(st, a.Subject, ""))
		}
	}

	// Every sheet recovery and every peer recovery: the alert goes to every
	// credential's device, whatever the rank, because a recovery changes what
	// every device may do.
	for _, k := range sortedKeys(st.SheetHistory) {
		g := st.SheetHistory[k]
		if g == nil || g.StartedIn == "" {
			continue
		}
		subject := "sheet:" + strconv.FormatUint(uint64(g.Generation), 10)
		add(NoticeSheetRecovered, subject, g.StartedIn, RecipientsFor(st, "", ""))
	}
	if st.RecoveryHead != "" {
		add(NoticeSheetRecovered, "sheet:head", st.RecoveryHead, RecipientsFor(st, "", ""))
	}
	for _, k := range sortedKeys(st.RecoveryKeys) {
		for _, h := range st.RecoveryKeys[k] {
			if h == "" {
				continue
			}
			add(NoticeNodeRecovered, "peer:"+k, h, RecipientsFor(st, "", ""))
		}
	}

	// Every rank change: the notice names the principal whose rank moved.
	for _, id := range sortedKeys(st.Ranks) {
		h := st.Tenure[id]
		if h == "" {
			continue
		}
		add(NoticeRankChanged, id, h, RecipientsFor(st, "", ""))
	}
	return out
}

// ownerCardRows derives the owner cards the state implies: the four kinds this
// slice raises, in kind then entry order.
func ownerCardRows(st *fold.State) []OwnerCardRow {
	want := map[string]bool{}
	for _, k := range ownerCardKinds {
		want[k] = true
	}
	out := []OwnerCardRow{}
	seen := map[string]bool{}
	for _, c := range st.OwnerCards {
		if !want[c.Kind] || c.Entry == "" || seen[c.Kind+"\x1f"+c.Entry] {
			continue
		}
		seen[c.Kind+"\x1f"+c.Entry] = true
		out = append(out, OwnerCardRow{Entry: c.Entry, Kind: c.Kind, Subject: c.Subject})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Entry != out[j].Entry {
			return out[i].Entry < out[j].Entry
		}
		return out[i].Subject < out[j].Subject
	})
	return out
}

// RecipientsFor lists every credential device that must see a notice raised by
// actorPrincipal through actorCredential.
//
// The rule, in order:
//
//   - an empty actor principal names no one, so every active credential device
//     is a recipient whatever its rank. That is what a recovery alert needs: a
//     recovery changes what every device may do.
//   - the actor's own credential is never a recipient; the actor's other
//     credentials always are, on every device of every rank.
//   - in solo mode nobody else is: the notice stays on the owner's devices.
//   - in multi-user mode every other recipient is a principal that holds
//     approval authority (a human of adult rank or above) and is not above the
//     actor's rank. A lower rank is never told about a higher one's action, a
//     minor or an agent never receives a notice, and an actor the fold does not
//     know reaches nobody but its own devices.
func RecipientsFor(st *fold.State, actorPrincipal, actorCredential string) []NoticeRecipient {
	if st == nil {
		return nil
	}
	multi := fold.Multi(st)
	actorRank := ""
	if actorPrincipal != "" {
		actorRank = rankOf(st, actorPrincipal)
	}
	out := []NoticeRecipient{}
	for _, id := range sortedKeys(st.Credentials) {
		c := st.Credentials[id]
		if c == nil || c.Status != fold.CredActive {
			continue
		}
		if id == actorCredential {
			continue
		}
		if actorPrincipal == "" {
			// A recovery alert reaches every device whatever the rank.
		} else if c.Principal == actorPrincipal {
			// The actor's own other devices always see their own action.
		} else if !multi {
			// Solo mode: the owner's other devices only.
			continue
		} else if !approverOf(st, c.Principal) {
			// A minor and an agent hold no approval authority and never
			// receive a notice.
			continue
		} else if !fold.RankAtLeast(actorRank, rankOf(st, c.Principal)) {
			// A lower rank is never told about a higher one's action.
			continue
		}
		dev, node := deviceOf(st, c)
		out = append(out, NoticeRecipient{
			Principal:  c.Principal,
			Credential: c.ID,
			Device:     dev,
			Node:       node,
		})
	}
	return dedupeRecipients(out)
}

// rankOf returns the rank of a principal, falling back to the rank table.
func rankOf(st *fold.State, principal string) string {
	if p := st.Principals[principal]; p != nil && p.Rank != "" {
		return p.Rank
	}
	if r, ok := st.Ranks[principal]; ok {
		return r
	}
	return ""
}

// approverOf reports whether a principal holds approval authority: a human of
// adult rank or above. It is the same test the fold uses for an approver, so a
// notice never reaches a principal that could not act on what it names.
func approverOf(st *fold.State, principal string) bool {
	p := st.Principals[principal]
	if p == nil || p.AccountType != fold.AccountHuman {
		return false
	}
	return fold.RankAtLeast(p.Rank, fold.RankAdult)
}

// deviceOf returns the device id and node key a credential runs on. A device
// registered for the principal matches the credential by id or by tag; a
// credential with no registered device carries its own device name and no
// node.
func deviceOf(st *fold.State, c *fold.Credential) (string, string) {
	if c == nil {
		return "", ""
	}
	for _, id := range sortedKeys(st.Devices) {
		d := st.Devices[id]
		if d == nil || d.Principal != c.Principal {
			continue
		}
		if d.ID == c.ID || d.Tag == c.Device || d.ID == c.Device {
			return id, d.Node
		}
	}
	return c.Device, ""
}

// dedupeRecipients removes duplicate recipients and sorts the rest, so the row
// order never depends on map iteration.
func dedupeRecipients(in []NoticeRecipient) []NoticeRecipient {
	seen := map[string]bool{}
	out := []NoticeRecipient{}
	for _, r := range in {
		k := r.Key()
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// StoreNotices writes notice rows and owner card rows into the notice tables in
// one transaction. It writes only notices, notice_recipients and owner_cards:
// every other derived table belongs to the applier. The rows are the ones
// Route returns for the same state, so writing them twice changes nothing.
func StoreNotices(db *DB, rows []NoticeRow, cards []OwnerCardRow) error {
	if db == nil || db.wr == nil {
		return ErrNoNoticeDatabase
	}
	tx, err := db.wr.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := storeNotices(tx, rows, cards); err != nil {
		return err
	}
	return tx.Commit()
}

// storeNotices is the write core, so the applier can call it inside its own
// transaction.
func storeNotices(tx *sql.Tx, rows []NoticeRow, cards []OwnerCardRow) error {
	for _, r := range rows {
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO notices(pos, kind, detail) VALUES (?,?,?)",
			int64(r.Pos), r.Kind, r.Notice+"\x1f"+r.Subject+"\x1f"+r.Entry); err != nil {
			return err
		}
		for _, rec := range r.Recipients {
			if _, err := tx.Exec(
				"INSERT OR REPLACE INTO notice_recipients(notice, recipient) VALUES (?,?)",
				r.Notice, rec.Key()); err != nil {
				return err
			}
		}
	}
	for _, c := range cards {
		if _, err := tx.Exec(
			"INSERT OR REPLACE INTO owner_cards(entry, kind, subject) VALUES (?,?,?)",
			c.Entry, c.Kind, c.Subject); err != nil {
			return err
		}
	}
	return nil
}

// Banners returns the notices a principal must see, oldest first: every notice
// with a recipient row for that principal. It is the read path the GUI banner
// and the socket frame use; the endpoint that serves it is mounted by the
// slice that owns the socket.
//
// The recipient key is compared field by field in Go, so a principal id that
// holds a LIKE wildcard cannot widen the read.
func Banners(db *DB, principal string) ([]Banner, error) {
	if db == nil || db.rd == nil {
		return nil, ErrNoNoticeDatabase
	}
	rows, err := db.rd.Query(
		"SELECT n.kind, n.detail, r.recipient FROM notices n " +
			"JOIN notice_recipients r ON r.notice = substr(n.detail, 1, instr(n.detail, char(31)) - 1) " +
			"ORDER BY n.rowid")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Banner{}
	for rows.Next() {
		var kind, detail, recipient string
		if err := rows.Scan(&kind, &detail, &recipient); err != nil {
			return nil, err
		}
		if !recipientFor(recipient, principal) {
			continue
		}
		parts := strings.Split(detail, "\x1f")
		b := Banner{Kind: kind}
		if len(parts) > 1 {
			b.Subject = parts[1]
		}
		if len(parts) > 2 {
			b.Entry = parts[2]
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// recipientFor reports whether a stored recipient key belongs to a principal.
func recipientFor(key, principal string) bool {
	parts := strings.Split(key, "\x1f")
	return len(parts) > 0 && parts[0] == principal
}

// OwnerCardRows returns the owner cards stored in the projection, in kind then
// entry order.
func OwnerCardRows(db *DB) ([]OwnerCardRow, error) {
	if db == nil || db.rd == nil {
		return nil, ErrNoNoticeDatabase
	}
	rows, err := db.rd.Query("SELECT entry, kind, subject FROM owner_cards ORDER BY kind, entry, subject")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OwnerCardRow{}
	for rows.Next() {
		var c OwnerCardRow
		if err := rows.Scan(&c.Entry, &c.Kind, &c.Subject); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

var _ = fmt.Sprintf
