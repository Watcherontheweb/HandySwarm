package fold

import (
	"fmt"
	"sort"
	"strconv"

	"skeinworks/shim/internal/node/entry"
)

// G3-FX21 (D110): every sheet.recover opens one pending notice for each top-rank human admin: which device, when
// (the Unix milliseconds the recovery nonce carries; informational, it unlocks nothing), and the old and new
// generation. A notice stays open until that admin's own recovery.ack entry, signed with their own passkey. The
// fold sees the passkey signature; the verifier behind it requires a user-verified (UV) assertion for every
// passkey-signed entry, so an ack never rests on a session token, an API-only path or a clock.

// KindRecoveryAck acknowledges one recovery notice.
const KindRecoveryAck = "recovery.ack"

// EventRecoveryAcked is raised when an admin acknowledges a notice.
const EventRecoveryAcked = "recovery.acked"

// Notice statuses.
const (
	NoticeOpen  = "open"
	NoticeAcked = "acked"
)

// RecoveryNotice is one admin's pending notice of one backupKey recovery.
type RecoveryNotice struct {
	Entry         string `json:"entry"`  // the sheet.recover entry hash
	Admin         string `json:"admin"`  // who must acknowledge
	Holder        string `json:"holder"` // whose backupKey recovered
	Device        string `json:"device"` // the device node the new passkey was bound on
	AtMs          uint64 `json:"at_ms"`  // Unix milliseconds from the recovery nonce
	OldGeneration uint32 `json:"old_generation"`
	NewGeneration uint32 `json:"new_generation"`
	Status        string `json:"status"`
	AckedIn       string `json:"acked_in,omitempty"`
}

// RecoveryAckBody is the body of recovery.ack: the hash of the sheet.recover entry acknowledged.
type RecoveryAckBody struct {
	Notice string `json:"notice"`
}

func init() { registerKind(KindRecoveryAck, applyRecoveryAck) }

func noticeKey(entryHash, admin string) string { return entryHash + "/" + admin }

// openRecoveryNotices records one open notice per top-rank human admin for the recovery entry hash.
func (st *State) openRecoveryNotices(hash string, holder string, b SheetRecoverBody, oldGen, newGen uint32) {
	if st.RecoveryNotices == nil {
		st.RecoveryNotices = map[string]*RecoveryNotice{}
	}
	var at uint64
	if len(b.RecoveryNonce) >= 16 {
		at, _ = strconv.ParseUint(b.RecoveryNonce[:16], 16, 64)
	}
	for id, p := range st.Principals {
		if !soleTopRank(p) {
			continue
		}
		st.RecoveryNotices[noticeKey(hash, id)] = &RecoveryNotice{
			Entry: hash, Admin: id, Holder: holder, Device: b.Device.Node, AtMs: at,
			OldGeneration: oldGen, NewGeneration: newGen, Status: NoticeOpen,
		}
	}
}

// OpenRecoveryNotices lists, ordered by recovery entry, the notices admin has not acknowledged.
func OpenRecoveryNotices(st *State, admin string) []RecoveryNotice {
	var out []RecoveryNotice
	for _, n := range st.RecoveryNotices {
		if n.Admin == admin && n.Status == NoticeOpen {
			out = append(out, *n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entry < out[j].Entry })
	return out
}

func applyRecoveryAck(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b RecoveryAckBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if !soleTopRank(author) {
		return nil, fmt.Errorf("%w: only an admin acknowledges a recovery notice", ErrNotAuthorized)
	}
	// The acknowledgement is the admin's own passkey signature; a node, sheet or other signature never stands for it.
	own := false
	for _, s := range e.Signatures {
		if s.Signer == e.Signer && len(s.Sig) > 0 {
			own = true
		}
	}
	if !own {
		return nil, fmt.Errorf("%w: the acknowledgement carries no passkey signature of its author", ErrNotAuthorized)
	}
	n := st.RecoveryNotices[noticeKey(b.Notice, author.ID)]
	if n == nil {
		return nil, fmt.Errorf("%w: no such notice for this admin", ErrConflict)
	}
	if n.Status != NoticeOpen {
		return nil, fmt.Errorf("%w: the notice is already acknowledged", ErrConflict)
	}
	if !st.isAncestor(b.Notice, depsOf(e)) {
		return nil, fmt.Errorf("%w: the recovery is not in the acknowledgement's causal past", ErrConflict)
	}
	n.Status, n.AckedIn = NoticeAcked, hash
	return []Event{{Kind: EventRecoveryAcked, Principal: author.ID, Subject: b.Notice}}, nil
}
