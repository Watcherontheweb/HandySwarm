package authlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/entry"
)

// DefaultPolicyK is the admission window used when an Admitter leaves Policy
// at zero: an entry is admissible while the node's latest checkpoint sequence
// number is at most the ticket's checkpoint sequence plus K.
const DefaultPolicyK uint64 = 16

// selfAdmissionKinds lists the entry kinds that may not be admitted by a node
// they revoke, re-tier or remove from the quorum set, unless the entry is
// signed by the sheet and carries a self_admission marker in its body.
var selfAdmissionKinds = map[string]bool{
	"node.revoke":   true,
	"node.tier_set": true,
	"quorum.change": true,
}

// Errors reported by the admission code. Compare with errors.Is.
var (
	// ErrWindowClosed reports an admission attempted after the node's latest
	// checkpoint sequence number has passed the ticket's checkpoint sequence
	// plus the policy K.
	ErrWindowClosed = errors.New("authlog: admission window closed")
	// ErrNonceReused reports an admission whose nonce was already used by
	// another entry.
	ErrNonceReused = errors.New("authlog: admission nonce reused")
	// ErrNoAdmission reports an authority entry without an admission block.
	ErrNoAdmission = errors.New("authlog: entry has no admission block")
	// ErrSelfAdmission reports an entry that would revoke, re-tier or remove
	// the admitting node from the quorum set without a sheet signature and a
	// self_admission marker.
	ErrSelfAdmission = errors.New("authlog: self-admission refused")
)

// Ticket is an author-signed admission ticket. CheckpointSeq is a checkpoint
// sequence number, never a wall-clock time. The author copies it into the
// entry's admission block and signs the entry; the admission block is covered
// by the entry hash.
type Ticket struct {
	Node          string   `json:"node"`
	Parents       []string `json:"parents"`
	CheckpointSeq uint64   `json:"checkpoint_seq"`
	Nonce         string   `json:"nonce"`
}

// CheckpointReader reads saved checkpoints in sequence order. *Log satisfies
// it; tests may inject a fake.
type CheckpointReader interface {
	Checkpoints() ([]Checkpoint, error)
}

// Admitter admits entries for one node. Validity is counted in checkpoint
// sequence numbers only; nothing here reads a clock. Policy is the window K;
// zero means DefaultPolicyK. NonceUsed, when set, reports whether a nonce was
// already used by another entry. A Admitter is not safe for concurrent use.
type Admitter struct {
	Log         *Log
	Checkpoints CheckpointReader
	NodeKey     ed25519.PrivateKey
	Node        string
	Policy      uint64
	NonceUsed   func(string) bool
}

// k returns the effective admission window.
func (a *Admitter) k() uint64 {
	if a.Policy == 0 {
		return DefaultPolicyK
	}
	return a.Policy
}

// reader returns the checkpoint source, falling back to the log.
func (a *Admitter) reader() CheckpointReader {
	if a.Checkpoints != nil {
		return a.Checkpoints
	}
	return a.Log
}

// IssueTicket builds a ticket for the admitting node: the current latest
// checkpoint sequence number as CheckpointSeq (0 when no checkpoint exists
// yet), the current authority heads as Parents, and a fresh 128-bit nonce in
// lower case hex.
func (a *Admitter) IssueTicket() (Ticket, error) {
	if a.Log == nil {
		return Ticket{}, errors.New("authlog: admitter has no log")
	}
	var seq uint64
	last, err := a.ownChainHead()
	if err != nil {
		return Ticket{}, err
	}
	if last != nil {
		seq = last.Seq
	}
	heads, err := a.Log.Heads()
	if err != nil {
		return Ticket{}, err
	}
	var nb [16]byte
	if _, err := rand.Read(nb[:]); err != nil {
		return Ticket{}, fmt.Errorf("authlog: admission nonce: %w", err)
	}
	return Ticket{
		Node:          a.Node,
		Parents:       heads,
		CheckpointSeq: seq,
		Nonce:         hex.EncodeToString(nb[:]),
	}, nil
}

// Countersign checks the admission window, the nonce and the self-admission
// rule, then adds the admitting node's Ed25519 countersignature over the
// entry hash and returns it. It refuses with ErrWindowClosed when the node's
// latest checkpoint sequence number already exceeds the ticket's checkpoint
// sequence plus K, and with ErrNonceReused when NonceUsed reports the nonce
// as used.
func (a *Admitter) Countersign(e entry.Entry) (entry.Signature, error) {
	if a.Log == nil || len(a.NodeKey) != ed25519.PrivateKeySize {
		return entry.Signature{}, errors.New("authlog: admitter needs a log and a node key")
	}
	if e.Admission == nil {
		return entry.Signature{}, ErrNoAdmission
	}
	if err := a.checkWindow(e.Admission.CheckpointSeq); err != nil {
		return entry.Signature{}, err
	}
	if a.NonceUsed != nil && a.NonceUsed(e.Admission.Nonce) {
		return entry.Signature{}, fmt.Errorf("%w: %s", ErrNonceReused, e.Admission.Nonce)
	}
	if err := a.checkSelfAdmission(e); err != nil {
		return entry.Signature{}, err
	}
	signed := e
	if err := entry.SignEd25519(&signed, entry.Signer{Kind: entry.SignerNode, ID: a.Node}, a.NodeKey); err != nil {
		return entry.Signature{}, err
	}
	return signed.Signatures[len(signed.Signatures)-1], nil
}

// ownChainHead returns the head of the admitting node's own checkpoint chain
// (the key in NodeKey), so that the chain of a retired key, for example one
// restored from an older backup, never moves the window of the current key.
// An admitter with no valid node key falls back to the newest checkpoint of
// any key.
func (a *Admitter) ownChainHead() (*Checkpoint, error) {
	if len(a.NodeKey) == ed25519.PrivateKeySize {
		return a.Log.latestFor(a.NodeKey.Public().(ed25519.PublicKey))
	}
	return a.Log.latestCheckpoint()
}

// checkWindow refuses when the admitting node's latest checkpoint sequence
// number (on its own chain) exceeds s+K.
func (a *Admitter) checkWindow(s uint64) error {
	last, err := a.ownChainHead()
	if err != nil {
		return err
	}
	if last != nil && last.Seq > s+a.k() {
		return fmt.Errorf("%w: latest checkpoint %d, ticket %d, window %d", ErrWindowClosed, last.Seq, s, a.k())
	}
	return nil
}

// checkSelfAdmission refuses entries of the self-admission kinds that target
// the admitting node, unless the entry is signed by the sheet and carries a
// self_admission marker in its body.
func (a *Admitter) checkSelfAdmission(e entry.Entry) error {
	if !selfAdmissionKinds[e.Kind] || !a.targetsSelf(e) {
		return nil
	}
	if sheetSigned(e) && selfAdmissionMarker(e) {
		return nil
	}
	return fmt.Errorf("%w: kind %s targets node %s", ErrSelfAdmission, e.Kind, a.Node)
}

// targetsSelf reports whether the entry body names the admitting node, either
// through a "node" field or through a "removed" list.
func (a *Admitter) targetsSelf(e entry.Entry) bool {
	if len(e.Body) == 0 {
		return false
	}
	var body struct {
		Node    string   `json:"node"`
		Removed []string `json:"removed"`
	}
	if err := json.Unmarshal(e.Body, &body); err != nil {
		return false
	}
	if body.Node == a.Node {
		return true
	}
	for _, n := range body.Removed {
		if n == a.Node {
			return true
		}
	}
	return false
}

// sheetSigned reports whether any signature is by the sheet.
func sheetSigned(e entry.Entry) bool {
	for _, s := range e.Signatures {
		if s.Signer.Kind == entry.SignerSheet {
			return true
		}
	}
	return false
}

// selfAdmissionMarker reports whether the body carries "self_admission": true.
func selfAdmissionMarker(e entry.Entry) bool {
	if len(e.Body) == 0 {
		return false
	}
	var body struct {
		SelfAdmission bool `json:"self_admission"`
	}
	if err := json.Unmarshal(e.Body, &body); err != nil {
		return false
	}
	return body.SelfAdmission
}

// AdmissionCheckpoint returns the sequence number of the node's first saved
// checkpoint whose heads cover entryHash. An entry is covered when its hash
// is a head, or when a head cites it directly or through its descendants
// (following parents, including the parents of admission blocks). ok is false
// when no saved checkpoint covers the entry.
func (a *Admitter) AdmissionCheckpoint(entryHash string) (seq uint64, ok bool) {
	if a.Log == nil {
		return 0, false
	}
	cps, err := a.reader().Checkpoints()
	if err != nil || len(cps) == 0 {
		return 0, false
	}
	desc, err := a.descendants(entryHash)
	if err != nil {
		return 0, false
	}
	for _, c := range cps {
		for _, h := range c.Heads {
			if desc[h] {
				return c.Seq, true
			}
		}
	}
	return 0, false
}

// descendants returns the set of hashes reachable from entryHash by following
// citation edges upwards: the entry itself plus every entry that cites it,
// directly or transitively.
func (a *Admitter) descendants(entryHash string) (map[string]bool, error) {
	children := map[string][]string{}
	rows, err := a.Log.db.Query("SELECT hash, bytes FROM entries")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var hash string
		var raw []byte
		if err := rows.Scan(&hash, &raw); err != nil {
			return nil, err
		}
		var e struct {
			Parents   []string `json:"parents"`
			Admission *struct {
				Parents []string `json:"admission"`
			} `json:"admission"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			continue
		}
		for _, p := range e.Parents {
			children[p] = append(children[p], hash)
		}
		if e.Admission != nil {
			for _, p := range e.Admission.Parents {
				children[p] = append(children[p], hash)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	seen := map[string]bool{entryHash: true}
	queue := []string{entryHash}
	for len(queue) > 0 {
		h := queue[0]
		queue = queue[1:]
		for _, c := range children[h] {
			if !seen[c] {
				seen[c] = true
				queue = append(queue, c)
			}
		}
	}
	return seen, nil
}

// VerifyAdmission checks the admission rules for an authority entry:
//
//   - an entry with no admission block is ErrNoAdmission;
//   - an author signature must verify over the entry hash, so changing the
//     nonce, the parents or the checkpoint sequence after signing breaks it
//     (entry.ErrBadSignature);
//   - the admission window must still be open: the node's latest checkpoint
//     sequence number must not exceed the ticket's plus K (ErrWindowClosed);
//   - the nonce must not already be used by another entry (ErrNonceReused);
//   - a self-admission entry must be sheet-signed and marked (ErrSelfAdmission).
func (a *Admitter) VerifyAdmission(e entry.Entry, authorPub ed25519.PublicKey) error {
	if e.Admission == nil {
		return ErrNoAdmission
	}
	if len(authorPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: bad author public key", entry.ErrBadSignature)
	}
	verified := false
	for _, s := range e.Signatures {
		if err := entry.VerifyEd25519(e, s, authorPub); err == nil {
			verified = true
			break
		}
	}
	if !verified {
		return fmt.Errorf("%w: no author signature covers the admission fields", entry.ErrBadSignature)
	}
	if err := a.checkWindow(e.Admission.CheckpointSeq); err != nil {
		return err
	}
	if a.NonceUsed != nil && a.NonceUsed(e.Admission.Nonce) {
		return fmt.Errorf("%w: %s", ErrNonceReused, e.Admission.Nonce)
	}
	return a.checkSelfAdmission(e)
}
