package authlog

// Multi-node admission (G3-08, plan 4.3): a ticket may come from ANY trusted
// node, and every node verifies an entry admitted by that node against its own
// stored copy of the admitting node's checkpoint chain. Nonce uniqueness is
// household-wide: a nonce used by any stored entry is used.
//
// This file implements fold.CheckpointSource for *Admitter (the fold defines
// the interface because authlog imports fold and never the other way round)
// and holds the checks that need the admitting node's chain:
//
//   - the window: the admitting node's latest checkpoint sequence number must
//     not exceed the ticket's checkpoint sequence plus K (ErrWindowClosed);
//   - backdating: the admission checkpoint must not precede the ticket's
//     checkpoint sequence (ErrBackdatedTicket);
//   - a ticket that cites a checkpoint the admitting node never issued is
//     refused (ErrTicketCheckpointUnknown): the chain checked must hold the
//     ticket's checkpoint, and a chain that has moved past a sequence it never
//     issued contradicts the ticket;
//   - a rogue admitting node cannot fork an honest entry: the author signature
//     covers the admission fields, so changing the parents, the checkpoint
//     sequence or the nonce after signing breaks it (entry.ErrBadSignature).
//
// Nothing here reads a clock: every bound is a checkpoint sequence number.

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/clockconf"
	"skeinworks/shim/internal/node/entry"
)

// Errors reported by the multi-node admission code. Compare with errors.Is.
var (
	// ErrUnknownAdmittingNode reports an admission block that does not name
	// the node whose chain is being checked, or an empty node name.
	ErrUnknownAdmittingNode = errors.New("authlog: unknown admitting node")
	// ErrBackdatedTicket reports an admission checkpoint that precedes the
	// ticket's checkpoint sequence: the entry was placed in the past.
	ErrBackdatedTicket = errors.New("authlog: admission checkpoint precedes the ticket's checkpoint sequence")
	// ErrTicketCheckpointUnknown reports a ticket that cites a checkpoint the
	// admitting node never issued.
	ErrTicketCheckpointUnknown = errors.New("authlog: the ticket cites a checkpoint the admitting node never issued")
)

// Chain returns the admitting node's stored checkpoint chain as clock points,
// in sequence order. It satisfies fold.CheckpointSource together with
// FirstContaining. An unknown node or a store error reads as no points.
func (a *Admitter) Chain(node string) []clockconf.Point {
	chain, err := a.chainFor(node)
	if err != nil || len(chain) == 0 {
		return nil
	}
	return ClockPoints(map[string][]Checkpoint{node: chain})[node]
}

// FirstContaining returns the sequence number of the node's first stored
// checkpoint whose heads cover entryHash. It satisfies fold.CheckpointSource.
func (a *Admitter) FirstContaining(node, entryHash string) (uint64, bool) {
	return a.AdmissionCheckpointOf(entryHash, node)
}

// chainFor returns the stored checkpoints of node: the local chain when node
// is this Admitter's own node, the stored peer chain otherwise.
func (a *Admitter) chainFor(node string) ([]Checkpoint, error) {
	if a.Log == nil || node == "" {
		return nil, errors.New("authlog: no log and no admitting node")
	}
	if node == a.Node {
		return a.reader().Checkpoints()
	}
	return a.Log.PeerChain(node)
}

// AdmissionCheckpointOf returns the sequence number of the first checkpoint of
// admittingNode's chain whose heads cover entryHash. An entry is covered when
// its hash is a head, or when a head cites it directly or through its
// descendants. ok is false when no checkpoint of that node covers the entry.
func (a *Admitter) AdmissionCheckpointOf(entryHash, admittingNode string) (seq uint64, ok bool) {
	if a.Log == nil || admittingNode == "" {
		return 0, false
	}
	chain, err := a.chainFor(admittingNode)
	if err != nil || len(chain) == 0 {
		return 0, false
	}
	desc, err := a.descendants(entryHash)
	if err != nil || len(desc) == 0 {
		return 0, false
	}
	for _, c := range chain {
		for _, h := range c.Heads {
			if desc[h] {
				return c.Seq, true
			}
		}
	}
	return 0, false
}

// NonceUsedHousehold reports whether nonce is already used by a stored entry
// other than the one with hash exceptHash. Nonce uniqueness is household-wide:
// every stored entry is scanned, not only this node's.
func (l *Log) NonceUsedHousehold(nonce, exceptHash string) (bool, error) {
	if l == nil || l.db == nil || nonce == "" {
		return false, nil
	}
	rows, err := l.db.Query("SELECT hash, bytes FROM entries")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var hash string
		var raw []byte
		if err := rows.Scan(&hash, &raw); err != nil {
			return false, err
		}
		if hash == exceptHash {
			continue
		}
		var e struct {
			Admission *struct {
				Nonce string `json:"nonce"`
			} `json:"admission"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			continue
		}
		if e.Admission != nil && e.Admission.Nonce == nonce {
			return true, nil
		}
	}
	return false, rows.Err()
}

// VerifyAdmissionFor checks an entry admitted by admittingNode against that
// node's chain, which the caller passes as chain (Log.PeerChain for a peer,
// the admitting node's own chain for this node's entries):
//
//   - an entry with no admission block is ErrNoAdmission;
//   - the admission block must name the admitting node (ErrUnknownAdmittingNode);
//   - an author signature must verify over the entry hash, so a rogue admitting
//     node that changes the parents, the checkpoint sequence or the nonce of an
//     author-signed entry produces an entry whose author signature fails
//     (entry.ErrBadSignature);
//   - the window must still be open on the admitting node's chain: its latest
//     checkpoint sequence number must not exceed the ticket's plus K
//     (ErrWindowClosed);
//   - the ticket must cite a checkpoint the admitting node issued: a chain that
//     has moved past a sequence it never issued refuses the ticket
//     (ErrTicketCheckpointUnknown);
//   - the nonce must not be used by any stored entry (ErrNonceReused);
//   - a self-admission entry must be sheet-signed and marked
//     (ErrSelfAdmission).
//
// An empty chain is not a refusal: nothing of that node is stored here yet, so
// the entry stays waiting for the chain to arrive.
//
// The local path, Admitter.VerifyAdmission, is unchanged and checks this
// node's own entries against this node's chain.
func (a *Admitter) VerifyAdmissionFor(e entry.Entry, authorPub ed25519.PublicKey, admittingNode string, chain []Checkpoint) error {
	if e.Admission == nil {
		return ErrNoAdmission
	}
	if admittingNode == "" {
		return ErrUnknownAdmittingNode
	}
	if e.Admission.Node != admittingNode {
		return fmt.Errorf("%w: admission names %s, chain checked for %s", ErrUnknownAdmittingNode, e.Admission.Node, admittingNode)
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
	if err := windowFor(chain, e.Admission.CheckpointSeq, a.k()); err != nil {
		return err
	}
	if err := ticketIssued(chain, admittingNode, e.Admission.CheckpointSeq); err != nil {
		return err
	}
	if a.NonceUsed != nil && a.NonceUsed(e.Admission.Nonce) {
		return fmt.Errorf("%w: %s", ErrNonceReused, e.Admission.Nonce)
	}
	if a.Log != nil {
		hash, err := entry.Hash(e)
		if err != nil {
			return err
		}
		used, err := a.Log.NonceUsedHousehold(e.Admission.Nonce, hash)
		if err != nil {
			return err
		}
		if used {
			return fmt.Errorf("%w: %s", ErrNonceReused, e.Admission.Nonce)
		}
	}
	return a.checkSelfAdmission(e)
}

// windowFor refuses when the latest checkpoint sequence number of chain
// exceeds s+K. An empty chain opens the window: nothing is checkpointed yet.
func windowFor(chain []Checkpoint, s, k uint64) error {
	var latest uint64
	have := false
	for _, c := range chain {
		if !have || c.Seq > latest {
			latest, have = c.Seq, true
		}
	}
	if have && latest > s+k {
		return fmt.Errorf("%w: latest checkpoint %d, ticket %d, window %d", ErrWindowClosed, latest, s, k)
	}
	return nil
}

// ticketIssued refuses a ticket that cites a checkpoint the admitting node
// never issued: the chain checked must hold the ticket's checkpoint sequence,
// and a chain that has already moved past a sequence it never issued
// contradicts the ticket. An empty chain refuses nothing: the node's chain may
// still arrive, and the entry then waits.
func ticketIssued(chain []Checkpoint, node string, s uint64) error {
	if len(chain) == 0 {
		return nil
	}
	issued := map[uint64]bool{}
	var latest uint64
	for _, c := range chain {
		issued[c.Seq] = true
		if c.Seq > latest {
			latest = c.Seq
		}
	}
	if issued[s] {
		return nil
	}
	if s < latest {
		return fmt.Errorf("%w: node %s issued no checkpoint %d", ErrTicketCheckpointUnknown, node, s)
	}
	return nil
}

// CheckAdmissionCheckpoint applies the two backdating rules to an admission
// checkpoint already found on the admitting node's chain: it must not precede
// the ticket's checkpoint sequence, and the ticket must cite a checkpoint the
// node issued. seq is the admission checkpoint, ok reports whether one was
// found; a missing one is not a refusal, the entry waits for it.
func CheckAdmissionCheckpoint(chain []Checkpoint, s uint64, seq uint64, ok bool) error {
	if !ok {
		return nil
	}
	if seq < s {
		return fmt.Errorf("%w: admission checkpoint %d, ticket %d", ErrBackdatedTicket, seq, s)
	}
	issued := map[uint64]bool{}
	for _, c := range chain {
		issued[c.Seq] = true
	}
	if !issued[s] {
		return fmt.Errorf("%w: the admitting node issued no checkpoint %d", ErrTicketCheckpointUnknown, s)
	}
	return nil
}
