package api

import (
	"encoding/json"
	"errors"
	"sort"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// G4-20 (CONTRACT D119): the production Decider is the committer-backed one.
// It builds the unsigned approval entry, hands its entry hash to the prepare
// route as the challenge, attaches the human's passkey assertion and commits
// the entry through the node's LogCommitter, whose existing verifier checks the
// assertion over wauthn.Challenge(wauthn.EntrySign, hash), the credential's
// status and the sign counter.
//
// The node never authors or signs an approval itself: the only signature on the
// entry is the human's own passkey assertion over the entry hash.
//
// No timers, sleeps or wall-clock reads live in this file (CONTRACT R5).

// approvalEntryKind is the fold kind of an approval the approver is not the
// author of: a peer approval.
const approvalEntryKind = fold.KindPeerApprove

// selfApprovalEntryKind is the fold kind of an approval the author gives to its
// own change when no eligible peer exists.
const selfApprovalEntryKind = fold.KindCredentialApprove

// LogDecider is the production ApprovalPreparer and Decider. It is used by
// pointer, so the interface checks are over the pointer type.
type LogDecider struct {
	state     func() *fold.State
	committer ApprovalCommitter
	envelopes ApprovalEnvelopes
}

// ApprovalEnvelopes gives the envelope (household, signer sequence, previous signer hash and parents) of the next
// entry a signer authors, read from the log as it is now. *authlog.Log is the production implementation.
type ApprovalEnvelopes interface {
	NextEnvelope(signer entry.Signer) (authlog.Envelope, error)
}

// NewLogDecider returns the production preparer over state and committer.
func NewLogDecider(state func() *fold.State, committer ApprovalCommitter, envelopes ApprovalEnvelopes) *LogDecider {
	return &LogDecider{state: state, committer: committer, envelopes: envelopes}
}

var _ ApprovalPreparer = (*LogDecider)(nil)
var _ ApprovalBuilder = (*LogDecider)(nil)
var _ Decider = (*LogDecider)(nil)

// BuildApproval builds the unsigned approval entry of a pending change.
func (d *LogDecider) BuildApproval(in PrepareApprovalInput) (PrepareApprovalResult, error) {
	st := d.state()
	if st == nil {
		return PrepareApprovalResult{}, errors.New("api: no fold state to prepare an approval against")
	}
	p := st.Pending[in.Pending]
	if p == nil || p.Status != fold.PendingOpen {
		return PrepareApprovalResult{}, ErrPrepareNotPending
	}
	credID, ok := activeCredentialOf(st, in.Approver)
	if !ok {
		return PrepareApprovalResult{}, ErrPrepareNoCredential
	}
	// The fold's own rule decides the kind: the author's own passkey when no
	// eligible peer exists, a peer approval otherwise.
	kind := approvalEntryKind
	view := fold.HeadView(st)
	if in.Approver == p.Author && !anyEligibleApprover(view, p) {
		kind = selfApprovalEntryKind
	}
	var body json.RawMessage
	var err error
	if kind == selfApprovalEntryKind {
		body, err = json.Marshal(fold.TargetBody{Target: in.Pending})
	} else {
		body, err = json.Marshal(fold.PeerApproveBody{Pending: in.Pending})
	}
	if err != nil {
		return PrepareApprovalResult{}, err
	}
	if d.envelopes == nil {
		return PrepareApprovalResult{}, errors.New("api: no log to read the next envelope from")
	}
	signer := entry.Signer{Kind: entry.SignerCredential, ID: credID}
	env, err := d.envelopes.NextEnvelope(signer)
	if err != nil {
		return PrepareApprovalResult{}, err
	}
	parents := env.Parents
	if parents == nil {
		parents = []string{}
	}
	e := entry.Entry{V: 1, Kind: kind, Household: env.Household, Signer: signer, SignerSeq: env.SignerSeq,
		PrevSignerHash: env.PrevSignerHash, Parents: parents, Body: body}
	hash, err := entry.Hash(e)
	if err != nil {
		return PrepareApprovalResult{}, err
	}
	return PrepareApprovalResult{Entry: e, Hash: hash, Credential: credID}, nil
}

// Prepare builds the unsigned approval entry and binds it to a prepare id.
func (d *LogDecider) Prepare(approver, entryHash string) (preparedApproval, error) {
	return preparedApproval{}, errors.New("api: the preparer prepares through the prepare route")
}

// Commit attaches the human's assertion and commits the prepared entry.
func (d *LogDecider) Commit(p preparedApproval, assertion VerifiedAssertion) (string, error) {
	if d.committer == nil {
		return "", errors.New("api: no committer to commit the approval with")
	}
	if assertion.CredentialID != p.Credential {
		return "", ErrPrepareCredential
	}
	sig, err := PasskeySignature(p.Credential, assertion.ClientDataJSON, assertion.AuthenticatorData, assertion.Signature)
	if err != nil {
		return "", err
	}
	e := p.Entry
	e.Signatures = append(append([]entry.Signature{}, e.Signatures...), sig)
	hash, _, err := d.committer.Commit(e)
	if err != nil {
		return "", ErrPrepareConflict
	}
	return hash, nil
}

// DropSession is a no-op for the preparer: the prepared-entry table holds the
// entries, and the session registry drops them through it.
func (d *LogDecider) DropSession(string) {}

// Decide commits a verified approval of entry by principal. It exists so the
// Decider interface still has a production implementation; the prepare route is
// the path that issues the entry-hash challenge.
func (d *LogDecider) Decide(principal, decision, entryHash string, assertion VerifiedAssertion) error {
	if decision != "approve" {
		return ErrPrepareNotPending
	}
	st := d.state()
	if st == nil {
		return errors.New("api: no fold state to decide against")
	}
	res, err := d.BuildApproval(PrepareApprovalInput{Approver: principal, Pending: entryHash})
	if err != nil {
		return err
	}
	if res.Hash != entryHash {
		return ErrPrepareConflict
	}
	_, err = d.Commit(preparedApproval{
		Principal:  principal,
		Pending:    entryHash,
		Credential: res.Credential,
		Entry:      res.Entry,
		Hash:       res.Hash,
	}, assertion)
	return err
}

// activeCredentialOf returns the approver's active credential: the lowest
// credential id of the principal that the fold holds as active. The choice is
// deterministic, so a prepare and its decide always name the same credential.
func activeCredentialOf(st *fold.State, principal string) (string, bool) {
	if st == nil || principal == "" {
		return "", false
	}
	ids := make([]string, 0, len(st.Credentials))
	for id, c := range st.Credentials {
		if c == nil || c.Principal != principal || c.Status != fold.CredActive {
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return "", false
	}
	sort.Strings(ids)
	return ids[0], true
}
