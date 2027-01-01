package fold

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

// Entry kinds of this file.
const (
	kindGenesis         = genesis.Kind
	KindGenesis         = genesis.Kind
	KindPrincipalCreate = "principal.create"
	KindNodeEnrol       = "node.enrol"
)

func init() {
	registerKind(kindGenesis, applyGenesis)
	registerKind(KindPrincipalCreate, applyPrincipalCreate)
	registerKind(KindNodeEnrol, applyNodeEnrol)
}

// PrincipalCreateBody is the body of principal.create.
type PrincipalCreateBody struct {
	ID                string `json:"id"`
	AccountType       string `json:"account_type"`
	Rank              string `json:"rank"`
	DisplayNameOpaque string `json:"display_name_opaque"`
}

// NodeEnrolBody is the body of node.enrol: the node's Ed25519 public key as 64
// lower case hex characters, and its tier.
type NodeEnrolBody struct {
	Key  string `json:"key"`
	Tier string `json:"tier"`
}

// decodeStrict decodes raw into v, refusing unknown fields and trailing data.
func decodeStrict(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidBody, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: data after the body", ErrInvalidBody)
	}
	return nil
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// author resolves the entry's signer to an active credential and its
// principal. The credential must have become active in the entry's causal past
// (authority is evaluated at the entry's admitted parents).
func (st *State) author(e entry.Entry) (*Principal, *Credential, error) {
	if e.Signer.Kind != entry.SignerCredential {
		return nil, nil, fmt.Errorf("%w: signer must be a passkey credential", ErrNotAuthorized)
	}
	c := st.Credentials[e.Signer.ID]
	if c == nil || c.Status != CredActive {
		return nil, nil, fmt.Errorf("%w: signer is not an active credential", ErrNotAuthorized)
	}
	if c.ActivatedBy != st.Genesis && !st.isAncestor(c.ActivatedBy, depsOf(e)) {
		return nil, nil, fmt.Errorf("%w: credential is not active in the entry's causal past", ErrNotAuthorized)
	}
	p := st.Principals[c.Principal]
	if p == nil {
		return nil, nil, fmt.Errorf("%w: credential has no principal", ErrNotAuthorized)
	}
	if p.CreatedIn != st.Genesis && !st.isAncestor(p.CreatedIn, depsOf(e)) {
		return nil, nil, fmt.Errorf("%w: author is not in the entry's causal past", ErrNotAuthorized)
	}
	return p, c, nil
}

// soloTop reports whether p may apply a pending-class change at once: in Gate
// 2 (solo mode) that is the owner, for whom no eligible approver exists.
func (st *State) soloTop(p *Principal) bool {
	return st.Mode == genesis.ModeSolo && p.ID == st.Owner && p.AccountType == AccountHuman
}

func applyGenesis(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b genesis.Body
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if err := genesis.Validate(b); err != nil {
		return nil, err
	}
	if e.Household != b.Household || e.Signer != genesis.OwnerSigner(b) || e.SignerSeq != 1 || e.PrevSignerHash != "" || e.Admission != nil {
		return nil, fmt.Errorf("%w: not a genesis envelope", ErrInvalidBody)
	}
	st.Household = b.Household
	st.Genesis = hash
	st.Owner = b.Owner.ID
	st.Mode = b.Mode
	st.Policy = b.Policy
	st.Quorum = append([]string{}, b.Quorum...)
	st.Sheet = b.Sheet
	st.Principals[b.Owner.ID] = &Principal{ID: b.Owner.ID, AccountType: AccountHuman, Rank: RankOwner, CreatedIn: hash}
	st.Credentials[b.OwnerCredential.ID] = &Credential{
		ID: b.OwnerCredential.ID, Principal: b.Owner.ID, PubCOSE: b.OwnerCredential.PubCOSE,
		Alg: b.OwnerCredential.Alg, Status: CredActive, AddedBy: hash, ActivatedBy: hash,
	}
	st.Nodes[b.FirstNode.Key] = &Node{Key: b.FirstNode.Key, Tier: b.FirstNode.Tier, EnrolledIn: hash}
	return []Event{{Kind: EventGenesis, Principal: b.Owner.ID, Subject: b.Household}}, nil
}

func applyPrincipalCreate(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b PrincipalCreateBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.AccountType != AccountHuman || !RankAtLeast(author.Rank, RankAdult) {
		return nil, fmt.Errorf("%w: only an adult human may create a principal", ErrNotAuthorized)
	}
	if b.ID == "" {
		return nil, fmt.Errorf("%w: empty principal id", ErrInvalidBody)
	}
	pendingClass := false
	switch b.AccountType {
	case AccountAgent:
		if b.Rank != RankAgent {
			return nil, fmt.Errorf("%w: an agent has rank %q", ErrInvalidBody, RankAgent)
		}
	case AccountHuman:
		switch b.Rank {
		case RankAdmin, RankAdult:
			pendingClass = true // can approve or recover: a pending change (plan 3.4)
		case RankOwner, RankCoOwner:
			return passMulti(st, MultiOwnership, e, hash, "ownership changes")
		case RankConverted, RankMinor:
			if Multi(st) && !TemplateAllows(st, FeatureHousehold) {
				return nil, fmt.Errorf("%w: household ranks", ErrNotInTemplate)
			}
			return passMulti(st, MultiHouseholdRank, e, hash, "household ranks")
		default:
			return nil, fmt.Errorf("%w: unknown human rank %q", ErrInvalidBody, b.Rank)
		}
		if !RankAtLeast(author.Rank, b.Rank) {
			return nil, fmt.Errorf("%w: cannot create above one's own rank", ErrNotAuthorized)
		}
	default:
		return nil, fmt.Errorf("%w: account type %q", ErrInvalidBody, b.AccountType)
	}
	if pendingClass && !st.soloTop(author) {
		// Someone other than the sole top admin needs a peer's approval.
		return passMulti(st, MultiPeerApproval, e, hash, "creating an adult needs peer approval")
	}
	events, err := st.createPrincipal(author.ID, b, hash)
	if err != nil {
		return nil, err
	}
	if pendingClass {
		events = append(events, Event{Kind: EventSoloApplied, Principal: author.ID, Subject: b.ID})
	}
	return events, nil
}

// createPrincipal creates the principal of b, by author, in entry in (the
// creation, or the approval of a pending creation, G3-31).
func (st *State) createPrincipal(author string, b PrincipalCreateBody, in string) ([]Event, error) {
	if _, exists := st.Principals[b.ID]; exists {
		return nil, fmt.Errorf("%w: principal id already exists", ErrConflict)
	}
	st.Principals[b.ID] = &Principal{
		ID: b.ID, AccountType: b.AccountType, Rank: b.Rank, DisplayNameOpaque: b.DisplayNameOpaque,
		CreatedBy: author, CreatedIn: in,
	}
	st.CreatedBy[b.ID] = author
	return []Event{{Kind: EventPrincipalCreated, Principal: author, Subject: b.ID}}, nil
}

// enrolNode enrols the node of b, by author, in entry in.
func (st *State) enrolNode(author string, b NodeEnrolBody, in string) ([]Event, error) {
	if _, exists := st.Nodes[b.Key]; exists {
		return nil, fmt.Errorf("%w: node already enrolled", ErrConflict)
	}
	st.Nodes[b.Key] = &Node{Key: b.Key, Tier: b.Tier, EnrolledBy: author, EnrolledIn: in}
	return []Event{{Kind: EventNodeEnrolled, Principal: author, Subject: b.Key}}, nil
}

func applyNodeEnrol(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b NodeEnrolBody
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	author, _, err := st.author(e)
	if err != nil {
		return nil, err
	}
	if author.AccountType != AccountHuman || !RankAtLeast(author.Rank, RankAdult) {
		return nil, fmt.Errorf("%w: only an adult human may enrol a node", ErrNotAuthorized)
	}
	if !isLowerHex(b.Key, 64) {
		return nil, fmt.Errorf("%w: node key must be 64 lower case hex characters", ErrInvalidBody)
	}
	pendingClass := false
	switch b.Tier {
	case TierTrusted:
		pendingClass = true // enrolling a trusted node is a pending change (plan 3.4)
	case TierShared:
	default:
		return nil, fmt.Errorf("%w: tier %q is not available in Gate 2", ErrInvalidBody, b.Tier)
	}
	if pendingClass && !st.soloTop(author) {
		return passMulti(st, MultiPeerApproval, e, hash, "enrolling a trusted node needs peer approval")
	}
	events, err := st.enrolNode(author.ID, b, hash)
	if err != nil {
		return nil, err
	}
	if pendingClass {
		events = append(events, Event{Kind: EventSoloApplied, Principal: author.ID, Subject: b.Key})
	}
	return events, nil
}
