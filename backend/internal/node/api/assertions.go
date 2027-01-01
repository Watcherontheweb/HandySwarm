package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/wauthn"
)

// AlgWebAuthn names a passkey signature on an entry. Signature.Sig is the assertion signature and Signature.Client
// is a PasskeyAssertion record.
const AlgWebAuthn = "webauthn"

// PasskeyAssertion is the client record (entry.Signature.Client) of a passkey signature: what the browser returned
// from navigator.credentials.get for the challenge wauthn.Challenge(wauthn.EntrySign, entry hash).
type PasskeyAssertion struct {
	ClientDataJSON    []byte `json:"client_data_json"`
	AuthenticatorData []byte `json:"authenticator_data"`
}

// PasskeySignature builds the entry signature of credential credID from an assertion.
func PasskeySignature(credID string, clientDataJSON, authenticatorData, sig []byte) (entry.Signature, error) {
	rec, err := json.Marshal(PasskeyAssertion{ClientDataJSON: clientDataJSON, AuthenticatorData: authenticatorData})
	if err != nil {
		return entry.Signature{}, err
	}
	return entry.Signature{Signer: entry.Signer{Kind: entry.SignerCredential, ID: credID}, Alg: AlgWebAuthn, Sig: append([]byte{}, sig...), Client: rec}, nil
}

// StateAssertionVerifier is an entry.AssertionVerifier that also reads the fold state the entry is folded into.
// SignatureVerifier uses it for credential signers when the injected verifier implements it.
type StateAssertionVerifier interface {
	entry.AssertionVerifier
	VerifyEntrySignatureAt(st *fold.State, e entry.Entry, hash string, s entry.Signature) error
}

// Errors of the passkey verifier. All of them are entry.ErrBadSignature as well.
var (
	ErrPasskeyRecord   = fmt.Errorf("%w: malformed passkey signature", entry.ErrBadSignature)
	ErrPasskeyInactive = fmt.Errorf("%w: the credential is not active", entry.ErrBadSignature)
	ErrPasskeyCounter  = fmt.Errorf("%w: the sign counter did not increase", entry.ErrBadSignature)
	ErrPasskeyNoState  = fmt.Errorf("%w: a passkey signature outside genesis needs the fold state", entry.ErrBadSignature)
	ErrPasskeyConfig   = errors.New("api: the passkey verifier needs an RP id and at least one origin")
)

// counterAt is the sign counter an accepted assertion presented, at the fold position (State.Applied before the
// entry) of the entry it signed.
type counterAt struct {
	pos   uint64
	count uint32
}

// PasskeyVerifier is the production entry.AssertionVerifier over wauthn. A passkey signature on an entry must:
// verify under the credential's public key (signature); carry authenticator data for the configured RP id (RP id)
// with the user present and verified flags (UV); answer the entry-sign challenge over the entry hash from an allowed
// origin as a webauthn.get (challenge); be by a credential the fold holds as active, or for genesis the owner
// credential in its body (active credential); and present a sign counter above the last one accepted for the
// credential whenever either is non-zero (counter).
//
// The counter is not part of the fold state, so it is kept here, and only as a function of the log order: each
// accepted counter is recorded with the fold position it was accepted at, keyed by household and credential, and an
// entry at position p is compared with the last record below p. Before checking at p every record at p or later is
// dropped, so a trial fold followed by the live fold of the same entry, a refused entry followed by another entry at
// the same position, and a replay of the log from the start all see exactly the records the log prefix produced.
// Acceptance therefore depends only on the entries folded before, as the rest of the fold does. The records grow by
// one per accepted passkey-signed entry and are held in memory; a restart rebuilds them by folding the log. Safe
// for concurrent use.
type PasskeyVerifier struct {
	cfg      wauthn.Config
	mu       sync.Mutex
	counters map[string][]counterAt
	// live are the counters of assertions that sign no entry (sign-in, unlock), each with the fold position it was
	// accepted at. An entry at position p must beat every live counter accepted at a position up to p, so one
	// counter per credential covers entry signatures, sign-ins and unlocks alike (an assertion replayed from one
	// to another is refused). An entry folded before a live assertion (position below it) never sees it, so a replay
	// of the log still depends only on the log.
	live map[string][]counterAt
}

var _ StateAssertionVerifier = (*PasskeyVerifier)(nil)

// NewPasskeyVerifier returns the verifier for the signing hostname's relying party.
func NewPasskeyVerifier(cfg wauthn.Config) (*PasskeyVerifier, error) {
	if cfg.RPID == "" || len(cfg.Origins) == 0 {
		return nil, ErrPasskeyConfig
	}
	cfg.Origins = append([]string(nil), cfg.Origins...)
	return &PasskeyVerifier{cfg: cfg, counters: map[string][]counterAt{}, live: map[string][]counterAt{}}, nil
}

// VerifyEntrySignature implements entry.AssertionVerifier without a fold state. Only a genesis can be checked this
// way: its credential is the owner credential in its body, and it is folded at position 0.
func (v *PasskeyVerifier) VerifyEntrySignature(e entry.Entry, hash string, s entry.Signature) error {
	if e.Kind != genesis.Kind {
		return ErrPasskeyNoState
	}
	var b genesis.Body
	if err := json.Unmarshal(e.Body, &b); err != nil || b.OwnerCredential.ID == "" || s.Signer.ID != b.OwnerCredential.ID {
		return ErrPasskeyInactive
	}
	return v.verify(e.Household, 0, b.OwnerCredential.PubCOSE, b.OwnerCredential.Alg, hash, s)
}

// VerifyEntrySignatureAtWithConfig verifies a passkey entry signature using cfg
// instead of v.cfg, while sharing v's active-credential check and sign counter
// history. Local-only loopback mode uses this for strictly validated localhost origins.
func (v *PasskeyVerifier) VerifyEntrySignatureAtWithConfig(cfg wauthn.Config, st *fold.State, e entry.Entry, hash string, s entry.Signature) error {
	if e.Kind == genesis.Kind {
		var b genesis.Body
		if err := json.Unmarshal(e.Body, &b); err != nil || b.OwnerCredential.ID == "" || s.Signer.ID != b.OwnerCredential.ID {
			return ErrPasskeyInactive
		}
		return v.verifyWithConfig(cfg, e.Household, 0, b.OwnerCredential.PubCOSE, b.OwnerCredential.Alg, hash, s)
	}
	if st == nil {
		return ErrPasskeyNoState
	}
	if e.Kind == fold.KindCredentialAdd && s.Signer.Kind == entry.SignerCredential && s.Signer == e.Signer {
		if _, known := st.Credentials[s.Signer.ID]; !known {
			var b fold.CredentialAddBody
			if err := json.Unmarshal(e.Body, &b); err != nil || b.CredentialID == "" || b.CredentialID != s.Signer.ID {
				return ErrPasskeyInactive
			}
			return v.verifyWithConfig(cfg, st.Household, st.Applied, b.PubCOSE, b.Alg, hash, s)
		}
	}
	c := st.Credentials[s.Signer.ID]
	if c == nil || c.Status != fold.CredActive || s.Signer.Kind != entry.SignerCredential {
		return ErrPasskeyInactive
	}
	return v.verifyWithConfig(cfg, st.Household, st.Applied, c.PubCOSE, c.Alg, hash, s)
}

// VerifyEntrySignatureAt implements StateAssertionVerifier.
func (v *PasskeyVerifier) VerifyEntrySignatureAt(st *fold.State, e entry.Entry, hash string, s entry.Signature) error {
	if e.Kind == genesis.Kind {
		return v.VerifyEntrySignature(e, hash, s)
	}
	if st == nil {
		return ErrPasskeyNoState
	}
	if e.Kind == fold.KindCredentialAdd && s.Signer.Kind == entry.SignerCredential && s.Signer == e.Signer {
		if _, known := st.Credentials[s.Signer.ID]; !known {
			return v.verifyNewCredential(st, e, hash, s)
		}
	}
	c := st.Credentials[s.Signer.ID]
	if c == nil || c.Status != fold.CredActive || s.Signer.Kind != entry.SignerCredential {
		return ErrPasskeyInactive
	}
	return v.verify(st.Household, st.Applied, c.PubCOSE, c.Alg, hash, s)
}

// verifyNewCredential checks the self-signature of a credential.add: the new credential is not active yet, so
// the key that proves possession is the one the entry's own body adds. The signature gives the entry no power: the
// credential stays pending until an eligible approver approves it. A credential id the fold already knows takes the ordinary path, which needs it active.
func (v *PasskeyVerifier) verifyNewCredential(st *fold.State, e entry.Entry, hash string, s entry.Signature) error {
	var b fold.CredentialAddBody
	if err := json.Unmarshal(e.Body, &b); err != nil || b.CredentialID == "" || b.CredentialID != s.Signer.ID {
		return ErrPasskeyInactive
	}
	return v.verify(st.Household, st.Applied, b.PubCOSE, b.Alg, hash, s)
}

func (v *PasskeyVerifier) verify(household string, pos uint64, pubCOSE []byte, alg int, hash string, s entry.Signature) error {
	return v.verifyWithConfig(v.cfg, household, pos, pubCOSE, alg, hash, s)
}

func (v *PasskeyVerifier) verifyWithConfig(cfg wauthn.Config, household string, pos uint64, pubCOSE []byte, alg int, hash string, s entry.Signature) error {
	if s.Alg != AlgWebAuthn || len(s.Sig) == 0 {
		return ErrPasskeyRecord
	}
	var rec PasskeyAssertion
	if err := json.Unmarshal(s.Client, &rec); err != nil || len(rec.ClientDataJSON) == 0 || len(rec.AuthenticatorData) == 0 {
		return ErrPasskeyRecord
	}
	key, err := wauthn.ParseKey(pubCOSE)
	if err != nil || (alg != 0 && key.Alg != alg) {
		return ErrPasskeyRecord
	}
	count, err := wauthn.VerifyAssertion(cfg, wauthn.AssertionInput{
		ClientDataJSON:    rec.ClientDataJSON,
		AuthenticatorData: rec.AuthenticatorData,
		Signature:         s.Sig,
		ExpectedChallenge: wauthn.Challenge(wauthn.EntrySign, []byte(hash)),
	}, wauthn.Credential{Key: key})
	if err != nil {
		return fmt.Errorf("%w: %v", entry.ErrBadSignature, err)
	}
	return v.advance(household+"\x00"+s.Signer.ID, pos, count)
}

// advance applies the counter rule at pos and records count.
func (v *PasskeyVerifier) advance(k string, pos uint64, count uint32) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	recs := v.counters[k]
	i := sort.Search(len(recs), func(i int) bool { return recs[i].pos >= pos })
	recs = recs[:i]
	var last uint32
	if i > 0 {
		last = recs[i-1].count
	}
	for _, l := range v.live[k] {
		if l.pos <= pos && l.count > last {
			last = l.count
		}
	}
	if (last != 0 || count != 0) && count <= last {
		v.counters[k] = recs
		return ErrPasskeyCounter
	}
	v.counters[k] = append(recs, counterAt{pos: pos, count: count})
	return nil
}

// AcceptLive records the sign counter of a passkey assertion that signs no entry (a sign-in or an unlock) for the
// credential credID of household, at the current fold position pos. It is refused unless the counter is above every
// counter accepted for the credential so far, by an entry or by another live assertion (both zero is allowed: an
// authenticator without a counter).
func (v *PasskeyVerifier) AcceptLive(household, credID string, pos uint64, count uint32) error {
	k := household + "\x00" + credID
	v.mu.Lock()
	defer v.mu.Unlock()
	var last uint32
	for _, r := range v.counters[k] {
		if r.count > last {
			last = r.count
		}
	}
	for _, l := range v.live[k] {
		if l.count > last {
			last = l.count
		}
	}
	if (last != 0 || count != 0) && count <= last {
		return ErrPasskeyCounter
	}
	v.live[k] = append(v.live[k], counterAt{pos: pos, count: count})
	return nil
}
