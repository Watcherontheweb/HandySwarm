package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/wauthn"
)

// SessionCertVerifier is the production session.AssertionVerifier for passkey sign-in (G2-45/G2-46): the signing
// page's navigator.credentials.get answer over the session-cert challenge must verify under the public key of an
// ACTIVE credential of the principal the certificate names (session.PrincipalFrom), for the configured RP id with
// the user present and verified, from an allowed origin, and with a sign counter above the last one the node accepted
// for that credential (one counter per credential, shared with entry signatures and unlocks through Counters).
type SessionCertVerifier struct {
	cfg      wauthn.Config
	state    func() *fold.State
	counters *PasskeyVerifier
}

var _ session.AssertionVerifier = (*SessionCertVerifier)(nil)

// ErrSessionCertAssertion refuses a sign-in assertion; the reason is in the wrapped text only.
var ErrSessionCertAssertion = errors.New("api: sign-in assertion refused")

// NewSessionCertVerifier returns the sign-in verifier over the live fold. counters is the process's PasskeyVerifier,
// whose per-credential counter it shares.
func NewSessionCertVerifier(cfg wauthn.Config, state func() *fold.State, counters *PasskeyVerifier) (*SessionCertVerifier, error) {
	if cfg.RPID == "" || len(cfg.Origins) == 0 || state == nil || counters == nil {
		return nil, ErrPasskeyConfig
	}
	cfg.Origins = append([]string(nil), cfg.Origins...)
	return &SessionCertVerifier{cfg: cfg, state: state, counters: counters}, nil
}

// sessionCertAssertion is what the sign-in page submits: {"type":"session-cert","result":{...}}, base64url fields.
type sessionCertAssertion struct {
	Type   string `json:"type"`
	Result struct {
		CredID            string `json:"credId"`
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle"`
	} `json:"result"`
}

// VerifyAssertion implements session.AssertionVerifier.
func (v *SessionCertVerifier) VerifyAssertion(ctx context.Context, challenge, assertion []byte) error {
	principal := session.PrincipalFrom(ctx)
	var a sessionCertAssertion
	if err := json.Unmarshal(assertion, &a); err != nil || a.Type != "session-cert" {
		return fmt.Errorf("%w: malformed", ErrSessionCertAssertion)
	}
	dec := base64.RawURLEncoding.Strict().DecodeString
	rawID, err1 := dec(a.Result.CredID)
	cd, err2 := dec(a.Result.ClientDataJSON)
	ad, err3 := dec(a.Result.AuthenticatorData)
	sig, err4 := dec(a.Result.Signature)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || len(rawID) == 0 || len(sig) == 0 {
		return fmt.Errorf("%w: malformed", ErrSessionCertAssertion)
	}
	credID := base64.RawURLEncoding.EncodeToString(rawID)
	st := v.state()
	if st == nil {
		return fmt.Errorf("%w: no fold state", ErrSessionCertAssertion)
	}
	c := st.Credentials[credID]
	if c == nil || c.Status != fold.CredActive || principal == "" || c.Principal != principal {
		return fmt.Errorf("%w: not an active credential of the principal", ErrSessionCertAssertion)
	}
	key, err := wauthn.ParseKey(c.PubCOSE)
	if err != nil || (c.Alg != 0 && key.Alg != c.Alg) {
		return fmt.Errorf("%w: credential key", ErrSessionCertAssertion)
	}
	count, err := wauthn.VerifyAssertion(v.cfg, wauthn.AssertionInput{ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig,
		ExpectedChallenge: challenge}, wauthn.Credential{Key: key})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSessionCertAssertion, err)
	}
	if err := v.counters.AcceptLive(st.Household, credID, st.Applied, count); err != nil {
		return fmt.Errorf("%w: %v", ErrSessionCertAssertion, err)
	}
	return nil
}
