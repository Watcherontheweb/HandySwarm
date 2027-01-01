package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"

	"skeinworks/shim/internal/node/wauthn"
)

// G4-20 (CONTRACT D119): POST /v1/pending/decide verifies the approver's
// passkey assertion over the entry-hash challenge the prepare route issued and
// commits the prepared approval entry. The old approvalChallenge(nonce,
// decision, entry) is gone: the assertion covers the entry hash and nothing
// else, so no path lets an assertion become the human's signature on an entry
// the node did not prepare. ErrDecideNeedsEntryChallenge and the 501 go away.
//
// No timers, sleeps or wall-clock reads live in this file (CONTRACT R5).

// decidePath is the approval endpoint and the proof-of-possession target it is
// bound to.
const decidePath = "/v1/pending/decide"

// decidePoPMethod is the proof-of-possession method label of the decide route.
// The route fixes both the method and the target, so a proof made for another
// endpoint is refused here.
const decidePoPMethod = "POST"

// decideBodyMax caps the request body at 1 MiB.
const decideBodyMax = 1 << 20

// VerifiedAssertion is the human's passkey assertion, already checked by the
// verifier the route was wired with. It carries no secret: only the credential
// id and the assertion bytes the authenticator produced.
type VerifiedAssertion struct {
	CredentialID      string
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
}

// DecideAssertionInput is one passkey assertion as the route hands it to the
// verifier.
type DecideAssertionInput struct {
	CredentialID      string
	AuthenticatorData []byte
	ClientDataJSON    []byte
	Signature         []byte
}

// DecideAssertionVerifier checks that credentialID, an active credential of
// principal, produced a valid assertion over challenge with the user
// verification flag set. The production wiring supplies an adapter over the
// existing PasskeyVerifier; the route writes no second verifier.
type DecideAssertionVerifier interface {
	VerifyDecision(principal, credentialID string, challenge []byte, in DecideAssertionInput) error
}

// Decider turns a verified human decision into the pending change's approval.
// The production implementation is the committer-backed one in
// decide_decider.go; the node itself never authors or signs an approval.
type Decider interface {
	Decide(principal, decision, entry string, assertion VerifiedAssertion) error
}

// DecideConfig wires the decide route.
type DecideConfig struct {
	Service  PendingService
	Verifier DecideAssertionVerifier
	Preparer ApprovalPreparer
	Table    *preparedTable
}

var decideRegistry sync.Map // *Server -> *decideAPI

// RegisterDecide wires cfg into s beside the prepare route. One registry, one
// handler: an unwired server answers 503.
func RegisterDecide(s *Server, cfg DecideConfig) {
	if s == nil {
		return
	}
	table := cfg.Table
	if table == nil {
		if v, ok := prepareRegistry.Load(s); ok {
			// One table per server: what prepare puts in, decide takes out. Without this the two routes
			// held separate tables in the running node and every decide answered unknown_prepare.
			if p, ok := v.(*prepareAPI); ok && p.table != nil {
				table = p.table
			}
		}
	}
	if table == nil {
		table = newPreparedTable(defaultPreparedPerSession)
	}
	decideRegistry.Store(s, &decideAPI{svc: cfg.Service, verifier: cfg.Verifier, preparer: cfg.Preparer, table: table})
}

// DecideHandler returns the decide handler for s, or a handler that answers
// 503 when nothing is wired.
func DecideHandler(s *Server) http.Handler {
	if s != nil {
		if v, ok := decideRegistry.Load(s); ok {
			if a, ok := v.(*decideAPI); ok {
				return a
			}
		}
	}
	return &decideAPI{}
}

type decideAPI struct {
	svc      PendingService
	verifier DecideAssertionVerifier
	preparer ApprovalPreparer
	table    *preparedTable
}

type decideAssertionBody struct {
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
}

type decideBody struct {
	SessionID string              `json:"session_id"`
	Nonce     string              `json:"nonce"`
	Sig       string              `json:"sig"`
	PrepareID string              `json:"prepare_id"`
	Entry     string              `json:"entry"`
	Decision  string              `json:"decision"`
	Assertion decideAssertionBody `json:"assertion"`
}

type decideAnswer struct {
	EntryHash string `json:"entry_hash"`
}

func (a *decideAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePasskeyErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if a.svc == nil || a.verifier == nil || a.preparer == nil || a.table == nil {
		writePasskeyErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if r.URL.Path != decidePath {
		writePasskeyErr(w, http.StatusNotFound, "not_found")
		return
	}
	a.decide(w, r)
}

func (a *decideAPI) decide(w http.ResponseWriter, r *http.Request) {
	var body decideBody
	if e := decodeDecideBody(r, &body); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	if body.SessionID == "" || body.Nonce == "" || body.Sig == "" || body.PrepareID == "" || body.Entry == "" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	// Only "approve" exists in this version (D120).
	if body.Decision != "approve" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	ab := body.Assertion
	if ab.CredentialID == "" || ab.AuthenticatorData == "" || ab.ClientDataJSON == "" || ab.Signature == "" {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	popSig, err := b64decode(body.Sig)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	ad, err := b64decode(ab.AuthenticatorData)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	cdj, err := b64decode(ab.ClientDataJSON)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	sig, err := b64decode(ab.Signature)
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}

	// The session proof of possession is checked first, over the method "POST"
	// and the exact node path of this route, and the nonce is spent once by the
	// service.
	if err := a.svc.VerifyPoP(body.SessionID, body.Nonce, decidePoPMethod, decidePath, popSig); err != nil {
		writePasskeyErr(w, preparePoPStatus(err), preparePoPCode(err))
		return
	}
	principal, ok := a.svc.PendingPrincipal(body.SessionID)
	if !ok || principal == "" {
		writePasskeyErr(w, http.StatusUnauthorized, "session_ended")
		return
	}

	// The prepared entry must belong to this session and principal and name this
	// change. It is single use: spent whether the commit succeeds or fails after
	// the signature check.
	p := a.table.claim(body.PrepareID)
	if p == nil {
		writePasskeyErr(w, http.StatusNotFound, "unknown_prepare")
		return
	}
	if p.Session != body.SessionID || p.Principal != principal || p.Pending != body.Entry {
		writePasskeyErr(w, http.StatusForbidden, "not_allowed")
		return
	}
	if ab.CredentialID != p.Credential {
		writePasskeyErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}

	// User verification must be set in the authenticator data, or nothing is
	// written.
	parsed, err := wauthn.ParseAuthData(ad)
	if err != nil || !wauthn.UserVerified(parsed) {
		writePasskeyErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}

	// The assertion is verified over the entry-hash challenge the prepare route
	// issued. The production verifier checks the challenge, the credential's
	// owner, its status and the sign counter.
	challenge := entrySignChallenge(p.Hash)
	in := DecideAssertionInput{
		CredentialID:      ab.CredentialID,
		AuthenticatorData: ad,
		ClientDataJSON:    cdj,
		Signature:         sig,
	}
	if err := a.verifier.VerifyDecision(principal, in.CredentialID, challenge, in); err != nil {
		writePasskeyErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}

	verified := VerifiedAssertion{
		CredentialID:      in.CredentialID,
		ClientDataJSON:    cdj,
		AuthenticatorData: ad,
		Signature:         sig,
	}
	// The prepared entry is handed to the preparer by value: the table's copy is
	// already spent and out of the table, so a second use is impossible.
	hash, err := a.preparer.Commit(*p, verified)
	if err != nil {
		if errors.Is(err, ErrPrepareConflict) {
			writePasskeyErr(w, http.StatusConflict, "refused")
			return
		}
		writePasskeyErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}
	writeJSON(w, decideAnswer{EntryHash: hash})
}

// decodeDecideBody reads one strict JSON object of at most decideBodyMax bytes.
// Unknown fields are refused with 400.
func decodeDecideBody(r *http.Request, dst any) *passkeyError {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, decideBodyMax))
	if err != nil {
		return &passkeyError{code: "too_large", stat: http.StatusRequestEntityTooLarge}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil || dec.More() {
		return &passkeyError{code: "bad_request", stat: http.StatusBadRequest}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return &passkeyError{code: "bad_request", stat: http.StatusBadRequest}
	}
	return nil
}
