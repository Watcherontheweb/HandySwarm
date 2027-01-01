package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/wauthn"
)

// G4-20 decide tests. Every refusal rule has its own negative test, and nothing
// is approved by a timer, an agent or the server. No test sleeps or reads the
// wall clock (CONTRACT R5).

func decideAuthData(uv bool) []byte {
	b := make([]byte, 37)
	b[32] = wauthn.FlagUserPresent
	if uv {
		b[32] |= wauthn.FlagUserVerified
	}
	return b
}

func decideState(entryHash, author string) *fold.State {
	st := fold.NewState()
	st.Pending[entryHash] = &fold.PendingChange{
		Entry:   entryHash,
		Kind:    fold.KindCredentialAdd,
		Author:  author,
		Subject: "cred-1",
		Status:  fold.PendingOpen,
	}
	return st
}

// decideFakeVerifier stands in for the adapter over the existing
// PasskeyVerifier: it checks the challenge, the credential's owner, the
// credential's status and the user verification flag.
type decideFakeVerifier struct {
	want   []byte
	owners map[string]string
	status map[string]string
	calls  int
}

func newDecideFakeVerifier(challenge []byte) *decideFakeVerifier {
	return &decideFakeVerifier{
		want:   challenge,
		owners: map[string]string{"cred-1": "coowner-1"},
		status: map[string]string{"cred-1": fold.CredActive},
	}
}

func (v *decideFakeVerifier) VerifyDecision(principal, credentialID string, challenge []byte, in DecideAssertionInput) error {
	v.calls++
	if v.want != nil && !bytes.Equal(challenge, v.want) {
		return errors.New("challenge")
	}
	owner, ok := v.owners[credentialID]
	if !ok || owner != principal {
		return errors.New("credential")
	}
	if v.status[credentialID] != fold.CredActive {
		return errors.New("inactive")
	}
	ad, err := wauthn.ParseAuthData(in.AuthenticatorData)
	if err != nil {
		return err
	}
	if !wauthn.UserVerified(ad) {
		return errors.New("no user verification")
	}
	return nil
}

// decideFakePreparer stands in for the committer-backed preparer.
type decideFakePreparer struct {
	err   error
	calls int
	got   []preparedApproval
	hash  string
}

func (p *decideFakePreparer) Prepare(string, string) (preparedApproval, error) {
	return preparedApproval{}, errors.New("not through this path")
}

func (p *decideFakePreparer) Commit(prepared preparedApproval, _ VerifiedAssertion) (string, error) {
	p.calls++
	p.got = append(p.got, prepared)
	if p.err != nil {
		return "", p.err
	}
	if p.hash != "" {
		return p.hash, nil
	}
	return prepared.Hash, nil
}

func (p *decideFakePreparer) DropSession(string) {}

func decideWired(st *fold.State, svc PendingService, v DecideAssertionVerifier, prep ApprovalPreparer, table *preparedTable) http.Handler {
	return &decideAPI{svc: svc, verifier: v, preparer: prep, table: table}
}

func decideBodyFor(nonce, prepareID, entryHash string) decideBody {
	return decideBody{
		SessionID: "session-1",
		Nonce:     nonce,
		Sig:       b64encode([]byte("pop-signature")),
		PrepareID: prepareID,
		Entry:     entryHash,
		Decision:  "approve",
		Assertion: decideAssertionBody{
			CredentialID:      "cred-1",
			AuthenticatorData: b64encode(decideAuthData(true)),
			ClientDataJSON:    b64encode([]byte("{}")),
			Signature:         b64encode([]byte("assertion-signature")),
		},
	}
}

func decidePost(t *testing.T, h http.Handler, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	switch v := body.(type) {
	case decideBody:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		raw = b
	case string:
		raw = []byte(v)
	default:
		t.Fatalf("unsupported body %T", body)
	}
	r := httptest.NewRequest(http.MethodPost, decidePath, bytes.NewReader(raw))
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, r)
	return rw
}

// decidePrepared puts one prepared entry into the table.
func decidePrepared(t *testing.T, table *preparedTable, sessionID, principal, entryHash, credID, hash string) *preparedApproval {
	t.Helper()
	p := &preparedApproval{
		ID:         "prepare-1",
		Session:    sessionID,
		Principal:  principal,
		Pending:    entryHash,
		Credential: credID,
		Hash:       hash,
	}
	table.put(p)
	return p
}

func TestG4Approve_DecideCommitsApproval(t *testing.T) {
	st := decideState("entry-1", "owner-1")
	svc := newPrepareFakeService(st)
	table := newPreparedTable(defaultPreparedPerSession)
	decidePrepared(t, table, "session-1", "coowner-1", "entry-1", "cred-1", "entry-hash-1")
	v := newDecideFakeVerifier(entrySignChallenge("entry-hash-1"))
	prep := &decideFakePreparer{}
	h := decideWired(st, svc, v, prep, table)
	rw := decidePost(t, h, decideBodyFor("nonce-1", "prepare-1", "entry-1"))
	if rw.Code != http.StatusOK {
		t.Fatalf("got %d, want 200: %s", rw.Code, rw.Body.String())
	}
	if !strings.Contains(rw.Body.String(), `"entry_hash":"entry-hash-1"`) {
		t.Fatalf("body %q has no entry hash", rw.Body.String())
	}
	if prep.calls != 1 {
		t.Fatalf("the preparer ran %d times, want 1", prep.calls)
	}
	// The proof of possession is bound to this route's own method and path.
	if svc.popMethod != "POST" || svc.popTarget != decidePath {
		t.Fatalf("the proof was asked for %q %q", svc.popMethod, svc.popTarget)
	}
}

func TestG4Approve_DecideRefusesMissingUV(t *testing.T) {
	st := decideState("entry-1", "owner-1")
	svc := newPrepareFakeService(st)
	table := newPreparedTable(defaultPreparedPerSession)
	decidePrepared(t, table, "session-1", "coowner-1", "entry-1", "cred-1", "entry-hash-1")
	v := newDecideFakeVerifier(entrySignChallenge("entry-hash-1"))
	prep := &decideFakePreparer{}
	h := decideWired(st, svc, v, prep, table)
	body := decideBodyFor("nonce-1", "prepare-1", "entry-1")
	body.Assertion.AuthenticatorData = b64encode(decideAuthData(false))
	rw := decidePost(t, h, body)
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rw.Code)
	}
	if prep.calls != 0 {
		t.Fatal("the preparer ran without user verification")
	}
}

func TestG4Approve_DecideRefusesWrongCredential(t *testing.T) {
	st := decideState("entry-1", "owner-1")
	svc := newPrepareFakeService(st)
	table := newPreparedTable(defaultPreparedPerSession)
	decidePrepared(t, table, "session-1", "coowner-1", "entry-1", "cred-1", "entry-hash-1")
	v := newDecideFakeVerifier(entrySignChallenge("entry-hash-1"))
	prep := &decideFakePreparer{}
	h := decideWired(st, svc, v, prep, table)
	body := decideBodyFor("nonce-1", "prepare-1", "entry-1")
	body.Assertion.CredentialID = "cred-2"
	rw := decidePost(t, h, body)
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rw.Code)
	}
	if prep.calls != 0 {
		t.Fatal("the preparer ran over another credential")
	}
}

func TestG4Approve_DecideRefusesAssertionOverAnotherHash(t *testing.T) {
	st := decideState("entry-1", "owner-1")
	svc := newPrepareFakeService(st)
	table := newPreparedTable(defaultPreparedPerSession)
	decidePrepared(t, table, "session-1", "coowner-1", "entry-1", "cred-1", "entry-hash-1")
	// The verifier expects the challenge over another hash.
	v := newDecideFakeVerifier(entrySignChallenge("entry-hash-2"))
	prep := &decideFakePreparer{}
	h := decideWired(st, svc, v, prep, table)
	rw := decidePost(t, h, decideBodyFor("nonce-1", "prepare-1", "entry-1"))
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rw.Code)
	}
	if prep.calls != 0 {
		t.Fatal("the preparer ran over the wrong challenge")
	}
}

func TestG4Approve_DecideRefusesOtherSessionsPrepareID(t *testing.T) {
	st := decideState("entry-1", "owner-1")
	svc := newPrepareFakeService(st)
	table := newPreparedTable(defaultPreparedPerSession)
	decidePrepared(t, table, "session-2", "coowner-1", "entry-1", "cred-1", "entry-hash-1")
	v := newDecideFakeVerifier(entrySignChallenge("entry-hash-1"))
	prep := &decideFakePreparer{}
	h := decideWired(st, svc, v, prep, table)
	rw := decidePost(t, h, decideBodyFor("nonce-1", "prepare-1", "entry-1"))
	if rw.Code != http.StatusForbidden {
		t.Fatalf("got %d, want 403", rw.Code)
	}
	if prep.calls != 0 {
		t.Fatal("the preparer ran over another session's prepare id")
	}
}

func TestG4Approve_DecideRefusesUnknownPrepareID(t *testing.T) {
	st := decideState("entry-1", "owner-1")
	svc := newPrepareFakeService(st)
	table := newPreparedTable(defaultPreparedPerSession)
	v := newDecideFakeVerifier(entrySignChallenge("entry-hash-1"))
	prep := &decideFakePreparer{}
	h := decideWired(st, svc, v, prep, table)
	rw := decidePost(t, h, decideBodyFor("nonce-1", "prepare-9", "entry-1"))
	if rw.Code != http.StatusNotFound {
		t.Fatalf("got %d, want 404", rw.Code)
	}
	if prep.calls != 0 {
		t.Fatal("the preparer ran for an unknown prepare id")
	}
}

func TestG4Approve_PreparedEntryIsSingleUse(t *testing.T) {
	st := decideState("entry-1", "owner-1")
	svc := newPrepareFakeService(st)
	table := newPreparedTable(defaultPreparedPerSession)
	decidePrepared(t, table, "session-1", "coowner-1", "entry-1", "cred-1", "entry-hash-1")
	v := newDecideFakeVerifier(entrySignChallenge("entry-hash-1"))
	prep := &decideFakePreparer{}
	h := decideWired(st, svc, v, prep, table)
	if rw := decidePost(t, h, decideBodyFor("nonce-1", "prepare-1", "entry-1")); rw.Code != http.StatusOK {
		t.Fatalf("first call got %d, want 200", rw.Code)
	}
	if rw := decidePost(t, h, decideBodyFor("nonce-2", "prepare-1", "entry-1")); rw.Code != http.StatusNotFound {
		t.Fatalf("second call got %d, want 404", rw.Code)
	}
	if prep.calls != 1 {
		t.Fatalf("the preparer ran %d times, want 1", prep.calls)
	}
}

func TestG4Approve_StaleSignerSeqIs409(t *testing.T) {
	st := decideState("entry-1", "owner-1")
	svc := newPrepareFakeService(st)
	table := newPreparedTable(defaultPreparedPerSession)
	decidePrepared(t, table, "session-1", "coowner-1", "entry-1", "cred-1", "entry-hash-1")
	v := newDecideFakeVerifier(entrySignChallenge("entry-hash-1"))
	prep := &decideFakePreparer{err: ErrPrepareConflict}
	h := decideWired(st, svc, v, prep, table)
	rw := decidePost(t, h, decideBodyFor("nonce-1", "prepare-1", "entry-1"))
	if rw.Code != http.StatusConflict {
		t.Fatalf("got %d, want 409", rw.Code)
	}
}

func TestG4Approve_NothingWrittenOnAnyRefusal(t *testing.T) {
	st := decideState("entry-1", "owner-1")
	svc := newPrepareFakeService(st)
	table := newPreparedTable(defaultPreparedPerSession)
	decidePrepared(t, table, "session-1", "coowner-1", "entry-1", "cred-1", "entry-hash-1")
	v := newDecideFakeVerifier(entrySignChallenge("entry-hash-1"))
	prep := &decideFakePreparer{}
	h := decideWired(st, svc, v, prep, table)
	body := decideBodyFor("nonce-1", "prepare-1", "entry-1")
	body.Assertion.AuthenticatorData = b64encode(decideAuthData(false))
	if rw := decidePost(t, h, body); rw.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rw.Code)
	}
	if prep.calls != 0 {
		t.Fatal("the preparer ran on a refusal")
	}
	if p := st.Pending["entry-1"]; p == nil || p.Status != fold.PendingOpen {
		t.Fatal("the change was approved on a refusal")
	}
}

func TestG4Approve_SessionEndDropsPrepared(t *testing.T) {
	table := newPreparedTable(defaultPreparedPerSession)
	decidePrepared(t, table, "session-1", "coowner-1", "entry-1", "cred-1", "entry-hash-1")
	if table.Len() != 1 {
		t.Fatalf("the table holds %d, want 1", table.Len())
	}
	table.DropSession("session-1")
	if table.Len() != 0 {
		t.Fatalf("the table holds %d after the session ended, want 0", table.Len())
	}
}

func TestG4Approve_NoTimersInDecideFile(t *testing.T) {
	raw, err := os.ReadFile("decide.go")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	src := string(raw)
	for _, bad := range []string{"time.After", "time.Sleep", "time.NewTimer", "time.NewTicker", "time.Tick"} {
		if strings.Contains(src, bad) {
			t.Fatalf("decide.go uses %q", bad)
		}
	}
}
