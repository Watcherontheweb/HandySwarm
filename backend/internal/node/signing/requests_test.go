package signing

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"testing"
)

const (
	testNodeA = "node-a.example"
	testNodeB = "node-b.example"
	testTab1  = "tab-1"
	testTab2  = "tab-2"
)

type fakeClock struct{ now int64 }

func (c *fakeClock) Now() int64       { return c.now }
func (c *fakeClock) Advance(ms int64) { c.now += ms }

type fakePoP struct {
	reject bool
	calls  int
}

func (f *fakePoP) Verify(sessionPub, requestBytes, sig []byte) error {
	f.calls++
	if f.reject {
		return errors.New("rejected")
	}
	want := popSign(sessionPub, requestBytes)
	if len(sig) != len(want) || subtle.ConstantTimeCompare(sig, want) != 1 {
		return errors.New("bad signature")
	}
	return nil
}

func popSign(sessionPub, requestBytes []byte) []byte {
	h := sha256.New()
	h.Write([]byte("shim/test-pop/v1\n"))
	h.Write(sessionPub)
	h.Write([]byte{0})
	h.Write(requestBytes)
	return h.Sum(nil)
}

func newTestStore(c *fakeClock, ttl int64) *Store {
	return NewStoreWithTTL(c.Now, rand.Reader, &fakePoP{}, ttl)
}

func openRequest(t *testing.T, s *Store, pub []byte, node string, entry []byte) (string, string) {
	t.Helper()
	id, nonce, err := s.Open(pub, node, entry, popSign(pub, RequestBytes(pub, node, entry)))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if id == "" || nonce == "" {
		t.Fatalf("Open returned empty id or nonce")
	}
	return id, nonce
}

var testEntry = []byte("canonical entry bytes for node-a.example")
var testPub = []byte("session-pub-owner-1")

func TestG2SigningCore_HappyPath(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)

	id, nonce := openRequest(t, s, testPub, testNodeA, testEntry)
	if len(nonce) != nonceBytes*2 {
		t.Fatalf("nonce is not 256 bits: %d", len(nonce))
	}

	cred, err := s.Exchange(nonce, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if cred == "" {
		t.Fatal("empty credential")
	}

	view, err := s.Request(cred, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if view.RequestID != id {
		t.Fatalf("request id mismatch")
	}
	if string(view.Entry) != string(testEntry) {
		t.Fatalf("entry mismatch")
	}
	if view.Confirm != confirm6(testEntry, id) {
		t.Fatalf("confirm code mismatch")
	}
	if len(view.Confirm) != confirmLen {
		t.Fatalf("confirm code length %d", len(view.Confirm))
	}
	if view.NotAfterMs != 6000 {
		t.Fatalf("NotAfterMs = %d", view.NotAfterMs)
	}
}

func TestG2SigningCore_SameTabRePOSTReturnsSameCredential(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)
	_, nonce := openRequest(t, s, testPub, testNodeA, testEntry)

	first, err := s.Exchange(nonce, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	for i := 0; i < 3; i++ {
		again, err := s.Exchange(nonce, testNodeA, testTab1)
		if err != nil {
			t.Fatalf("repeat Exchange: %v", err)
		}
		if again != first {
			t.Fatal("repeat exchange changed the credential")
		}
	}
	if _, err := s.Request(first, testNodeA, testTab1); err != nil {
		t.Fatalf("Request after repeat: %v", err)
	}
}

func TestG2SigningCore_OtherTabGetsNoCredential(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)
	_, nonce := openRequest(t, s, testPub, testNodeA, testEntry)

	cred, err := s.Exchange(nonce, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}

	if _, err := s.Exchange(nonce, testNodeA, testTab2); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("other tab: err = %v", err)
	}
	if _, err := s.Request(cred, testNodeA, testTab2); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("other tab request: err = %v", err)
	}
	if _, err := s.Request(cred, testNodeA, testTab1); err != nil {
		t.Fatalf("original tab lost its credential: %v", err)
	}
}

func TestG2SigningCore_OtherClientNodeGetsNoCredential(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)
	_, nonce := openRequest(t, s, testPub, testNodeA, testEntry)

	cred, err := s.Exchange(nonce, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if _, err := s.Exchange(nonce, testNodeB, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("other node exchange: err = %v", err)
	}
	if _, err := s.Request(cred, testNodeB, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("other node request: err = %v", err)
	}
	if _, err := s.Request(cred, testNodeA, testTab1); err != nil {
		t.Fatalf("own node lost its credential: %v", err)
	}
}

func TestG2SigningCore_WrongClientNodeDoesNotConsumeNonce(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)
	_, nonce := openRequest(t, s, testPub, testNodeA, testEntry)

	if _, err := s.Exchange(nonce, testNodeB, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("err = %v", err)
	}
	if _, err := s.Exchange(nonce, testNodeA, testTab1); err != nil {
		t.Fatalf("nonce was consumed by the wrong node: %v", err)
	}
}

func TestG2SigningCore_ReplayedNonceIsRefused(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)
	_, nonce := openRequest(t, s, testPub, testNodeA, testEntry)

	cred, err := s.Exchange(nonce, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if err := s.Submit(cred, testNodeA, testTab1, []byte("signed")); !errors.Is(err, nil) {
		t.Fatalf("Submit: %v", err)
	}
	if _, err := s.Exchange(nonce, testNodeA, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("replayed nonce: err = %v", err)
	}
	if _, err := s.Exchange("not-a-nonce", testNodeA, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("unknown nonce: err = %v", err)
	}
}

func TestG2SigningCore_WrongPoPSignatureFailsOpen(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)

	if _, _, err := s.Open(testPub, testNodeA, testEntry, []byte("garbage")); !errors.Is(err, ErrInvalidPoP) {
		t.Fatalf("err = %v", err)
	}
	otherPub := []byte("session-pub-agent-1")
	body := RequestBytes(otherPub, testNodeA, testEntry)
	if _, _, err := s.Open(testPub, testNodeA, testEntry, popSign(otherPub, body)); !errors.Is(err, ErrInvalidPoP) {
		t.Fatalf("signature for another session key: err = %v", err)
	}
	if _, _, err := s.Open(testPub, testNodeB, testEntry, popSign(testPub, RequestBytes(testPub, testNodeA, testEntry))); !errors.Is(err, ErrInvalidPoP) {
		t.Fatalf("signature for another node: err = %v", err)
	}
	if _, _, err := s.Open(nil, testNodeA, testEntry, nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("empty inputs: err = %v", err)
	}
}

func TestG2SigningCore_NonceBoundToSessionKey(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)

	id1, nonce1 := openRequest(t, s, testPub, testNodeA, testEntry)
	otherPub := []byte("session-pub-device-1")
	id2, nonce2 := openRequest(t, s, otherPub, testNodeA, testEntry)
	if id1 == id2 || nonce1 == nonce2 {
		t.Fatal("two opens produced the same id or nonce")
	}

	cred1, err := s.Exchange(nonce1, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Exchange 1: %v", err)
	}
	cred2, err := s.Exchange(nonce2, testNodeA, testTab2)
	if err != nil {
		t.Fatalf("Exchange 2: %v", err)
	}
	if cred1 == cred2 {
		t.Fatal("credentials for two requests are equal")
	}

	v1, err := s.Request(cred1, testNodeA, testTab1)
	if err != nil || v1.RequestID != id1 {
		t.Fatalf("credential 1 moved to another request: %v", err)
	}
	if _, err := s.Request(cred1, testNodeA, testTab2); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("credential 1 used on the other request: err = %v", err)
	}
	v2, err := s.Request(cred2, testNodeA, testTab2)
	if err != nil || v2.RequestID != id2 {
		t.Fatalf("credential 2 mismatch: %v", err)
	}
}

func TestG2SigningCore_CredentialDiesAfterSubmit(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)
	_, nonce := openRequest(t, s, testPub, testNodeA, testEntry)
	cred, err := s.Exchange(nonce, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}

	if err := s.Submit(cred, testNodeA, testTab1, []byte("signed-entry")); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if _, err := s.Request(cred, testNodeA, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("Request after submit: err = %v", err)
	}
	if _, err := s.Exchange(nonce, testNodeA, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("Exchange after submit: err = %v", err)
	}
	if err := s.Submit(cred, testNodeA, testTab1, []byte("signed-entry")); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("double submit: err = %v", err)
	}
	if err := s.Cancel(cred, testNodeA, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("cancel after submit: err = %v", err)
	}
}

func TestG2SigningCore_CredentialDiesAfterCancel(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)
	_, nonce := openRequest(t, s, testPub, testNodeA, testEntry)
	cred, err := s.Exchange(nonce, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}

	if err := s.Cancel(cred, testNodeA, testTab1); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	if _, err := s.Request(cred, testNodeA, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("Request after cancel: err = %v", err)
	}
	if err := s.Submit(cred, testNodeA, testTab1, []byte("signed-entry")); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("submit after cancel: err = %v", err)
	}
	if _, err := s.Exchange(nonce, testNodeA, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("exchange after cancel: err = %v", err)
	}
}

func TestG2SigningCore_ExpiryLiveBeforeDeadAfter(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)
	_, nonce := openRequest(t, s, testPub, testNodeA, testEntry)
	cred, err := s.Exchange(nonce, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}

	clk.Advance(4999)
	if _, err := s.Request(cred, testNodeA, testTab1); err != nil {
		t.Fatalf("live request refused: %v", err)
	}

	clk.Advance(1)
	if _, err := s.Request(cred, testNodeA, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("expired request: err = %v", err)
	}
	if _, err := s.Exchange(nonce, testNodeA, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("expired exchange: err = %v", err)
	}
	if err := s.Cancel(cred, testNodeA, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("expired cancel: err = %v", err)
	}

	clk.Advance(100000)
	if _, err := s.Request(cred, testNodeA, testTab1); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("expired request came back: err = %v", err)
	}
	if err := s.Submit(cred, testNodeA, testTab1, []byte("signed-entry")); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("expired submit: err = %v", err)
	}
}

func TestG2SigningCore_ExpiredRequestCannotBeSubmitted(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 100)
	_, nonce := openRequest(t, s, testPub, testNodeA, testEntry)
	cred, err := s.Exchange(nonce, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	clk.Advance(100)
	if err := s.Submit(cred, testNodeA, testTab1, []byte("signed-entry")); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("err = %v", err)
	}
}

func TestG2SigningCore_ZeroTTLLimitsNothing(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 0)
	_, nonce := openRequest(t, s, testPub, testNodeA, testEntry)
	cred, err := s.Exchange(nonce, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	view, err := s.Request(cred, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if view.NotAfterMs != 0 {
		t.Fatalf("NotAfterMs = %d, want 0", view.NotAfterMs)
	}
	clk.Advance(10_000_000)
	if _, err := s.Request(cred, testNodeA, testTab1); err != nil {
		t.Fatalf("unbounded request refused: %v", err)
	}
}

func TestG2SigningCore_RequestIDsAndNoncesDifferAcrossOpens(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)
	seenIDs := make(map[string]bool)
	seenNonces := make(map[string]bool)
	for i := 0; i < 8; i++ {
		id, nonce := openRequest(t, s, testPub, testNodeA, testEntry)
		if seenIDs[id] {
			t.Fatalf("duplicate request id at %d", i)
		}
		if seenNonces[nonce] {
			t.Fatalf("duplicate nonce at %d", i)
		}
		seenIDs[id] = true
		seenNonces[nonce] = true
	}
}

func TestG2SigningCore_ConfirmCodeIsStableAndEntryBound(t *testing.T) {
	a := confirm6([]byte("entry-a"), "req-1")
	b := confirm6([]byte("entry-a"), "req-1")
	c := confirm6([]byte("entry-b"), "req-1")
	if a != b {
		t.Fatal("confirm code is not stable")
	}
	if a == c {
		t.Fatal("confirm code ignores the entry")
	}
	if len(a) != confirmLen {
		t.Fatalf("confirm length %d", len(a))
	}
}

func TestG2SigningCore_RequestViewEntryIsACopy(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)
	_, nonce := openRequest(t, s, testPub, testNodeA, testEntry)
	cred, err := s.Exchange(nonce, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	view, err := s.Request(cred, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	view.Entry[0] = 'X'
	again, err := s.Request(cred, testNodeA, testTab1)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if string(again.Entry) != string(testEntry) {
		t.Fatal("entry was mutated through the view")
	}
}
