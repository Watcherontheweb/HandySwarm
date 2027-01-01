// signing_g750_test.go — coverage tests for internal/node/signing (G7-50).
//
// These tests only use the exported surface of the package. They call
// production code and assert documented results or refusals. No sleeps, no
// wall-clock reads (the store clock is injected), no t.Skip, synthetic data
// only. The file compiles with and without -tags devnode because it carries
// no build constraint and touches no devnode-only symbol.
package signing_test

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/signing"
)

// g750ClockMs is the only "time" any test in this file sees. It is injected
// into the signing store as a fixed clock, so nothing reads the wall clock and
// nothing waits.
const g750ClockMs = int64(1700000000000)

// g750Seed is a deterministic byte source used wherever the package asks for
// an io.Reader. It never returns io.EOF, so a store that draws random bytes
// cannot stall or fail on it.
var g750Seed = []byte("g750-deterministic-seed-material-for-tests-only")

func g750FixedClock() func() int64 {
	return func() int64 { return g750ClockMs }
}

func g750Reader() *g750RepeatReader {
	return &g750RepeatReader{data: g750Seed}
}

type g750RepeatReader struct {
	data []byte
	pos  int
}

func (r *g750RepeatReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.pos >= len(r.data) {
		r.pos = 0
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

// TestG3Signing_RequestBytesBindsEveryInput checks the documented proof
// preimage: the same inputs give the same bytes, and every input field is
// bound into the result so a proof for one node, one entry or one key cannot
// be replayed for another.
func TestG3Signing_RequestBytesBindsEveryInput(t *testing.T) {
	pub := []byte("node-a-signing-public-material")
	entry := []byte(`{"kind":"sheet.recover","id":"owner-1"}`)

	first := signing.RequestBytes(pub, "node-a", entry)
	if len(first) == 0 {
		t.Fatal("RequestBytes returned no bytes for a well-formed request")
	}
	second := signing.RequestBytes(pub, "node-a", entry)
	if !bytes.Equal(first, second) {
		t.Fatal("RequestBytes is not deterministic for identical inputs")
	}

	otherNode := signing.RequestBytes(pub, "node-b", entry)
	if bytes.Equal(first, otherNode) {
		t.Fatal("RequestBytes does not bind the client node")
	}

	otherEntry := signing.RequestBytes(pub, "node-a", []byte(`{"kind":"sheet.recover","id":"coowner-1"}`))
	if bytes.Equal(first, otherEntry) {
		t.Fatal("RequestBytes does not bind the canonical entry")
	}

	otherKey := signing.RequestBytes([]byte("node-c-signing-public-material"), "node-a", entry)
	if bytes.Equal(first, otherKey) {
		t.Fatal("RequestBytes does not bind the session public key")
	}

	emptyKey := signing.RequestBytes(nil, "node-a", entry)
	if bytes.Equal(first, emptyKey) {
		t.Fatal("RequestBytes treats an empty session key like a real one")
	}
}

// TestG3Signing_RecoverSheetProofBytesIsInputBound checks the sheet recovery
// proof preimage: it is produced for a well-formed call, is stable, and is
// bound to the tab session, the sheet generation and the node nonce.
func TestG3Signing_RecoverSheetProofBytesIsInputBound(t *testing.T) {
	base, err := signing.RecoverSheetProofBytes("tab-a", 3, "node-a-nonce")
	if err != nil {
		t.Fatalf("RecoverSheetProofBytes refused a well-formed request: %v", err)
	}
	if len(base) == 0 {
		t.Fatal("RecoverSheetProofBytes returned no bytes")
	}

	again, err := signing.RecoverSheetProofBytes("tab-a", 3, "node-a-nonce")
	if err != nil {
		t.Fatalf("RecoverSheetProofBytes refused a repeated request: %v", err)
	}
	if !bytes.Equal(base, again) {
		t.Fatal("RecoverSheetProofBytes is not deterministic for identical inputs")
	}

	otherTab, err := signing.RecoverSheetProofBytes("tab-b", 3, "node-a-nonce")
	if err != nil {
		t.Fatalf("RecoverSheetProofBytes refused another tab session: %v", err)
	}
	if bytes.Equal(base, otherTab) {
		t.Fatal("the proof does not bind the tab session id")
	}

	otherGen, err := signing.RecoverSheetProofBytes("tab-a", 4, "node-a-nonce")
	if err != nil {
		t.Fatalf("RecoverSheetProofBytes refused another generation: %v", err)
	}
	if bytes.Equal(base, otherGen) {
		t.Fatal("the proof does not bind the sheet generation")
	}

	otherNonce, err := signing.RecoverSheetProofBytes("tab-a", 3, "node-b-nonce")
	if err != nil {
		t.Fatalf("RecoverSheetProofBytes refused another node nonce: %v", err)
	}
	if bytes.Equal(base, otherNonce) {
		t.Fatal("the proof does not bind the node nonce")
	}
}

// TestG3Signing_StoreRefusesUnknownIdentifiers is the default-deny check for
// the signing store: an unknown nonce, credential or request id is refused and
// yields no signed bytes.
func TestG3Signing_StoreRefusesUnknownIdentifiers(t *testing.T) {
	s := signing.NewStore(g750FixedClock(), g750Reader(), nil)

	if _, err := s.Exchange("g750-unknown-nonce", "node-a", "tab-a"); err == nil {
		t.Fatal("Exchange accepted an unknown nonce")
	}
	if _, err := s.Request("g750-unknown-credential", "node-a", "tab-a"); err == nil {
		t.Fatal("Request accepted an unknown credential")
	}
	if err := s.Submit("g750-unknown-credential", "node-a", "tab-a", []byte("signed-by-nobody")); err == nil {
		t.Fatal("Submit accepted an unknown credential")
	}
	if err := s.Cancel("g750-unknown-credential", "node-a", "tab-a"); err == nil {
		t.Fatal("Cancel accepted an unknown credential")
	}

	signed, done, err := s.Result("g750-unknown-request")
	if err == nil {
		t.Fatal("Result returned no error for an unknown request id")
	}
	if done {
		t.Fatal("Result reported a completed request that was never opened")
	}
	if len(signed) != 0 {
		t.Fatal("Result returned signed bytes for an unknown request id")
	}
}

// TestG3Signing_StoreWithTTLRefusesUnknownIdentifiers repeats the default-deny
// check for the TTL-configured constructor, so both store constructors are
// exercised through production code.
func TestG3Signing_StoreWithTTLRefusesUnknownIdentifiers(t *testing.T) {
	s := signing.NewStoreWithTTL(g750FixedClock(), g750Reader(), nil, 60000)

	if _, err := s.Exchange("g750-unknown-nonce", "node-b", "tab-b"); err == nil {
		t.Fatal("Exchange accepted an unknown nonce on a TTL store")
	}
	if _, err := s.Request("g750-unknown-credential", "node-b", "tab-b"); err == nil {
		t.Fatal("Request accepted an unknown credential on a TTL store")
	}
	if _, done, err := s.Result("g750-unknown-request"); err == nil || done {
		t.Fatalf("Result for an unknown request must be refused, done=%v err=%v", done, err)
	}
}

// TestG3Signing_NewRecoverSheetRefusesIncompleteConfig asserts the documented
// refusal: sheet recovery needs a head, a clock and a random source, and says
// so when any of them is missing.
func TestG3Signing_NewRecoverSheetRefusesIncompleteConfig(t *testing.T) {
	rs, err := signing.NewRecoverSheet(signing.RecoverSheetConfig{})
	if err == nil {
		t.Fatal("NewRecoverSheet accepted an empty config")
	}
	if !errors.Is(err, signing.ErrRecoverSheetConfig) {
		t.Fatalf("NewRecoverSheet error is not the documented config error: %v", err)
	}
	if rs != nil {
		t.Fatal("NewRecoverSheet returned a service alongside the config error")
	}
	const want = "sheet recovery needs a head, a clock and a random source"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("NewRecoverSheet error text does not carry the documented reason %q: %q", want, err.Error())
	}
}

// TestG3Signing_FoldSheetHeadSeesNoSheetInAnEmptyState checks that the fold
// backed sheet head reports nothing for a state that has no sheet: no active
// generation and no key for a generation that was never published.
func TestG3Signing_FoldSheetHeadSeesNoSheetInAnEmptyState(t *testing.T) {
	head := signing.FoldSheetHead(func() *fold.State { return fold.NewState() })

	gen, err := head.ActiveSheetGeneration()
	if err == nil && gen != 0 {
		t.Fatalf("an empty state reported an active sheet generation %d", gen)
	}

	pub, holder, ok, err := head.SheetGeneration(1)
	if err == nil {
		if ok {
			t.Fatal("an empty state reported a sheet generation that was never published")
		}
		if pub != nil {
			t.Fatal("an unpublished sheet generation returned a public key")
		}
		if holder != "" {
			t.Fatal("an unpublished sheet generation returned a holder")
		}
	}
}

// TestG3Signing_KeepSignInOpenerPassesTheResponseThrough checks that the
// opener middleware reaches the wrapped handler and passes its status and body
// back unchanged.
func TestG3Signing_KeepSignInOpenerPassesTheResponseThrough(t *testing.T) {
	const body = `{"ok":true}`
	inner := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("content-type", "application/json")
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write([]byte(body))
	})

	h := signing.KeepSignInOpener(inner)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sign-in/page", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("the opener middleware changed the status from 200 to %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), body) {
		t.Fatalf("the opener middleware dropped the handler body: %q", rec.Body.String())
	}
}
