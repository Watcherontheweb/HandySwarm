package turn

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// turnFacts is the injected node view for tests. Synthetic ids only.
type turnFacts struct {
	consumed map[string]bool
	posted   map[string]uint64 // conversation+requester -> highest posted position
	lease    map[string]uint64
	sessions map[string]bool
	creds    map[string]bool
	entitled map[string]bool
}

func newTurnFacts() *turnFacts {
	return &turnFacts{
		consumed: map[string]bool{},
		posted:   map[string]uint64{},
		lease:    map[string]uint64{},
		sessions: map[string]bool{},
		creds:    map[string]bool{},
		entitled: map[string]bool{},
	}
}

func (f *turnFacts) Consumed(key string) bool { return f.consumed[key] }

func (f *turnFacts) PostedAfter(conv, requester string, seq uint64) bool {
	return f.posted[conv+"\x00"+requester] > seq
}

func (f *turnFacts) CurrentLease(conv string) uint64 { return f.lease[conv] }

func (f *turnFacts) SessionEnded(id string) bool { return f.sessions[id] }

func (f *turnFacts) CredentialRevoked(id string) bool { return f.creds[id] }

func (f *turnFacts) Entitled(requester, conv string) bool {
	return f.entitled[requester+"\x00"+conv]
}

func baseTurnRequest() Request {
	return Request{
		ID:             "req-1",
		Conversation:   "conv-a",
		Requester:      "adult-1",
		SessionID:      "sess-1",
		CredentialID:   "cred-1",
		IdempotencyKey: "idem-1",
		Seq:            3,
	}
}

func entitledFacts() *turnFacts {
	f := newTurnFacts()
	f.entitled["adult-1\x00conv-a"] = true
	return f
}

func TestG4Turn_ValidWhenNothingEnded(t *testing.T) {
	f := entitledFacts()
	r := baseTurnRequest()
	if err := Valid(f, r); err != nil {
		t.Fatalf("valid request refused: %v", err)
	}
	if why := Why(f, r); len(why) != 0 {
		t.Fatalf("valid request has reasons: %v", why)
	}
}

func TestG4Turn_ConsumedEnds(t *testing.T) {
	f := entitledFacts()
	r := baseTurnRequest()
	f.consumed["idem-1"] = true
	if err := Valid(f, r); !errors.Is(err, ErrConsumed) {
		t.Fatalf("consumed request: got %v, want ErrConsumed", err)
	}
}

func TestG4Turn_PostedAfterEnds(t *testing.T) {
	f := entitledFacts()
	r := baseTurnRequest()
	f.posted["conv-a\x00adult-1"] = 4
	if err := Valid(f, r); !errors.Is(err, ErrSupersededByPost) {
		t.Fatalf("later post: got %v, want ErrSupersededByPost", err)
	}
	// A post at the same position does not end the request.
	f2 := entitledFacts()
	f2.posted["conv-a\x00adult-1"] = 3
	if err := Valid(f2, r); err != nil {
		t.Fatalf("same-position post refused: %v", err)
	}
	// A later post by another person does not end it.
	f3 := entitledFacts()
	f3.posted["conv-a\x00adult-2"] = 9
	if err := Valid(f3, r); err != nil {
		t.Fatalf("other person's post refused: %v", err)
	}
}

func TestG4Turn_LeaseSupersededEnds(t *testing.T) {
	f := entitledFacts()
	r := baseTurnRequest()
	r.LeaseToken = 3
	f.lease["conv-a"] = 4
	if err := Valid(f, r); !errors.Is(err, ErrLeaseSuperseded) {
		t.Fatalf("superseded lease: got %v, want ErrLeaseSuperseded", err)
	}
	// An equal token is not superseded.
	f.lease["conv-a"] = 3
	if err := Valid(f, r); err != nil {
		t.Fatalf("equal lease token refused: %v", err)
	}
	// LeaseToken 0 is never lease-superseded: no lease was taken.
	r.LeaseToken = 0
	f.lease["conv-a"] = 99
	if err := Valid(f, r); err != nil {
		t.Fatalf("zero lease token refused: %v", err)
	}
}

func TestG4Turn_SessionRevokedEnds(t *testing.T) {
	f := entitledFacts()
	r := baseTurnRequest()
	f.sessions["sess-1"] = true
	if err := Valid(f, r); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("revoked session: got %v, want ErrSessionEnded", err)
	}
}

func TestG4Turn_SessionCutEnds(t *testing.T) {
	f := entitledFacts()
	r := baseTurnRequest()
	// A cut session is the same rule as a revoked one: SessionEnded.
	f.sessions["sess-1"] = true
	if err := Valid(f, r); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("cut session: got %v, want ErrSessionEnded", err)
	}
}

func TestG4Turn_CredentialRevokedEnds(t *testing.T) {
	f := entitledFacts()
	r := baseTurnRequest()
	f.creds["cred-1"] = true
	if err := Valid(f, r); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatalf("revoked credential: got %v, want ErrCredentialRevoked", err)
	}
}

func TestG4Turn_NotEntitledEnds(t *testing.T) {
	f := newTurnFacts() // nobody is entitled
	r := baseTurnRequest()
	if err := Valid(f, r); !errors.Is(err, ErrNotEntitled) {
		t.Fatalf("unentitled requester: got %v, want ErrNotEntitled", err)
	}
}

func TestG4Turn_FirstFailingRuleOrder(t *testing.T) {
	// Every rule fails at once; Valid returns the first in the fixed order.
	f := newTurnFacts()
	r := baseTurnRequest()
	r.LeaseToken = 1
	f.consumed["idem-1"] = true
	f.sessions["sess-1"] = true
	f.creds["cred-1"] = true
	f.posted["conv-a\x00adult-1"] = 9
	f.lease["conv-a"] = 5
	if err := Valid(f, r); !errors.Is(err, ErrConsumed) {
		t.Fatalf("first rule: got %v, want ErrConsumed", err)
	}
	delete(f.consumed, "idem-1")
	if err := Valid(f, r); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("second rule: got %v, want ErrSessionEnded", err)
	}
	delete(f.sessions, "sess-1")
	if err := Valid(f, r); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatalf("third rule: got %v, want ErrCredentialRevoked", err)
	}
	delete(f.creds, "cred-1")
	if err := Valid(f, r); !errors.Is(err, ErrNotEntitled) {
		t.Fatalf("fourth rule: got %v, want ErrNotEntitled", err)
	}
	f.entitled["adult-1\x00conv-a"] = true
	if err := Valid(f, r); !errors.Is(err, ErrSupersededByPost) {
		t.Fatalf("fifth rule: got %v, want ErrSupersededByPost", err)
	}
	delete(f.posted, "conv-a\x00adult-1")
	if err := Valid(f, r); !errors.Is(err, ErrLeaseSuperseded) {
		t.Fatalf("sixth rule: got %v, want ErrLeaseSuperseded", err)
	}
}

func TestG4Turn_WhyListsAll(t *testing.T) {
	f := newTurnFacts()
	r := baseTurnRequest()
	r.LeaseToken = 1
	f.consumed["idem-1"] = true
	f.sessions["sess-1"] = true
	f.creds["cred-1"] = true
	f.posted["conv-a\x00adult-1"] = 9
	f.lease["conv-a"] = 5
	why := Why(f, r)
	want := []error{
		ErrConsumed,
		ErrSessionEnded,
		ErrCredentialRevoked,
		ErrNotEntitled,
		ErrSupersededByPost,
		ErrLeaseSuperseded,
	}
	if len(why) != len(want) {
		t.Fatalf("Why returned %d reasons, want %d", len(why), len(want))
	}
	for i, w := range want {
		if !errors.Is(why[i], w) {
			t.Fatalf("reason %d: got %v, want %v", i, why[i], w)
		}
	}
}

func TestG4Turn_QueuedEndsOnCutRevokedOrLeft(t *testing.T) {
	// The section 13 tracked test: a queued turn request ends when its session
	// is cut, its credential is revoked or the requester leaves the
	// conversation. Each queued request fails exactly one rule, so the reason
	// each one is dropped for is the one this test names.
	f := entitledFacts()
	q := NewQueue()

	cut := baseTurnRequest()
	cut.ID = "req-cut"
	cut.SessionID = "sess-cut"
	cut.IdempotencyKey = "idem-cut"

	revoked := baseTurnRequest()
	revoked.ID = "req-revoked"
	revoked.SessionID = "sess-rev"
	revoked.CredentialID = "cred-rev"
	revoked.IdempotencyKey = "idem-revoked"

	left := baseTurnRequest()
	left.ID = "req-left"
	left.Requester = "adult-2" // not entitled to conv-a
	left.SessionID = "sess-left"
	left.IdempotencyKey = "idem-left"

	kept := baseTurnRequest()
	kept.ID = "req-kept"
	kept.SessionID = "sess-kept"
	kept.CredentialID = "cred-kept"
	kept.IdempotencyKey = "idem-kept"

	for _, r := range []Request{cut, revoked, left, kept} {
		if err := q.Add(r); err != nil {
			t.Fatalf("Add: %v", err)
		}
	}
	f.sessions["sess-cut"] = true // cuts cut
	f.creds["cred-rev"] = true    // revokes revoked
	// adult-2 is not entitled: left ends.

	ended := q.Sweep(f)
	if len(ended) != 3 {
		t.Fatalf("Sweep ended %d requests, want 3", len(ended))
	}
	if ended[0].Request.ID != "req-cut" || !errors.Is(ended[0].Reasons[0], ErrSessionEnded) {
		t.Fatalf("first ended: %+v", ended[0])
	}
	if ended[1].Request.ID != "req-revoked" || !errors.Is(ended[1].Reasons[0], ErrCredentialRevoked) {
		t.Fatalf("second ended: %+v", ended[1])
	}
	if ended[2].Request.ID != "req-left" || !errors.Is(ended[2].Reasons[0], ErrNotEntitled) {
		t.Fatalf("third ended: %+v", ended[2])
	}
	if q.Len() != 1 {
		t.Fatalf("queue holds %d requests after sweep, want 1", q.Len())
	}
	pending := q.Pending()
	if len(pending) != 1 || pending[0].ID != "req-kept" {
		t.Fatalf("pending after sweep: %+v", pending)
	}
	// A second sweep ends nothing: the valid request is untouched.
	if again := q.Sweep(f); len(again) != 0 {
		t.Fatalf("second sweep ended %+v, want none", again)
	}
}

func TestG4Turn_DuplicateKeyRefused(t *testing.T) {
	q := NewQueue()
	r := baseTurnRequest()
	if err := q.Add(r); err != nil {
		t.Fatalf("first Add: %v", err)
	}
	twin := r
	twin.ID = "req-2"
	if err := q.Add(twin); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate Add: got %v, want ErrDuplicate", err)
	}
	if q.Len() != 1 {
		t.Fatalf("queue holds %d requests, want 1", q.Len())
	}
}

func TestG4Turn_NoClockInPackage(t *testing.T) {
	// The slice's own non-test files must not import or read the time package.
	for _, name := range []string{"request.go", "queue.go"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		src := string(raw)
		if strings.Contains(src, `"time"`) {
			t.Errorf("%s imports the time package", name)
		}
		if strings.Contains(src, "time.") {
			t.Errorf("%s reads the wall clock", name)
		}
	}
}
