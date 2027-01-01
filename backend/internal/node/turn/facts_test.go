// G4-10 tests for turn.Facts read from the conversation log. Synthetic ids only;
// no clock, no sleep, no network, no secret in an error string.
package turn

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/convlog"
)

func turnTestLog(entries ...LogEntry) TurnLog {
	return TurnLogFunc(func(string) ([]LogEntry, error) { return entries, nil })
}

func turnTestRequest(seq uint64, author, key string, lease uint64) LogEntry {
	body, err := convlog.EncodeTurnRequest(convlog.TurnRequestBody{
		IdempotencyKey: key,
		LeaseToken:     lease,
		SessionID:      "session-" + author,
		CredentialID:   "cred-" + author,
	})
	if err != nil {
		panic(err)
	}
	return LogEntry{
		Seq:          seq,
		Kind:         convlog.KindTurnRequest,
		Conversation: "conv-1",
		SignerKind:   convlog.SignerEpoch,
		SignerID:     "node-a",
		Author:       author,
		Body:         body,
	}
}

func turnTestConsumed(seq uint64, requestHash, key string) LogEntry {
	body, err := convlog.EncodeTurnConsumed(convlog.TurnConsumedBody{
		RequestHash:    requestHash,
		IdempotencyKey: key,
	})
	if err != nil {
		panic(err)
	}
	return LogEntry{
		Seq:          seq,
		Kind:         convlog.KindTurnConsumed,
		Conversation: "conv-1",
		SignerKind:   convlog.SignerNode,
		SignerID:     "node-a",
		Body:         body,
	}
}

func turnTestEntitled(string, string) bool { return true }

func turnTestRequestValue(key string, seq uint64, lease uint64) Request {
	return Request{
		ID:             "req-1",
		Conversation:   "conv-1",
		Requester:      "owner-1",
		SessionID:      "session-owner-1",
		CredentialID:   "cred-owner-1",
		IdempotencyKey: key,
		LeaseToken:     lease,
		Seq:            seq,
	}
}

func TestG4TurnEntry_ConsumedMarkerBlocksSecond(t *testing.T) {
	first := turnTestRequest(1, "owner-1", "req-owner-1", 0)
	plain := NewLogFacts(turnTestLog(first), nil, nil, turnTestEntitled)
	if err := Valid(plain, turnTestRequestValue("req-owner-1", 1, 0)); err != nil {
		t.Fatalf("a request with no marker was refused: %v", err)
	}
	marker := turnTestConsumed(2, "hash-request-1", "req-owner-1")
	f := NewLogFacts(turnTestLog(first, marker), nil, nil, turnTestEntitled)
	if !f.Consumed("req-owner-1") {
		t.Fatalf("the consumed marker was not seen")
	}
	err := Valid(f, turnTestRequestValue("req-owner-1", 1, 0))
	if !errors.Is(err, ErrConsumed) {
		t.Fatalf("a second request under a consumed key was not refused as consumed")
	}
	if other := Valid(f, turnTestRequestValue("req-owner-2", 1, 0)); other != nil {
		t.Fatalf("an unrelated key was refused: %v", other)
	}
}

func TestG4TurnEntry_PostedAfterSeesOtherSessionOfSameRequester(t *testing.T) {
	entries := []LogEntry{
		turnTestRequest(3, "owner-1", "req-owner-1", 0),
		turnTestRequest(4, "coowner-1", "req-coowner-1", 0),
		turnTestRequest(5, "owner-1", "req-owner-2", 0),
	}
	f := NewLogFacts(turnTestLog(entries...), nil, nil, turnTestEntitled)
	if !f.PostedAfter("conv-1", "owner-1", 3) {
		t.Fatalf("a later entry from another session of the same requester was not seen")
	}
	if f.PostedAfter("conv-1", "owner-1", 5) {
		t.Fatalf("a later entry was reported where there is none")
	}
	if f.PostedAfter("conv-1", "coowner-1", 5) {
		t.Fatalf("another requester's entry was attributed to this one")
	}
	r := turnTestRequestValue("req-owner-1", 3, 0)
	if err := Valid(f, r); !errors.Is(err, ErrSupersededByPost) {
		t.Fatalf("a superseded request was not refused: %v", err)
	}
}

func TestG4TurnEntry_CurrentLeaseIsHighestSeen(t *testing.T) {
	entries := []LogEntry{
		turnTestRequest(1, "owner-1", "req-owner-1", 4),
		turnTestRequest(2, "owner-1", "req-owner-2", 9),
		turnTestRequest(3, "owner-1", "req-owner-3", 2),
	}
	f := NewLogFacts(turnTestLog(entries...), nil, nil, turnTestEntitled)
	if got := f.CurrentLease("conv-1"); got != 9 {
		t.Fatalf("current lease is %d, want 9", got)
	}
	if err := Valid(f, turnTestRequestValue("req-owner-1", 3, 4)); !errors.Is(err, ErrLeaseSuperseded) {
		t.Fatalf("a stale lease was not refused: %v", err)
	}
	if err := Valid(f, turnTestRequestValue("req-owner-2", 3, 9)); err != nil {
		t.Fatalf("the current lease was refused: %v", err)
	}
}

func TestG4TurnEntry_EndedSessionInvalid(t *testing.T) {
	entries := []LogEntry{turnTestRequest(1, "owner-1", "req-owner-1", 0)}
	ended := func(sessionID string) bool { return sessionID == "session-owner-1" }
	f := NewLogFacts(turnTestLog(entries...), ended, nil, turnTestEntitled)
	if !f.SessionEnded("session-owner-1") {
		t.Fatalf("the injected session view was not consulted")
	}
	if f.SessionEnded("session-coowner-1") {
		t.Fatalf("an unrelated session was reported as ended")
	}
	err := Valid(f, turnTestRequestValue("req-owner-1", 1, 0))
	if !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("a request from an ended session was not refused: %v", err)
	}
	other := turnTestRequestValue("req-owner-1", 1, 0)
	other.SessionID = "session-coowner-1"
	if err := Valid(f, other); err != nil {
		t.Fatalf("a request from a live session was refused: %v", err)
	}
}

func TestG4TurnEntry_RevokedCredentialRefused(t *testing.T) {
	entries := []LogEntry{turnTestRequest(1, "owner-1", "req-owner-1", 0)}
	revoked := func(id string) bool { return id == "cred-owner-1" }
	f := NewLogFacts(turnTestLog(entries...), nil, revoked, turnTestEntitled)
	if !f.CredentialRevoked("cred-owner-1") {
		t.Fatalf("the injected credential view was not consulted")
	}
	if f.CredentialRevoked("cred-coowner-1") {
		t.Fatalf("an unrelated credential was reported as revoked")
	}
	err := Valid(f, turnTestRequestValue("req-owner-1", 1, 0))
	if !errors.Is(err, ErrCredentialRevoked) {
		t.Fatalf("a request from a revoked credential was not refused: %v", err)
	}
	other := turnTestRequestValue("req-owner-1", 1, 0)
	other.CredentialID = "cred-coowner-1"
	if err := Valid(f, other); err != nil {
		t.Fatalf("a request from a live credential was refused: %v", err)
	}
}

func TestG4TurnEntry_NoLogIsNotDispatched(t *testing.T) {
	f := NewLogFacts(nil, nil, nil, nil)
	if f.Consumed("req-owner-1") {
		t.Fatalf("a consumed marker was reported with no log")
	}
	if f.CurrentLease("conv-1") != 0 {
		t.Fatalf("a lease was reported with no log")
	}
	if f.PostedAfter("conv-1", "owner-1", 0) {
		t.Fatalf("a later entry was reported with no log")
	}
	if f.Entitled("owner-1", "conv-1") {
		t.Fatalf("entitlement was granted with no view")
	}
	if err := Valid(f, turnTestRequestValue("req-owner-1", 1, 0)); !errors.Is(err, ErrNotEntitled) {
		t.Fatalf("a request with no view was not refused: %v", err)
	}
}
