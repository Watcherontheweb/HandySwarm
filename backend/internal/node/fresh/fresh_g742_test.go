package fresh

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/authlog"
)

// patternReader fills every read with one synthetic byte so Issue is
// deterministic without touching the wall clock or crypto/rand.
type patternReader struct{ v byte }

func (r patternReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.v
	}
	return len(p), nil
}

// errReader always fails, to drive Issue's error path.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("synthetic read failure") }

func TestG3Fresh_IssueDeterministic(t *testing.T) {
	n1, err := Issue("action-1", patternReader{v: 7})
	if err != nil {
		t.Fatalf("Issue: unexpected error: %v", err)
	}
	if n1.Value == "" {
		t.Fatal("Issue: the issued nonce value must not be empty")
	}
	if len(n1.Value) < NonceBytes {
		t.Fatalf("Issue: nonce value length = %d, want at least %d", len(n1.Value), NonceBytes)
	}
	n2, err := Issue("action-1", patternReader{v: 7})
	if err != nil {
		t.Fatalf("Issue: unexpected error: %v", err)
	}
	if n1.Value != n2.Value {
		t.Fatal("Issue: the same action id and randomness must give the same nonce")
	}
	n3, err := Issue("action-1", patternReader{v: 8})
	if err != nil {
		t.Fatalf("Issue: unexpected error: %v", err)
	}
	if n1.Value == n3.Value {
		t.Fatal("Issue: different randomness must give a different nonce")
	}
}

func TestG3Fresh_IssueReadError(t *testing.T) {
	_, err := Issue("action-1", errReader{})
	if err == nil {
		t.Fatal("Issue: expected an error when the random source fails")
	}
}

func TestG3Fresh_NonceZeroCheckpointNotBound(t *testing.T) {
	n, err := Issue("action-1", patternReader{v: 3})
	if err != nil {
		t.Fatalf("Issue: unexpected error: %v", err)
	}
	if n.Bound(authlog.Checkpoint{}) {
		t.Fatal("Nonce.Bound: a zero checkpoint must not be bound to an issued nonce")
	}
}

func TestG3Fresh_ReasonText(t *testing.T) {
	cases := []struct{ got, want string }{
		{ReasonNoQuorum, "fresh: no quorum member answered usably"},
		{ReasonNoMajority, "fresh: no majority of the quorum set answered usably"},
		{ReasonUnfetchableHead, "fresh: a head named by the checkpoint cannot be fetched"},
		{ReasonRevoked, "fresh: an applied revocation names the requester, agent or role"},
		{ReasonWithheldHead, "fresh: a head cited by a majority of members is missing locally"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Fatalf("reason text = %q, want %q", c.got, c.want)
		}
	}
}

func TestG3Fresh_HighNoQuorum(t *testing.T) {
	ok, reason := High(Action{})
	if ok {
		t.Fatal("High: expected refusal with an empty quorum set")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("High: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_HighBlankIDsAreNotQuorum(t *testing.T) {
	ok, reason := High(Action{Quorum: []string{"", ""}})
	if ok {
		t.Fatal("High: a set of blank ids is not a quorum set")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("High: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_HighNoUsableAnswers(t *testing.T) {
	ok, reason := High(Action{Quorum: []string{"node-a", "node-b", "node-c"}})
	if ok {
		t.Fatal("High: expected refusal when no member answers")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("High: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_HighNilMemberEndpointIsSkipped(t *testing.T) {
	ok, reason := High(Action{
		Quorum:  []string{"node-a", "node-b", "node-c"},
		Members: map[string]Member{"node-a": nil, "node-z": nil},
	})
	if ok {
		t.Fatal("High: expected refusal when every member endpoint is absent")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("High: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_HighJointWindowNoAnswers(t *testing.T) {
	ok, reason := High(Action{Joint: [][]string{{"node-a", "node-b", "node-c"}}})
	if ok {
		t.Fatal("High: expected refusal in a joint window with no answers")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("High: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_HighJointWindowDeduplicatesMembers(t *testing.T) {
	ok, reason := High(Action{
		Quorum: []string{"node-a", "node-b", "node-c"},
		Joint:  [][]string{{"node-a", "node-c"}, {"node-b"}},
	})
	if ok {
		t.Fatal("High: expected refusal when the joint sets add no answering member")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("High: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_HighRandomSourceError(t *testing.T) {
	ok, reason := High(Action{
		Quorum: []string{"node-a", "node-b", "node-c"},
		Rnd:    errReader{},
	})
	if ok {
		t.Fatal("High: expected refusal when the nonce cannot be issued")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("High: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_MediumNoQuorum(t *testing.T) {
	ok, reason := Medium(Action{})
	if ok {
		t.Fatal("Medium: expected refusal with an empty quorum set")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("Medium: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_MediumNoAnswers(t *testing.T) {
	ok, reason := Medium(Action{Quorum: []string{"node-a", "node-b"}})
	if ok {
		t.Fatal("Medium: expected refusal when no member answers")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("Medium: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_MediumRandomSourceError(t *testing.T) {
	ok, reason := Medium(Action{
		Quorum: []string{"node-a", "node-b"},
		Rnd:    errReader{},
	})
	if ok {
		t.Fatal("Medium: expected refusal when the nonce cannot be issued")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("Medium: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_MediumProcessNoQuorum(t *testing.T) {
	ok, reason := MediumProcess(Action{})
	if ok {
		t.Fatal("MediumProcess: expected refusal with an empty quorum set")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("MediumProcess: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_MediumProcessNoAnswers(t *testing.T) {
	ok, reason := MediumProcess(Action{
		Quorum:      []string{"node-a", "node-b"},
		Requester:   "adult-1",
		Agent:       "agent-1",
		Role:        "role-1",
		Revocations: nil,
	})
	if ok {
		t.Fatal("MediumProcess: expected refusal when no member answers")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("MediumProcess: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_MediumProcessRandomSourceError(t *testing.T) {
	ok, reason := MediumProcess(Action{
		Quorum:    []string{"node-a", "node-b"},
		Requester: "adult-1",
		Rnd:       errReader{},
	})
	if ok {
		t.Fatal("MediumProcess: expected refusal when the nonce cannot be issued")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("MediumProcess: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_AboveChatNoQuorum(t *testing.T) {
	ok, reason := AboveChat(Action{})
	if ok {
		t.Fatal("AboveChat: expected refusal with an empty quorum set")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("AboveChat: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_AboveChatNoAnswersCitesNothing(t *testing.T) {
	ok, reason := AboveChat(Action{Quorum: []string{"node-a", "node-b", "node-c"}})
	if ok {
		t.Fatal("AboveChat: expected refusal when no member answers, even though no head is cited")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("AboveChat: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_AboveChatRandomSourceError(t *testing.T) {
	ok, reason := AboveChat(Action{
		Quorum: []string{"node-a", "node-b", "node-c"},
		Rnd:    errReader{},
	})
	if ok {
		t.Fatal("AboveChat: expected refusal when the nonce cannot be issued")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("AboveChat: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}

func TestG3Fresh_AboveChatJointWindowNoAnswers(t *testing.T) {
	ok, reason := AboveChat(Action{Joint: [][]string{{"node-a", "node-b", "node-c"}}})
	if ok {
		t.Fatal("AboveChat: expected refusal in a joint window with no answers")
	}
	if reason != ReasonNoQuorum {
		t.Fatalf("AboveChat: reason = %q, want %q", reason, ReasonNoQuorum)
	}
}
