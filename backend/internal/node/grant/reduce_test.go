package grant

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// baseScope is a synthetic grant scope used by every test below. Every name is
// an example name; nothing here is a real host, person or path.
func baseScope() Scope {
	return Scope{
		ExpiresAtMs:  1000000,
		MaxCalls:     10,
		Network:      false,
		Sending:      false,
		PathPrefix:   "proj",
		Tools:        []string{"read", "write"},
		Patterns:     []string{"*.md"},
		Fqdns:        []string{"node-a.example"},
		URLs:         []string{"https://node-a.example/api"},
		Repositories: []string{"repo-a"},
		Recipients:   []string{"adult-1"},
	}
}

// reduced returns a copy of s with one power taken away: an earlier expiry, one
// call fewer, and one tool deleted.
func reduced(s Scope) Scope {
	out := s.Normalized()
	out.ExpiresAtMs = s.ExpiresAtMs - 1
	out.MaxCalls = s.MaxCalls - 1
	out.Tools = []string{"read"}
	return out
}

func TestG3GrantReduce_ExpiryEarlierOK(t *testing.T) {
	old := baseScope()
	earlier := reduced(old)
	earlier.ExpiresAtMs = old.ExpiresAtMs - 1
	if err := VerifyReduce(old, earlier); err != nil {
		t.Fatalf("an earlier expires_at must be accepted: %v", err)
	}

	equal := reduced(old)
	equal.ExpiresAtMs = old.ExpiresAtMs
	if err := VerifyReduce(old, equal); err != nil {
		t.Fatalf("an equal expires_at must be accepted: %v", err)
	}
}

func TestG3GrantReduce_RenewalRejected(t *testing.T) {
	old := baseScope()
	next := reduced(old)
	next.ExpiresAtMs = old.ExpiresAtMs + 1
	err := VerifyReduce(old, next)
	if !errors.Is(err, ErrExpiryRenewed) {
		t.Fatalf("a renewal must be refused with ErrExpiryRenewed, got %v", err)
	}
}

func TestG3GrantReduce_ZeroOrNegativeRejected(t *testing.T) {
	old := baseScope()

	zeroExpiry := reduced(old)
	zeroExpiry.ExpiresAtMs = 0
	if err := VerifyReduce(old, zeroExpiry); !errors.Is(err, ErrExpiryNotPositive) {
		t.Fatalf("expires_at 0 must be refused with ErrExpiryNotPositive, got %v", err)
	}

	negExpiry := reduced(old)
	negExpiry.ExpiresAtMs = -5
	if err := VerifyReduce(old, negExpiry); !errors.Is(err, ErrExpiryNotPositive) {
		t.Fatalf("a negative expires_at must be refused with ErrExpiryNotPositive, got %v", err)
	}

	zeroCalls := reduced(old)
	zeroCalls.MaxCalls = 0
	if err := VerifyReduce(old, zeroCalls); !errors.Is(err, ErrMaxCallsNotPositive) {
		t.Fatalf("max_calls 0 must be refused with ErrMaxCallsNotPositive, got %v", err)
	}

	negCalls := reduced(old)
	negCalls.MaxCalls = -1
	if err := VerifyReduce(old, negCalls); !errors.Is(err, ErrMaxCallsNotPositive) {
		t.Fatalf("a negative max_calls must be refused with ErrMaxCallsNotPositive, got %v", err)
	}

	raised := reduced(old)
	raised.MaxCalls = old.MaxCalls + 1
	if err := VerifyReduce(old, raised); !errors.Is(err, ErrMaxCallsRaised) {
		t.Fatalf("a raised max_calls must be refused with ErrMaxCallsRaised, got %v", err)
	}
}

func TestG3GrantReduce_NetworkOffOK(t *testing.T) {
	old := baseScope()
	old.Network = true
	old.Sending = true
	next := reduced(old)
	next.Network = false
	next.Sending = false
	if err := VerifyReduce(old, next); err != nil {
		t.Fatalf("switching network and sending off must be accepted: %v", err)
	}
}

func TestG3GrantReduce_NetworkOnRejected(t *testing.T) {
	old := baseScope()
	next := reduced(old)
	next.Network = true
	if err := VerifyReduce(old, next); !errors.Is(err, ErrNetworkRaised) {
		t.Fatalf("switching network on must be refused with ErrNetworkRaised, got %v", err)
	}

	old2 := baseScope()
	old2.Sending = true
	next2 := reduced(old2)
	next2.Sending = true
	next2.Network = true
	if err := VerifyReduce(old2, next2); !errors.Is(err, ErrNetworkRaised) {
		t.Fatalf("switching network on must be refused with ErrNetworkRaised, got %v", err)
	}

	old3 := baseScope()
	next3 := reduced(old3)
	next3.Sending = true
	if err := VerifyReduce(old3, next3); !errors.Is(err, ErrSendingRaised) {
		t.Fatalf("switching sending on must be refused with ErrSendingRaised, got %v", err)
	}
}

func TestG3GrantReduce_DeeperSubdirOK(t *testing.T) {
	old := baseScope()
	next := reduced(old)
	next.PathPrefix = "proj/docs"
	if err := VerifyReduce(old, next); err != nil {
		t.Fatalf("a deeper subdirectory must be accepted: %v", err)
	}

	same := reduced(old)
	same.PathPrefix = "proj"
	if err := VerifyReduce(old, same); err != nil {
		t.Fatalf("an unchanged path prefix must be accepted: %v", err)
	}

	if !CanonicalContains("proj", "proj/docs") {
		t.Fatal("CanonicalContains must hold for a deeper subdirectory")
	}
	if !CanonicalContains("proj", "proj/docs/notes") {
		t.Fatal("CanonicalContains must hold for a deeper nested subdirectory")
	}
}

func TestG3GrantReduce_StringPrefixTrickRejected(t *testing.T) {
	old := baseScope()
	next := reduced(old)
	next.PathPrefix = "project"
	err := VerifyReduce(old, next)
	if !errors.Is(err, ErrPathPrefixWidened) {
		t.Fatalf("the string prefix trick must be refused with ErrPathPrefixWidened, got %v", err)
	}
	if CanonicalContains("proj", "project") {
		t.Fatal("CanonicalContains must not be a string prefix test")
	}

	wider := reduced(old)
	wider.PathPrefix = ""
	if err := VerifyReduce(old, wider); !errors.Is(err, ErrPathPrefixWidened) {
		t.Fatalf("dropping the path prefix must be refused with ErrPathPrefixWidened, got %v", err)
	}

	shorter := reduced(old)
	shorter.PathPrefix = "proj/docs"
	old2 := baseScope()
	old2.PathPrefix = "proj/docs"
	shorter.PathPrefix = "proj"
	if err := VerifyReduce(old2, shorter); !errors.Is(err, ErrPathPrefixWidened) {
		t.Fatalf("moving to a shallower directory must be refused with ErrPathPrefixWidened, got %v", err)
	}
}

func TestG3GrantReduce_DotDotRejected(t *testing.T) {
	old := baseScope()
	next := reduced(old)
	next.PathPrefix = "proj/../other"
	err := VerifyReduce(old, next)
	if !errors.Is(err, ErrPathNotCanonical) {
		t.Fatalf("a dot-dot escape must be refused with ErrPathNotCanonical, got %v", err)
	}

	absolute := reduced(old)
	absolute.PathPrefix = "/etc"
	if err := VerifyReduce(old, absolute); !errors.Is(err, ErrPathNotCanonical) {
		t.Fatalf("an absolute path must be refused with ErrPathNotCanonical, got %v", err)
	}

	emptySegment := reduced(old)
	emptySegment.PathPrefix = "proj//docs"
	if err := VerifyReduce(old, emptySegment); !errors.Is(err, ErrPathNotCanonical) {
		t.Fatalf("an empty segment must be refused with ErrPathNotCanonical, got %v", err)
	}

	dotSegment := reduced(old)
	dotSegment.PathPrefix = "proj/./docs"
	if err := VerifyReduce(old, dotSegment); !errors.Is(err, ErrPathNotCanonical) {
		t.Fatalf("a dot segment must be refused with ErrPathNotCanonical, got %v", err)
	}

	if CanonicalContains("proj", "proj/../other") {
		t.Fatal("CanonicalContains must refuse a dot-dot escape")
	}
	if CanonicalContains("proj", "/proj/docs") {
		t.Fatal("CanonicalContains must refuse an absolute child")
	}
	if CanonicalContains("proj", "proj") {
		t.Fatal("CanonicalContains must refuse an equal path: it is not deeper")
	}
	if !IsCanonicalRelativePath("proj/docs/notes") {
		t.Fatal("a canonical relative path must be accepted")
	}
}

// TestG3GrantReduce_DeleteElementOK checks that a reduce may delete elements
// from every set. Patterns is emptied only down to one element here, because
// emptying patterns while tools stay non-empty is its own refusal rule and has
// its own test below.
func TestG3GrantReduce_DeleteElementOK(t *testing.T) {
	old := baseScope()
	old.Patterns = []string{"*.md", "*.txt"}

	next := reduced(old)
	next.Tools = []string{"read"}
	next.Patterns = []string{"*.md"}
	next.Fqdns = []string{}
	next.URLs = []string{}
	next.Repositories = []string{}
	next.Recipients = []string{}
	if err := VerifyReduce(old, next); err != nil {
		t.Fatalf("deleting elements must be accepted: %v", err)
	}

	reordered := reduced(old)
	reordered.Tools = []string{"write", "read"}
	if err := VerifyReduce(old, reordered); err != nil {
		t.Fatalf("a set is a set: reordering must be accepted: %v", err)
	}
}

func TestG3GrantReduce_EditElementRejected(t *testing.T) {
	old := baseScope()

	editedTool := reduced(old)
	editedTool.Tools = []string{"read", "read-file"}
	if err := VerifyReduce(old, editedTool); !errors.Is(err, ErrSetElementAdded) {
		t.Fatalf("an edited tool must be refused with ErrSetElementAdded, got %v", err)
	}

	editedPattern := reduced(old)
	editedPattern.Patterns = []string{"*.txt"}
	if err := VerifyReduce(old, editedPattern); !errors.Is(err, ErrSetElementAdded) {
		t.Fatalf("an edited pattern must be refused with ErrSetElementAdded, got %v", err)
	}

	editedFqdn := reduced(old)
	editedFqdn.Fqdns = []string{"node-b.example"}
	if err := VerifyReduce(old, editedFqdn); !errors.Is(err, ErrSetElementAdded) {
		t.Fatalf("an edited fqdn must be refused with ErrSetElementAdded, got %v", err)
	}

	editedURL := reduced(old)
	editedURL.URLs = []string{"https://node-b.example/api"}
	if err := VerifyReduce(old, editedURL); !errors.Is(err, ErrSetElementAdded) {
		t.Fatalf("an edited url must be refused with ErrSetElementAdded, got %v", err)
	}

	editedRepo := reduced(old)
	editedRepo.Repositories = []string{"repo-b"}
	if err := VerifyReduce(old, editedRepo); !errors.Is(err, ErrSetElementAdded) {
		t.Fatalf("an edited repository must be refused with ErrSetElementAdded, got %v", err)
	}

	editedRecipient := reduced(old)
	editedRecipient.Recipients = []string{"adult-2"}
	if err := VerifyReduce(old, editedRecipient); !errors.Is(err, ErrSetElementAdded) {
		t.Fatalf("an edited recipient must be refused with ErrSetElementAdded, got %v", err)
	}
}

func TestG3GrantReduce_EmptiedSetWithCapabilityOnRejected(t *testing.T) {
	old := baseScope()
	old.Network = true
	old.Sending = true

	next := reduced(old)
	next.Fqdns = []string{}
	next.URLs = []string{}
	if err := VerifyReduce(old, next); !errors.Is(err, ErrCapabilitySetEmptied) {
		t.Fatalf("emptying the network sets while network stays on must be refused with ErrCapabilitySetEmptied, got %v", err)
	}

	next2 := reduced(old)
	next2.Recipients = []string{}
	if err := VerifyReduce(old, next2); !errors.Is(err, ErrCapabilitySetEmptied) {
		t.Fatalf("emptying recipients while sending stays on must be refused with ErrCapabilitySetEmptied, got %v", err)
	}

	// The same emptying is fine once the capability is off.
	next3 := reduced(old)
	next3.Network = false
	next3.Sending = false
	next3.Fqdns = []string{}
	next3.URLs = []string{}
	next3.Recipients = []string{}
	if err := VerifyReduce(old, next3); err != nil {
		t.Fatalf("emptying the sets with the capabilities off must be accepted: %v", err)
	}
}

func TestG3GrantReduce_EmptyPatternWithToolsRejected(t *testing.T) {
	old := baseScope()
	next := reduced(old)
	next.Patterns = []string{}
	if err := VerifyReduce(old, next); !errors.Is(err, ErrPatternEmptiedWithTools) {
		t.Fatalf("emptying patterns while tools stay non-empty must be refused with ErrPatternEmptiedWithTools, got %v", err)
	}

	too := reduced(old)
	too.Tools = []string{}
	too.Patterns = []string{}
	if err := VerifyReduce(old, too); err != nil {
		t.Fatalf("emptying patterns with tools empty too must be accepted: %v", err)
	}
}

func TestG3GrantReduce_AllEmptyIsRevokeRejected(t *testing.T) {
	old := baseScope()
	next := reduced(old)
	next.Tools = []string{}
	next.Patterns = []string{}
	next.Fqdns = []string{}
	next.URLs = []string{}
	next.Repositories = []string{}
	next.Recipients = []string{}
	if err := VerifyReduce(old, next); !errors.Is(err, ErrAllSetsEmptied) {
		t.Fatalf("emptying every set must be refused with ErrAllSetsEmptied, got %v", err)
	}

	// A scope that already held no sets may stay empty.
	empty := baseScope()
	empty.Tools = []string{}
	empty.Patterns = []string{}
	empty.Fqdns = []string{}
	empty.URLs = []string{}
	empty.Repositories = []string{}
	empty.Recipients = []string{}
	after := reduced(empty)
	after.Tools = []string{}
	after.Patterns = []string{}
	if err := VerifyReduce(empty, after); err != nil {
		t.Fatalf("a scope that never held sets may stay empty: %v", err)
	}
}

func TestG3GrantReduce_UnknownFieldChangeRejected(t *testing.T) {
	old := baseScope()
	oldRaw, err := old.Canonical()
	if err != nil {
		t.Fatalf("canonical scope: %v", err)
	}

	next := reduced(old)
	nextRaw, err := next.Canonical()
	if err != nil {
		t.Fatalf("canonical scope: %v", err)
	}
	if err := VerifyReduceBody(oldRaw, nextRaw); err != nil {
		t.Fatalf("a plain reduction must pass the body verifier: %v", err)
	}

	unknown := append([]byte(`{"note":"x",`), nextRaw[1:]...)
	if err := VerifyReduceBody(oldRaw, unknown); err == nil {
		t.Fatal("a body naming a field the scope does not have must be refused")
	}

	trailing := append(append([]byte{}, nextRaw...), []byte(` {}`)...)
	if err := VerifyReduceBody(oldRaw, trailing); err == nil {
		t.Fatal("a body holding more than one scope must be refused")
	}

	broken := reduced(old)
	brokenRaw, err := broken.Canonical()
	if err != nil {
		t.Fatalf("canonical scope: %v", err)
	}
	var reparsed Scope
	if err := json.Unmarshal(brokenRaw, &reparsed); err != nil {
		t.Fatalf("canonical scope must decode: %v", err)
	}
	if reparsed.MaxCalls != broken.MaxCalls || reparsed.ExpiresAtMs != broken.ExpiresAtMs {
		t.Fatal("canonical JSON must round-trip the scope")
	}
}

func TestG3GrantReduce_CanonicalJSONStable(t *testing.T) {
	a := baseScope()
	a.Tools = []string{"write", "read", "read"}
	b := baseScope()
	b.Tools = []string{"read", "write"}

	ra, err := a.Canonical()
	if err != nil {
		t.Fatalf("canonical scope: %v", err)
	}
	rb, err := b.Canonical()
	if err != nil {
		t.Fatalf("canonical scope: %v", err)
	}
	if string(ra) != string(rb) {
		t.Fatal("the same power must canonicalise to the same bytes")
	}
	if !strings.HasPrefix(string(ra), "{") {
		t.Fatalf("canonical scope must be a JSON object: %s", ra)
	}
}

func TestG3GrantReduce_NoClockOrSleep(t *testing.T) {
	dir := filepath.Clean(".")
	for _, name := range []string{"grant.go", "reduce.go"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		src := string(raw)
		for _, bad := range []string{
			"time.Now", "time.Sleep", "time.After", "time.Tick",
			"time.NewTimer", "time.NewTicker", "os.Open", "net.Dial",
		} {
			if strings.Contains(src, bad) {
				t.Fatalf("%s must not use %s: the verifier is pure", name, bad)
			}
		}
	}
}

// G5-30: a tool call shape may be kept or dropped by a reduce, never edited.
func TestG530Reduce_ToolCall(t *testing.T) {
	tc := &ToolScope{Tool: "cat", Argv: []string{"--", "a"}, Agent: "", Root: "/srv/ws", Option: "once"}
	old := Scope{ExpiresAtMs: 10, MaxCalls: 2, ToolCall: tc}
	same := Scope{ExpiresAtMs: 10, MaxCalls: 1, ToolCall: &ToolScope{Tool: "cat", Argv: []string{"--", "a"}, Root: "/srv/ws", Option: "once"}}
	if err := VerifyReduce(old, same); err != nil {
		t.Fatalf("keeping the call shape refused: %v", err)
	}
	edited := Scope{ExpiresAtMs: 10, MaxCalls: 1, ToolCall: &ToolScope{Tool: "cat", Argv: []string{"--", "b"}, Root: "/srv/ws", Option: "once"}}
	if err := VerifyReduce(old, edited); !errors.Is(err, ErrToolCallChanged) {
		t.Fatalf("edited argv: %v", err)
	}
	added := Scope{ExpiresAtMs: 10, MaxCalls: 1, ToolCall: tc}
	if err := VerifyReduce(Scope{ExpiresAtMs: 10, MaxCalls: 2, Tools: []string{"x"}, Patterns: []string{"y"}}, added); !errors.Is(err, ErrToolCallChanged) {
		t.Fatalf("added call shape: %v", err)
	}
}
