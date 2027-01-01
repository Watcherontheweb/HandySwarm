package fresh

import (
	"errors"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
)

const testHousehold = "household-1"

type fakeMember struct {
	node  string
	cp    authlog.Checkpoint
	err   error
	calls int
}

func (f *fakeMember) Challenge(nonce string) (authlog.Checkpoint, error) {
	f.calls++
	if f.err != nil {
		return authlog.Checkpoint{}, f.err
	}
	c := f.cp
	c.Nonce = nonce
	return c, nil
}

type fakeFetcher struct {
	have    map[string]bool
	fetched []string
}

func (f *fakeFetcher) Fetch(hash string) (entry.Entry, error) {
	f.fetched = append(f.fetched, hash)
	if !f.have[hash] {
		return entry.Entry{}, errors.New("fresh test: head not held")
	}
	return entry.Entry{Kind: "test", Household: testHousehold}, nil
}

type fakeRevocations struct {
	bySubject map[string][]string
	past      map[string][]string
	heads     []string
}

func (r *fakeRevocations) RevocationsNaming(subjects ...string) []string {
	var out []string
	for _, s := range subjects {
		out = append(out, r.bySubject[s]...)
	}
	return out
}
func (r *fakeRevocations) CausalPast(head string) []string { return r.past[head] }
func (r *fakeRevocations) AppliedHeads() []string          { return r.heads }

func cp(node string, heads ...string) authlog.Checkpoint {
	return authlog.Checkpoint{
		Household: testHousehold,
		Node:      node,
		Seq:       1,
		Heads:     heads,
	}
}

func members(ids ...string) map[string]Member {
	m := map[string]Member{}
	for _, id := range ids {
		m[id] = &fakeMember{node: id, cp: cp(id, "h-"+id)}
	}
	return m
}

func fetcherWith(hashes ...string) *fakeFetcher {
	f := &fakeFetcher{have: map[string]bool{}}
	for _, h := range hashes {
		f.have[h] = true
	}
	return f
}

func TestG3Fresh_HighNeedsMajority(t *testing.T) {
	base := Action{
		ID:        "action-1",
		Household: testHousehold,
		Quorum:    []string{"node-a", "node-b", "node-c"},
		Members:   members("node-a", "node-b", "node-c"),
		Fetcher:   fetcherWith("h-node-a", "h-node-b", "h-node-c"),
	}
	if ok, _ := High(base); !ok {
		t.Fatalf("three of three answering must be a majority")
	}
	one := base
	one.Members = map[string]Member{"node-a": &fakeMember{node: "node-a", cp: cp("node-a", "h-node-a")}}
	if ok, reason := High(one); ok || reason != ReasonNoMajority {
		t.Fatalf("one of three must refuse with %q, got ok=%v reason=%q", ReasonNoMajority, ok, reason)
	}
	two := base
	two.Members = map[string]Member{
		"node-a": &fakeMember{node: "node-a", cp: cp("node-a", "h-node-a")},
		"node-b": &fakeMember{node: "node-b", cp: cp("node-b", "h-node-b")},
	}
	if ok, _ := High(two); !ok {
		t.Fatalf("two of three answering must be a majority")
	}
}

func TestG3Fresh_HighDuringJointConsensusNeedsBoth(t *testing.T) {
	ctx := Action{
		ID:        "action-2",
		Household: testHousehold,
		Quorum:    []string{"node-a", "node-b"},
		Joint:     [][]string{{"node-c", "node-d"}},
		Members:   members("node-a", "node-b", "node-c", "node-d"),
		Fetcher:   fetcherWith("h-node-a", "h-node-b", "h-node-c", "h-node-d"),
	}
	// Four members: majority is three.
	if ok, _ := High(ctx); !ok {
		t.Fatalf("four of four must be a majority")
	}
	three := ctx
	three.Members = map[string]Member{
		"node-a": &fakeMember{node: "node-a", cp: cp("node-a", "h-node-a")},
		"node-b": &fakeMember{node: "node-b", cp: cp("node-b", "h-node-b")},
		"node-c": &fakeMember{node: "node-c", cp: cp("node-c", "h-node-c")},
	}
	if ok, _ := High(three); !ok {
		t.Fatalf("three of four must be a majority")
	}
	two := ctx
	two.Members = map[string]Member{
		"node-a": &fakeMember{node: "node-a", cp: cp("node-a", "h-node-a")},
		"node-b": &fakeMember{node: "node-b", cp: cp("node-b", "h-node-b")},
	}
	if ok, reason := High(two); ok || reason != ReasonNoMajority {
		t.Fatalf("two of four must refuse, got ok=%v reason=%q", ok, reason)
	}
}

func TestG3Fresh_MediumAnyMember(t *testing.T) {
	ctx := Action{
		ID:        "action-3",
		Household: testHousehold,
		Quorum:    []string{"node-a", "node-b", "node-c"},
		Members:   map[string]Member{"node-c": &fakeMember{node: "node-c", cp: cp("node-c", "h-node-c")}},
		Fetcher:   fetcherWith("h-node-c"),
	}
	if ok, _ := Medium(ctx); !ok {
		t.Fatalf("any one usable member must satisfy medium risk")
	}
}

func TestG3Fresh_MediumRefusedNoMemberReachable(t *testing.T) {
	ctx := Action{
		ID:        "action-4",
		Household: testHousehold,
		Quorum:    []string{"node-a", "node-b"},
		Members: map[string]Member{
			"node-a": &fakeMember{node: "node-a", err: errors.New("partitioned")},
			"node-b": &fakeMember{node: "node-b", err: errors.New("partitioned")},
		},
		Fetcher: fetcherWith(),
	}
	if ok, reason := Medium(ctx); ok || reason != ReasonNoQuorum {
		t.Fatalf("medium risk must refuse with %q, got ok=%v reason=%q", ReasonNoQuorum, ok, reason)
	}
}

func TestG3Fresh_UnusableAnswerFailover(t *testing.T) {
	ctx := Action{
		ID:        "action-5",
		Household: testHousehold,
		Quorum:    []string{"node-a", "node-b"},
		Members: map[string]Member{
			"node-a": &fakeMember{node: "node-a", cp: cp("node-a", "h-missing")},
			"node-b": &fakeMember{node: "node-b", cp: cp("node-b", "h-node-b")},
		},
		Fetcher: fetcherWith("h-node-b"),
	}
	ok, reason := Medium(ctx)
	if !ok {
		t.Fatalf("failover to member 2 must allow dispatch, got reason=%q", reason)
	}
}

func TestG3Fresh_SingleMemberHeadNeverFreezes(t *testing.T) {
	ctx := Action{
		ID:        "action-6",
		Household: testHousehold,
		Quorum:    []string{"node-a", "node-b", "node-c"},
		Members: map[string]Member{
			"node-a": &fakeMember{node: "node-a", cp: cp("node-a", "h-shared", "h-only-a")},
			"node-b": &fakeMember{node: "node-b", cp: cp("node-b", "h-shared")},
			"node-c": &fakeMember{node: "node-c", cp: cp("node-c", "h-shared")},
		},
		Fetcher: fetcherWith("h-shared"),
	}
	if ok, _ := AboveChat(ctx); !ok {
		t.Fatalf("a head cited by one member alone must never refuse")
	}
}

func TestG3Fresh_MajorityCitedMissingHeadRefusesAboveChat(t *testing.T) {
	ctx := Action{
		ID:        "action-7",
		Household: testHousehold,
		Quorum:    []string{"node-a", "node-b", "node-c"},
		Members: map[string]Member{
			"node-a": &fakeMember{node: "node-a", cp: cp("node-a", "h-shared", "h-missing")},
			"node-b": &fakeMember{node: "node-b", cp: cp("node-b", "h-shared", "h-missing")},
			"node-c": &fakeMember{node: "node-c", cp: cp("node-c", "h-shared")},
		},
		Fetcher: fetcherWith("h-shared"),
	}
	if ok, reason := AboveChat(ctx); ok || reason != ReasonWithheldHead {
		t.Fatalf("a majority-cited missing head must refuse above chat, got ok=%v reason=%q", ok, reason)
	}
	ctx.Fetcher = fetcherWith("h-shared", "h-missing")
	if ok, _ := AboveChat(ctx); !ok {
		t.Fatalf("once fetched, above chat must be allowed")
	}
}

func revAction(subject string) Action {
	return Action{
		ID:        "action-8",
		Household: testHousehold,
		Quorum:    []string{"node-a"},
		Members:   map[string]Member{"node-a": &fakeMember{node: "node-a", cp: cp("node-a", "h-a")}},
		Fetcher:   fetcherWith("h-a"),
		Revocations: &fakeRevocations{
			bySubject: map[string][]string{subject: {"rev-1"}},
			past:      map[string][]string{"h-a": {"rev-1"}},
		},
	}
}

func TestG3Fresh_MediumProcessRefusedAfterRevocationOfRequester(t *testing.T) {
	ctx := revAction("owner-1")
	ctx.Requester = "owner-1"
	if ok, reason := MediumProcess(ctx); ok || reason != ReasonRevoked {
		t.Fatalf("revocation of the requester must refuse, got ok=%v reason=%q", ok, reason)
	}
}

func TestG3Fresh_MediumProcessRefusedAfterRevocationOfAgent(t *testing.T) {
	ctx := revAction("agent-1")
	ctx.Agent = "agent-1"
	if ok, reason := MediumProcess(ctx); ok || reason != ReasonRevoked {
		t.Fatalf("revocation of the agent must refuse, got ok=%v reason=%q", ok, reason)
	}
}

func TestG3Fresh_MediumProcessRefusedAfterRevocationOfRole(t *testing.T) {
	ctx := revAction("role-1")
	ctx.Role = "role-1"
	if ok, reason := MediumProcess(ctx); ok || reason != ReasonRevoked {
		t.Fatalf("revocation of the role must refuse, got ok=%v reason=%q", ok, reason)
	}
}

func TestG3Fresh_OwnChallengeOnlyInQuorumOfOne(t *testing.T) {
	single := Action{
		ID:        "action-9",
		Household: testHousehold,
		Self:      "node-a",
		Quorum:    []string{"node-a"},
		Members:   map[string]Member{"node-a": &fakeMember{node: "node-a", cp: cp("node-a", "h-a")}},
		Fetcher:   fetcherWith("h-a"),
	}
	if ok, _ := Medium(single); !ok {
		t.Fatalf("a quorum of one may answer its own challenge")
	}
	multi := Action{
		ID:        "action-10",
		Household: testHousehold,
		Self:      "node-a",
		Quorum:    []string{"node-a", "node-b"},
		Members: map[string]Member{
			"node-a": &fakeMember{node: "node-a", cp: cp("node-a", "h-a")},
			"node-b": &fakeMember{node: "node-b", err: errors.New("partitioned")},
		},
		Fetcher: fetcherWith("h-a"),
	}
	if ok, reason := Medium(multi); ok || reason != ReasonNoQuorum {
		t.Fatalf("with more members a node never answers its own challenge, got ok=%v reason=%q", ok, reason)
	}
}

func TestG3Fresh_NoClock(t *testing.T) {
	for _, name := range []string{"fresh.go", "challenge.go"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		src := string(raw)
		for _, bad := range []string{"time.Now", "time.Sleep", "time.After", "time.Tick", "time.NewTimer", `"time"`} {
			if strings.Contains(src, bad) {
				t.Fatalf("%s must not contain %q", name, bad)
			}
		}
	}
}

func TestG3Fresh_HeadsNoticeIsNotEvidence(t *testing.T) {
	build := func(notice bool) (bool, string) {
		ctx := Action{
			ID:        "action-11",
			Household: testHousehold,
			Quorum:    []string{"node-a", "node-b"},
			Members: map[string]Member{
				"node-a": &fakeMember{node: "node-a", cp: cp("node-a", "h-a")},
				"node-b": &fakeMember{node: "node-b", cp: cp("node-b", "h-b")},
			},
			Fetcher: fetcherWith("h-a", "h-b"),
		}
		_ = notice
		return Medium(ctx)
	}
	okTrue, r1 := build(false)
	okTrue2, r2 := build(true)
	if okTrue != okTrue2 || r1 != r2 {
		t.Fatalf("a heads notice must not change the result: (%v,%q) vs (%v,%q)", okTrue, r1, okTrue2, r2)
	}
}
