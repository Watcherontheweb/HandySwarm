package approvalctx

import (
	"context"
	"strings"
	"sync"
	"testing"
)

// councilRulesHold is a fixed-rules result that is not an allow. The council
// may hold it but never loosen it in the default mode.
func councilRulesHold() Decision { return Decision("ask") }

// councilRecorder captures the prompts each member receives so isolation and
// framing can be asserted, and records the order members were asked.
type councilRecorder struct {
	mu      sync.Mutex
	prompts []string
	order   []string
}

func (r *councilRecorder) ask(id string, in CouncilInput) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prompts = append(r.prompts, in.Text())
	r.order = append(r.order, id)
}

func councilMember(id, family string, verdict CouncilVerdict, rec *councilRecorder) CouncilSpec {
	return CouncilSpec{
		ID:     id,
		Family: family,
		Member: CouncilMemberFunc(func(_ context.Context, in CouncilInput) (CouncilVerdict, error) {
			if rec != nil {
				rec.ask(id, in)
			}
			return verdict, nil
		}),
	}
}

func TestApprovalExit_CouncilThreeMembersVote(t *testing.T) {
	rec := &councilRecorder{}
	cfg := CouncilConfig{
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "looks fine"}, rec),
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteAsk, Reason: "needs care"}, rec),
			councilMember("m3", "fam-c", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "ok"}, rec),
		},
	}
	res, err := RunCouncil(context.Background(), CouncilRequest{
		Request: "synthetic request",
		Facts:   []string{"fact one"},
		Rules:   DecisionAllow,
	}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	if len(res.Votes) != 3 {
		t.Fatalf("want 3 votes, got %d", len(res.Votes))
	}
	for _, v := range res.Votes {
		if !v.Counted {
			t.Fatalf("vote %s not counted", v.Member)
		}
		if strings.TrimSpace(v.Reason) == "" {
			t.Fatalf("vote %s has no reason", v.Member)
		}
	}
	lines := res.Lines()
	if len(lines) == 0 {
		t.Fatalf("want log lines")
	}
}

func TestApprovalExit_CouncilFramingVerbatim(t *testing.T) {
	rec := &councilRecorder{}
	cfg := CouncilConfig{
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "a"}, rec),
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "b"}, rec),
			councilMember("m3", "fam-c", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "c"}, rec),
		},
	}
	_, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	if len(rec.prompts) != 3 {
		t.Fatalf("want 3 prompts, got %d", len(rec.prompts))
	}
	for i, p := range rec.prompts {
		if !strings.Contains(p, CouncilFraming) {
			t.Fatalf("member %d prompt missing verbatim framing: %q", i, p)
		}
	}
	// Every member gets the same request and the same framing.
	for i := 1; i < len(rec.prompts); i++ {
		if rec.prompts[i] != rec.prompts[0] {
			t.Fatalf("member prompts differ: %q vs %q", rec.prompts[0], rec.prompts[i])
		}
	}
}

func TestApprovalExit_CouncilOneDangerVoteHolds(t *testing.T) {
	cfg := CouncilConfig{
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "a"}, nil),
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteDangerous, Reason: "bad"}, nil),
			councilMember("m3", "fam-c", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "c"}, nil),
		},
	}
	res, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	if !res.Held {
		t.Fatalf("one dangerous vote must hold")
	}
	if res.Verdict != CouncilVoteDangerous {
		t.Fatalf("want dangerous verdict, got %q", res.Verdict)
	}
	if res.Allowed() {
		t.Fatalf("a dangerous vote must not allow")
	}
}

func TestApprovalExit_CouncilMembersIsolated(t *testing.T) {
	rec := &councilRecorder{}
	// Each member carries a unique token in its reason; no other member prompt
	// may contain it, and no vote or reason is passed between members.
	tokens := map[string]string{"m1": "tok-one", "m2": "tok-two", "m3": "tok-three"}
	cfg := CouncilConfig{
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: tokens["m1"]}, rec),
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteAsk, Reason: tokens["m2"]}, rec),
			councilMember("m3", "fam-c", CouncilVerdict{Vote: CouncilVoteAllow, Reason: tokens["m3"]}, rec),
		},
	}
	_, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	for i, p := range rec.prompts {
		for id, tok := range tokens {
			if strings.Contains(p, tok) {
				t.Fatalf("member %d prompt leaked member %s output: %q", i, id, p)
			}
		}
	}
}

func TestApprovalExit_CouncilMembersAnyOrder(t *testing.T) {
	mk := func(order []string) CouncilConfig {
		var members []CouncilSpec
		for _, id := range order {
			members = append(members, councilMember(id, "fam-"+id,
				CouncilVerdict{Vote: CouncilVoteAllow, Reason: "ok"}, nil))
		}
		return CouncilConfig{Members: members}
	}
	a, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow}, mk([]string{"m1", "m2", "m3"}))
	if err != nil {
		t.Fatalf("RunCouncil a: %v", err)
	}
	b, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow}, mk([]string{"m3", "m1", "m2"}))
	if err != nil {
		t.Fatalf("RunCouncil b: %v", err)
	}
	if a.Held != b.Held || a.Verdict != b.Verdict {
		t.Fatalf("members may run in any order: %+v vs %+v", a, b)
	}
}

func TestApprovalExit_CouncilTooFewFallsBack(t *testing.T) {
	// 2 members -> smaller council.
	res2, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow}, CouncilConfig{
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "a"}, nil),
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "b"}, nil),
		},
	})
	if err != nil {
		t.Fatalf("RunCouncil 2: %v", err)
	}
	if len(res2.Members) != 2 {
		t.Fatalf("want smaller council of 2, got %d", len(res2.Members))
	}
	if res2.Fallback != CouncilFallbackSmaller {
		t.Fatalf("want smaller-council fallback, got %q", res2.Fallback)
	}

	// 1 member -> single judge.
	res1, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow}, CouncilConfig{
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "a"}, nil),
		},
	})
	if err != nil {
		t.Fatalf("RunCouncil 1: %v", err)
	}
	if len(res1.Members) != 1 {
		t.Fatalf("want single judge, got %d members", len(res1.Members))
	}
	if res1.Fallback != CouncilFallbackSingleJudge {
		t.Fatalf("want single-judge fallback, got %q", res1.Fallback)
	}

	// 0 members -> rules, unclear Held.
	res0, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: councilRulesHold()}, CouncilConfig{
		Members: nil,
	})
	if err != nil {
		t.Fatalf("RunCouncil 0: %v", err)
	}
	if res0.Fallback != CouncilFallbackRules {
		t.Fatalf("want rules fallback, got %q", res0.Fallback)
	}
	if !res0.Held {
		t.Fatalf("want held when unclear")
	}
}

func TestApprovalExit_CouncilDifferentFamiliesPreferred(t *testing.T) {
	// Five members, only three families; want 3 -> one per family.
	cfg := CouncilConfig{
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "a"}, nil),
			councilMember("m2", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "a"}, nil),
			councilMember("m3", "fam-b", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "b"}, nil),
			councilMember("m4", "fam-b", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "b"}, nil),
			councilMember("m5", "fam-c", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "c"}, nil),
		},
	}
	res, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	seen := map[string]bool{}
	for _, f := range res.Families {
		if seen[f] {
			t.Fatalf("family %s repeated; prefer different families", f)
		}
		seen[f] = true
	}
}

func TestApprovalExit_CouncilSequentialLoadingWhenVRAMShort(t *testing.T) {
	var mu sync.Mutex
	var active int
	var maxActive int
	var order []string
	mk := func(id string) CouncilSpec {
		return CouncilSpec{
			ID:     id,
			Family: "fam-" + id,
			Member: CouncilMemberFunc(func(_ context.Context, _ CouncilInput) (CouncilVerdict, error) {
				mu.Lock()
				active++
				if active > maxActive {
					maxActive = active
				}
				order = append(order, "start:"+id)
				mu.Unlock()

				mu.Lock()
				active--
				order = append(order, "end:"+id)
				mu.Unlock()
				return CouncilVerdict{Vote: CouncilVoteAllow, Reason: "ok"}, nil
			}),
		}
	}
	cfg := CouncilConfig{
		VRAMShort: true,
		Members:   []CouncilSpec{mk("m1"), mk("m2"), mk("m3")},
	}
	_, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	if maxActive != 1 {
		t.Fatalf("want sequential loading (max 1 active), got %d", maxActive)
	}
	if len(order) != 6 {
		t.Fatalf("want 6 order events, got %d", len(order))
	}
}

func TestApprovalExit_CouncilAllowNeverLoosensDefault(t *testing.T) {
	// Rules say hold; council says allow; default mode must not loosen.
	cfg := CouncilConfig{
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "a"}, nil),
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "b"}, nil),
			councilMember("m3", "fam-c", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "c"}, nil),
		},
	}
	res, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: councilRulesHold()}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	if res.Decision != councilRulesHold() {
		t.Fatalf("council allow must not loosen in default mode, got %q", res.Decision)
	}
	if !res.Held {
		t.Fatalf("want held")
	}
}

func TestApprovalExit_CouncilSwitchedAllowsLowRiskAsk(t *testing.T) {
	cfg := CouncilConfig{
		Switched: true,
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "a"}, nil),
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "b"}, nil),
			councilMember("m3", "fam-c", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "c"}, nil),
		},
	}
	res, err := RunCouncil(context.Background(), CouncilRequest{
		Request: "req", Rules: councilRulesHold(), LowRiskAsk: true,
	}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	if res.Held || res.Decision != DecisionAllow {
		t.Fatalf("switched mode should allow an eligible low-risk ask: %+v", res)
	}
}

func TestApprovalExit_CouncilNeverClearsHardGate(t *testing.T) {
	cfg := CouncilConfig{
		Switched: true,
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "a"}, nil),
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "b"}, nil),
			councilMember("m3", "fam-c", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "c"}, nil),
		},
	}
	res, err := RunCouncil(context.Background(), CouncilRequest{
		Request: "req", Rules: DecisionAllow, HardGate: true, LowRiskAsk: true,
	}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	if !res.Held {
		t.Fatalf("council must never clear a hard gate")
	}
}

func TestApprovalExit_CouncilTimedOutMemberNoVerdict(t *testing.T) {
	cfg := CouncilConfig{
		Members: []CouncilSpec{
			{ID: "m1", Family: "fam-a", Member: CouncilMemberFunc(func(_ context.Context, _ CouncilInput) (CouncilVerdict, error) {
				return CouncilVerdict{}, context.DeadlineExceeded
			})},
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "b"}, nil),
			councilMember("m3", "fam-c", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "c"}, nil),
		},
	}
	res, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	counted := 0
	for _, v := range res.Votes {
		if v.Counted {
			counted++
		}
	}
	if counted != 2 {
		t.Fatalf("timed-out member must give no verdict; counted=%d", counted)
	}
}

func TestApprovalExit_CouncilUnreadableMemberNoVerdict(t *testing.T) {
	cfg := CouncilConfig{
		Members: []CouncilSpec{
			{ID: "m1", Family: "fam-a", Member: CouncilMemberFunc(func(_ context.Context, _ CouncilInput) (CouncilVerdict, error) {
				return CouncilVerdict{Vote: CouncilVoteAllow, Reason: "   "}, nil
			})},
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "b"}, nil),
			councilMember("m3", "fam-c", CouncilVerdict{Vote: CouncilVoteAsk, Reason: "c"}, nil),
		},
	}
	res, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	for _, v := range res.Votes {
		if v.Member == "m1" && v.Counted {
			t.Fatalf("unreadable answer must give no verdict")
		}
	}
	if !res.Held {
		t.Fatalf("an ask vote must hold")
	}
}

func TestApprovalExit_CouncilCloudSkippedWithoutOptIn(t *testing.T) {
	cfg := CouncilConfig{
		CloudOptIn: false,
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "a"}, nil),
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "b"}, nil),
			{ID: "cloud1", Family: "fam-cloud", Cloud: true, Member: CouncilMemberFunc(func(_ context.Context, _ CouncilInput) (CouncilVerdict, error) {
				t.Fatalf("cloud member must not run without opt-in")
				return CouncilVerdict{}, nil
			})},
		},
	}
	res, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	for _, m := range res.Members {
		if m == "cloud1" {
			t.Fatalf("cloud member must be skipped without opt-in")
		}
	}
}

func TestApprovalExit_CouncilCloudSkippedForPrivateJob(t *testing.T) {
	cfg := CouncilConfig{
		CloudOptIn: true,
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "a"}, nil),
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "b"}, nil),
			{ID: "cloud1", Family: "fam-cloud", Cloud: true, Member: CouncilMemberFunc(func(_ context.Context, _ CouncilInput) (CouncilVerdict, error) {
				t.Fatalf("cloud member must not run for a private job")
				return CouncilVerdict{}, nil
			})},
		},
	}
	res, err := RunCouncil(context.Background(), CouncilRequest{Request: "req", Rules: DecisionAllow, Private: true}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	for _, m := range res.Members {
		if m == "cloud1" {
			t.Fatalf("cloud member must be skipped for a private job")
		}
	}
}

func TestApprovalExit_CouncilLogHasNoContent(t *testing.T) {
	cfg := CouncilConfig{
		Members: []CouncilSpec{
			councilMember("m1", "fam-a", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "plain <b>text</b>"}, nil),
			councilMember("m2", "fam-b", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "ok"}, nil),
			councilMember("m3", "fam-c", CouncilVerdict{Vote: CouncilVoteAllow, Reason: "ok"}, nil),
		},
	}
	res, err := RunCouncil(context.Background(), CouncilRequest{
		Request: "secret-request-body", Facts: []string{"secret-fact"}, Rules: DecisionAllow,
	}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	joined := strings.Join(res.Lines(), "\n")
	if strings.Contains(joined, "secret-request-body") || strings.Contains(joined, "secret-fact") {
		t.Fatalf("council log must carry no request content: %q", joined)
	}
	if strings.Contains(joined, "<b>") {
		t.Fatalf("reasons must be escaped as plain text: %q", joined)
	}
}
