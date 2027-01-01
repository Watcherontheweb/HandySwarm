package exittest12

// Gate 12 exit sweep: each TestG12Exit_* and TestApprovalExit_* proves one
// claim from docs/specs/approval-fatigue.md and the G12-09 brief by running
// the real approval packages together. Synthetic example data only.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/approvalctx"
	"skeinworks/shim/internal/node/approvaltier"
	"skeinworks/shim/internal/node/egressproxy"
)

// ---- helpers ----

const admin = "admin-1"

type keys struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newKeys(t *testing.T) keys {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keys{pub: pub, priv: priv}
}

func (k keys) lookup(name string) func(string) (ed25519.PublicKey, bool) {
	return func(p string) (ed25519.PublicKey, bool) {
		if p == name {
			return k.pub, true
		}
		return nil, false
	}
}

func cleanCtx() approvalctx.Context {
	return approvalctx.Context{TaskID: "task-1", Initiation: "tidy the example notes", Root: "work/task-1", Known: true}
}

func listedRead() approvalctx.Action {
	return approvalctx.Action{Tool: "read_file", InScope: true, ArgsListed: true, AutoAllow: true}
}

func askAction() approvalctx.Action {
	return approvalctx.Action{Tool: "write_file", Writes: true, InScope: true, ArgsListed: true}
}

type fixedJudge struct {
	allow bool
	err   error
	calls int
}

func (j *fixedJudge) Review(context.Context, approvalctx.Action, approvalctx.Context, approvalctx.Tier) (approvalctx.Answer, error) {
	j.calls++
	if j.err != nil {
		return approvalctx.Answer{}, j.err
	}
	return approvalctx.Answer{Allow: j.allow, Reason: "example verdict"}, nil
}

func askEntry(t *testing.T, tab *approvaltier.Table) approvaltier.AutoAllowEntry {
	t.Helper()
	for _, p := range approvaltier.Points() {
		for _, a := range approvaltier.Actions(p) {
			if tab.Tier(p, a) == approvaltier.LevelAsk {
				return approvaltier.AutoAllowEntry{Point: p, Action: a}
			}
		}
	}
	t.Fatal("the tier table has no ask entry")
	return approvaltier.AutoAllowEntry{}
}

func signedAdmin(k keys, op string, e approvaltier.AutoAllowEntry) approvaltier.SignedAdmin {
	body := approvaltier.Preimage(op, admin, e)
	return approvaltier.SignedAdmin{Principal: admin, Origin: approvaltier.OriginAdmin, Body: body, Sig: ed25519.Sign(k.priv, body)}
}

func scanSources(t *testing.T, dirs []string, forbidden []string) []string {
	t.Helper()
	var hits []string
	for _, root := range dirs {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, line := range strings.Split(string(raw), "\n") {
				for _, f := range forbidden {
					if strings.Contains(line, f) {
						hits = append(hits, p+": "+strings.TrimSpace(line))
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return hits
}

// ---- exit tests ----

func TestG12Exit_HardGatesNeverAutoAllowed(t *testing.T) {
	k := newKeys(t)
	tab := approvaltier.New(k.lookup(admin))
	hard := approvaltier.HardGatePoints()
	if len(hard) == 0 {
		t.Fatal("no hard gates are defined")
	}
	for _, p := range hard {
		if !approvaltier.HardGate(p) {
			t.Fatalf("%s is listed hard but HardGate says no", p)
		}
		for _, a := range append(approvaltier.Actions(p), "any") {
			if lvl := tab.Tier(p, a); lvl == approvaltier.LevelAutoAllow {
				t.Fatalf("hard gate %s/%s is auto-allowed", p, a)
			}
			e := approvaltier.AutoAllowEntry{Point: p, Action: a}
			if err := tab.AddAutoAllow(e, signedAdmin(k, approvaltier.OpAdd, e)); err == nil {
				t.Fatalf("a signed admin widened hard gate %s/%s", p, a)
			}
		}
	}
	act := listedRead()
	if o := approvalctx.Decide(act, cleanCtx(), approvalctx.TierHardGate); o != approvalctx.OutcomeHardGate {
		t.Fatalf("rules auto-decided a hard gate: %s", o)
	}
	for _, j := range []approvalctx.Judge{nil, &fixedJudge{allow: true}} {
		h := approvalctx.NewHook(approvalctx.Config{Judge: j})
		if r := h.Decide(context.Background(), act, cleanCtx(), approvalctx.TierHardGate); r.Outcome != approvalctx.OutcomeHardGate || !r.Card {
			t.Fatalf("the hook let a hard gate through: %+v", r)
		}
	}
}

func TestG12Exit_AdminWideningSignedLogged(t *testing.T) {
	k := newKeys(t)
	tab := approvaltier.New(k.lookup(admin))
	e := askEntry(t, tab)
	unsigned := approvaltier.SignedAdmin{Principal: admin, Origin: approvaltier.OriginAdmin, Body: approvaltier.Preimage(approvaltier.OpAdd, admin, e)}
	if err := tab.AddAutoAllow(e, unsigned); err == nil {
		t.Fatal("an unsigned widening was accepted")
	}
	for _, o := range []approvaltier.Origin{approvaltier.OriginAgent, approvaltier.OriginModel, approvaltier.OriginServer} {
		s := signedAdmin(k, approvaltier.OpAdd, e)
		s.Origin = o
		if err := tab.AddAutoAllow(e, s); err == nil {
			t.Fatalf("a widening from %s was accepted", o)
		}
	}
	other := newKeys(t)
	if err := tab.AddAutoAllow(e, signedAdmin(other, approvaltier.OpAdd, e)); err == nil {
		t.Fatal("a widening signed by another key was accepted")
	}
	if len(tab.Journal()) != 0 || tab.Widened(e.Point, e.Action) {
		t.Fatal("a refused widening changed the list")
	}
	if err := tab.AddAutoAllow(e, signedAdmin(k, approvaltier.OpAdd, e)); err != nil {
		t.Fatalf("signed widening: %v", err)
	}
	if !tab.Widened(e.Point, e.Action) || tab.Tier(e.Point, e.Action) != approvaltier.LevelAutoAllow {
		t.Fatal("the signed widening did not take")
	}
	j := tab.Journal()
	if len(j) != 1 || j[0].Op != approvaltier.OpAdd || j[0].Principal != admin || j[0].Entry != e {
		t.Fatalf("the widening was not logged: %+v", j)
	}
	if err := tab.RemoveAutoAllow(e, signedAdmin(k, approvaltier.OpRemove, e)); err != nil {
		t.Fatalf("signed removal: %v", err)
	}
	if tab.Widened(e.Point, e.Action) || len(tab.Journal()) != 2 {
		t.Fatal("the removal did not take or was not logged")
	}
}

func TestG12Exit_TaintedContextEscalates(t *testing.T) {
	act := listedRead()
	if o := approvalctx.Decide(act, cleanCtx(), approvalctx.TierRoutine); o != approvalctx.OutcomeAutoAllowed {
		t.Fatalf("a listed routine read in a clean context was not auto-allowed: %s", o)
	}
	for name, mut := range map[string]func(*approvalctx.Context){
		"tainted":   func(c *approvalctx.Context) { c.Tainted = true },
		"untrusted": func(c *approvalctx.Context) { c.Untrusted = true },
		"dirty":     func(c *approvalctx.Context) { c.Dirty = true },
		"unknown":   func(c *approvalctx.Context) { c.Known = false },
	} {
		c := cleanCtx()
		mut(&c)
		if o := approvalctx.Decide(act, c, approvalctx.TierRoutine); o == approvalctx.OutcomeAutoAllowed {
			t.Fatalf("a %s context was still auto-allowed", name)
		}
		h := approvalctx.NewHook(approvalctx.Config{Judge: &fixedJudge{allow: true}})
		if r := h.Decide(context.Background(), act, c, approvalctx.TierRoutine); r.Outcome == approvalctx.OutcomeAutoAllowed {
			t.Fatalf("a judge lifted a %s context", name)
		}
	}
}

func TestG12Exit_ModelAuthorityTightenOnly(t *testing.T) {
	ctx := context.Background()
	k := newKeys(t)
	auth := approvalctx.NewAuthority(k.lookup(admin))
	if auth.MayApprove() {
		t.Fatal("model authority is on by default")
	}
	allow := &fixedJudge{allow: true}
	h := approvalctx.NewHook(approvalctx.Config{Judge: allow, Authority: auth})
	if r := h.Decide(ctx, askAction(), cleanCtx(), approvalctx.TierRoutine); r.Outcome == approvalctx.OutcomeAutoAllowed {
		t.Fatal("a judge widened an ask without the signed switch")
	}
	deny := approvalctx.NewHook(approvalctx.Config{Judge: &fixedJudge{allow: false}, Authority: auth})
	if r := deny.Decide(ctx, listedRead(), cleanCtx(), approvalctx.TierRoutine); r.Outcome == approvalctx.OutcomeAutoAllowed {
		t.Fatal("a judge refusal did not tighten an auto-allow")
	}
	if err := auth.Set(approvalctx.AuthoritySwitch{Principal: admin, Allow: true, Origin: approvalctx.OriginAdmin, Nonce: "n-1"}); err == nil {
		t.Fatal("an unsigned authority switch was accepted")
	}
	ms, _ := approvalctx.SignAuthoritySwitch(k.priv, admin, true, approvalctx.OriginModel, "n-2")
	if err := auth.Set(ms); err == nil {
		t.Fatal("a model switched model authority")
	}
	sw, err := approvalctx.SignAuthoritySwitch(k.priv, admin, true, approvalctx.OriginAdmin, "n-3")
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.Set(sw); err != nil || !auth.MayApprove() {
		t.Fatalf("signed switch: %v", err)
	}
	if err := auth.Set(sw); err == nil {
		t.Fatal("a replayed switch was accepted")
	}
	if j := auth.Journal(); len(j) != 1 || j[0].Principal != admin || !j[0].Allow {
		t.Fatalf("the switch was not logged: %+v", j)
	}
	noModel := approvalctx.NewHook(approvalctx.Config{Authority: auth})
	if r := noModel.Decide(ctx, askAction(), cleanCtx(), approvalctx.TierRoutine); r.Outcome != approvalctx.OutcomeHeld {
		t.Fatalf("switched mode with no model was not Held: %+v", r)
	}
	broken := approvalctx.NewHook(approvalctx.Config{Judge: &fixedJudge{err: errors.New("no answer")}, Authority: auth})
	if r := broken.Decide(ctx, askAction(), cleanCtx(), approvalctx.TierRoutine); r.Outcome == approvalctx.OutcomeAutoAllowed {
		t.Fatal("a silent judge allowed in switched mode")
	}
}

func TestG12Exit_DirectionGrantScopes(t *testing.T) {
	k := newKeys(t)
	reg := approvalctx.NewDirectionRegistry(k.lookup(admin))
	card := approvalctx.AskCard{ID: "card-1", Tool: "read_file", Tier: approvalctx.TierRoutine, TaskID: "task-1", ProjectID: "proj-1", WorkspaceRoot: "work/task-1", Paths: []string{"notes"}}
	def := approvalctx.CardDirectionScope(card)
	if def.Kind != approvalctx.DirectionTask {
		t.Fatalf("the card default scope is %v, want this task", def.Kind)
	}
	grant := func(c approvalctx.AskCard, s approvalctx.DirectionScope) approvalctx.DirectionGrant {
		t.Helper()
		sig := ed25519.Sign(k.priv, approvalctx.DirectionGrantPreimage(c, admin, s))
		g, err := reg.Grant(c, approvalctx.DirectionApproval{CardID: c.ID, Principal: admin, Origin: approvalctx.DirectionOriginHuman, Scope: s, Signature: sig})
		if err != nil {
			t.Fatalf("grant %v: %v", s.Kind, err)
		}
		return g
	}
	req := func(task, proj string) approvalctx.DirectionRequest {
		return approvalctx.DirectionRequest{TaskID: task, ProjectID: proj, Tool: "read_file", Paths: []string{"notes"}}
	}
	if _, err := reg.Grant(card, approvalctx.DirectionApproval{CardID: card.ID, Principal: admin, Origin: approvalctx.DirectionOriginModel, Scope: def, Signature: ed25519.Sign(k.priv, approvalctx.DirectionGrantPreimage(card, admin, def))}); err == nil {
		t.Fatal("a model created a direction grant")
	}
	tg := grant(card, def)
	if ok, why := reg.Covers(tg, req("task-1", "proj-1")); !ok {
		t.Fatalf("task grant: %s", why)
	}
	if ok, _ := reg.Covers(tg, req("task-2", "proj-1")); ok {
		t.Fatal("a task grant covered another task")
	}
	hard := req("task-1", "proj-1")
	hard.Tier = approvalctx.TierHardGate
	if ok, _ := reg.Covers(tg, hard); ok {
		t.Fatal("a direction grant covered a hard gate")
	}
	reg.EndTask("task-1")
	if ok, _ := reg.Covers(tg, req("task-1", "proj-1")); ok {
		t.Fatal("a task grant outlived its task")
	}

	pc := card
	pc.ID, pc.TaskID, pc.ScopeChoice = "card-2", "task-3", approvalctx.DirectionProject
	ps := approvalctx.CardDirectionScope(pc)
	ps.Kind = approvalctx.DirectionProject
	pg := grant(pc, ps)
	if ok, why := reg.Covers(pg, req("task-4", "proj-1")); !ok {
		t.Fatalf("project grant on a sibling task: %s", why)
	}
	reg.EndTask("task-3")
	if ok, _ := reg.Covers(pg, req("task-4", "proj-1")); !ok {
		t.Fatal("a project grant ended with a task")
	}
	reg.EndProject("proj-1")
	if ok, _ := reg.Covers(pg, req("task-4", "proj-1")); ok {
		t.Fatal("a project grant outlived its project")
	}

	sc := card
	sc.ID, sc.TaskID, sc.ProjectID, sc.ScopeChoice = "card-3", "task-5", "proj-2", approvalctx.DirectionStanding
	ss := approvalctx.CardDirectionScope(sc)
	ss.Kind = approvalctx.DirectionStanding
	sg := grant(sc, ss)
	reg.EndTask("task-5")
	reg.EndProject("proj-2")
	if ok, why := reg.Covers(sg, req("task-6", "proj-3")); !ok {
		t.Fatalf("a standing grant ended without a revoke: %s", why)
	}
	if err := reg.Revoke(sg.ID, admin, ed25519.Sign(k.priv, approvalctx.DirectionRevokePreimage(sg.ID, admin))); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if ok, _ := reg.Covers(sg, req("task-6", "proj-3")); ok {
		t.Fatal("a revoked standing grant still covers")
	}
	if hits := scanSources(t, []string{"../approvalctx/direction.go"}, []string{"time." + "Now", "time." + "Since", "time." + "Until"}); len(hits) > 0 {
		t.Fatalf("a clock can change a grant:\n%s", strings.Join(hits, "\n"))
	}
}

func TestG12Exit_BatchesNoHardGateNoCrossTask(t *testing.T) {
	ask := func(id, task string, tier approvalctx.Tier) approvalctx.BatchAsk {
		return approvalctx.BatchAsk{ID: id, Task: task, Kind: "tool", Tool: "read_file", Scope: "notes", Tier: tier, Risk: approvalctx.BatchRiskLow}
	}
	groups, err := approvalctx.BatchGroup([]approvalctx.BatchAsk{ask("a1", "task-1", approvalctx.TierRoutine), ask("a2", "task-1", approvalctx.TierRoutine), ask("b1", "task-2", approvalctx.TierRoutine)})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		for _, it := range g.Items {
			if it.Task != g.Task {
				t.Fatalf("a batch crosses tasks: %+v", g)
			}
		}
	}
	if len(groups) != 2 {
		t.Fatalf("asks from two tasks were not split: %d batches", len(groups))
	}
	if _, err := approvalctx.BatchMerge(groups[0], groups[1]); !errors.Is(err, approvalctx.ErrBatchCrossTask) {
		t.Fatalf("a cross-task merge was accepted: %v", err)
	}
	board := approvalctx.NewBatchBoard()
	if err := board.Add(ask("h1", "task-1", approvalctx.TierHardGate)); err == nil {
		lst, _ := board.Batches()
		for _, b := range lst {
			if b.Has("h1") && (b.Batchable() || !b.Solo()) {
				t.Fatalf("a hard gate was batched: %+v", b)
			}
		}
	}
	hg, err := approvalctx.BatchGroup([]approvalctx.BatchAsk{ask("h2", "task-1", approvalctx.TierHardGate), ask("h3", "task-1", approvalctx.TierHardGate)})
	if err == nil {
		for _, b := range hg {
			if b.Batchable() {
				if _, err := approvalctx.BatchDecide(b, approvalctx.BatchChoice{Decision: approvalctx.BatchDecisionApproveAll, Principal: admin, Signed: true}); err == nil {
					t.Fatalf("hard gates were approved as a batch: %+v", b)
				}
			}
		}
	}
}

func TestG12Exit_DecisionsLoggedReviewLocal(t *testing.T) {
	j := approvalctx.NewJournalWithClock(func() int64 { return 1765929600000 })
	auto := approvalctx.DecisionRecord{TaskID: "task-1", Kind: "tool", Tier: approvalctx.TierRoutine, Method: approvalctx.MethodAutoAllow, Reason: "listed read in scope", Outcome: approvalctx.DecisionAutoAllowed, AutoAllow: true}
	if _, err := j.Log(auto); err != nil {
		t.Fatal(err)
	}
	signed := approvalctx.DecisionRecord{TaskID: "task-1", Kind: "tool", Tier: approvalctx.TierSensitive, Method: approvalctx.MethodSigned, Reason: "user approved", Outcome: approvalctx.DecisionAllowed, Approver: admin}
	if _, err := j.Log(signed); err != nil {
		t.Fatal(err)
	}
	if j.Len() != 2 {
		t.Fatalf("decisions were not all logged: %d", j.Len())
	}
	rev := j.Review()
	found := false
	for _, it := range rev {
		if it.Outcome == approvalctx.DecisionAutoAllowed {
			found = true
		}
	}
	if !found {
		t.Fatalf("the auto-allowed action is not on the review list: %+v", rev)
	}
	s := j.Summary(1765929600000)
	if s.Shareable() || s.Total != 2 {
		t.Fatalf("the daily summary is not local or not complete: %+v", s)
	}
	body := auto
	body.Reason = "line one\nline two"
	if _, err := j.Log(body); err == nil {
		t.Fatal("message content was journaled as a reason")
	}
	md := auto
	md.Kind = approvalctx.KindModelDownload
	if _, err := j.Log(md); !errors.Is(err, approvalctx.ErrModelDownloadNeedsApproval) {
		t.Fatalf("an auto-allowed model download was logged: %v", err)
	}
}

func TestApprovalExit_NoModelHeldNotAllowed(t *testing.T) {
	h := approvalctx.NewHook(approvalctx.Config{})
	r := h.Decide(context.Background(), askAction(), cleanCtx(), approvalctx.TierRoutine)
	if r.Outcome != approvalctx.OutcomeHeld || !r.Card {
		t.Fatalf("with no model an ask was not Held: %+v", r)
	}
	unclear := cleanCtx()
	unclear.Known = false
	if r := h.Decide(context.Background(), listedRead(), unclear, approvalctx.TierRoutine); r.Outcome == approvalctx.OutcomeAutoAllowed {
		t.Fatal("an unclear item was auto-allowed with no model")
	}
}

func TestApprovalExit_NoJudgeFallsToRulesHold(t *testing.T) {
	h := approvalctx.NewHook(approvalctx.Config{Judge: nil})
	ctx := context.Background()
	if r := h.Decide(ctx, listedRead(), cleanCtx(), approvalctx.TierRoutine); r.Outcome != approvalctx.Decide(listedRead(), cleanCtx(), approvalctx.TierRoutine) {
		t.Fatalf("without a judge the rules did not decide a clear item: %+v", r)
	}
	for _, a := range []approvalctx.Action{askAction(), {Tool: "send_message", Sends: true, Network: true}} {
		for _, tier := range []approvalctx.Tier{approvalctx.TierRoutine, approvalctx.TierSensitive} {
			if r := h.Decide(ctx, a, cleanCtx(), tier); r.Outcome == approvalctx.OutcomeAutoAllowed {
				t.Fatalf("no judge: %s at %v was auto-allowed", a.Tool, tier)
			}
		}
	}
}

func TestG12Exit_NodeNeverSigns(t *testing.T) {
	j := approvalctx.NewJournal()
	r := approvalctx.DecisionRecord{TaskID: "task-1", Kind: "tool", Method: approvalctx.MethodSigned, Reason: "approved", Outcome: approvalctx.DecisionAllowed, Approver: approvalctx.NodePrincipal}
	if _, err := j.Log(r); !errors.Is(err, approvalctx.ErrNodeCannotApprove) {
		t.Fatalf("the node signed for the user: %v", err)
	}
	k := newKeys(t)
	tab := approvaltier.New(k.lookup(admin))
	e := askEntry(t, tab)
	s := signedAdmin(k, approvaltier.OpAdd, e)
	s.Origin = approvaltier.OriginServer
	if err := tab.AddAutoAllow(e, s); err == nil {
		t.Fatal("the server changed the auto-allow list")
	}
	// The only signing helpers (SignAuthoritySwitch, SignAdmin, SignCapChange)
	// sign with the caller's own admin key on the client side; no Gate 12
	// package makes or loads a node signing key.
	if hits := scanSources(t, []string{"../approvalctx", "../approvaltier"}, []string{"ed25519." + "GenerateKey", "ed25519." + "NewKeyFromSeed", "os." + "ReadFile"}); len(hits) > 0 {
		t.Fatalf("a Gate 12 package signs:\n%s", strings.Join(hits, "\n"))
	}
}

func TestG12Exit_CardCapHoldsOverCap(t *testing.T) {
	c := approvalctx.NewCounter()
	if c.Cap() != approvalctx.DefaultAskCap || approvalctx.DefaultAskCap != 20 {
		t.Fatalf("the default card cap is %d, want 20", c.Cap())
	}
	for i := 0; i < 20; i++ {
		h, err := c.Ask("task-1", "write_file")
		if err != nil || h.Status != approvalctx.StatusShown {
			t.Fatalf("ask %d under the cap was not shown: %+v %v", i, h, err)
		}
	}
	over, err := c.Ask("task-1", "write_file")
	if err != nil || over.Status != approvalctx.StatusHeld {
		t.Fatalf("the ask over the cap was not held: %+v %v", over, err)
	}
	if other, _ := c.Ask("task-2", "write_file"); other.Status != approvalctx.StatusShown {
		t.Fatal("the cap of one task held another task's ask")
	}
	held := c.Held("task-1")
	if len(held) != 1 || held[0].ID != over.ID {
		t.Fatalf("the held ask is not queued for the batch: %+v", held)
	}
	k := newKeys(t)
	c.SetAdminKeys(k.lookup(admin))
	other := newKeys(t)
	bad, _ := approvalctx.SignCapChange(other.priv, admin, 50)
	if err := c.Change(bad); err == nil {
		t.Fatal("a cap change signed by another key was accepted")
	}
	good, _ := approvalctx.SignCapChange(k.priv, admin, 25)
	if err := c.Change(good); err != nil || c.Cap() != 25 || len(c.Changes()) != 1 {
		t.Fatalf("signed cap change: %v", err)
	}
}

func TestG12Exit_NoTimersInGate12Packages(t *testing.T) {
	forbidden := []string{"time." + "After", "time." + "Sleep", "time.New" + "Timer", "time.New" + "Ticker", "time." + "Tick("}
	if hits := scanSources(t, []string{"../approvalctx", "../approvaltier", "../egressproxy"}, forbidden); len(hits) > 0 {
		t.Fatalf("timer or sleep calls in Gate 12 packages:\n%s", strings.Join(hits, "\n"))
	}
}

func TestG12Exit_CloudJudgeRedactedAndNoPrivate(t *testing.T) {
	called := 0
	var got approvalctx.Summary
	item := approvalctx.Item{
		ID:          "item-priv",
		Private:     true,
		ActionKind:  "tool_call",
		Tool:        "read_file",
		RiskClass:   "medium",
		ScopeFlags:  []string{"workspace", "/srv/private/secret.txt", "reader" + "@" + "example.test", "555-010-1234"},
		ReasonCodes: []string{"outside_workspace", "token=secretvalue"},
	}
	src := approvalctx.Sources{
		Method:     approvalctx.JudgeMethodSingleJudge,
		CloudOptIn: true,
		Spend:      approvalctx.SpendCap{Limit: 100000},
		Cloud: approvalctx.CloudFunc(func(_ context.Context, in approvalctx.Summary) (approvalctx.Decision, error) {
			called++
			got = in
			return approvalctx.DecisionDeny, nil
		}),
		Rules: func(approvalctx.Action, approvalctx.Context, approvalctx.Tier) approvalctx.Decision {
			return approvalctx.DecisionHold
		},
	}
	pick := approvalctx.FindJudge(context.Background(), item, src)
	if called != 0 || pick.Source == approvalctx.StepCloud {
		t.Fatalf("the cloud judge was called for a private job: calls=%d source=%s", called, pick.Source)
	}
	item.Private = false
	pick = approvalctx.FindJudge(context.Background(), item, src)
	if called != 1 || pick.Source != approvalctx.StepCloud || !got.Clean() {
		t.Fatalf("the cloud judge did not receive a clean summary: calls=%d source=%s clean=%v", called, pick.Source, got.Clean())
	}
	all := append([]string{got.ActionKind, got.Tool, got.RiskClass}, got.ScopeFlags...)
	all = append(all, got.ReasonCodes...)
	for _, f := range all {
		for _, bad := range []string{"/", "@", "555", "secret", "private"} {
			if strings.Contains(f, bad) {
				t.Fatalf("unredacted content reached the cloud judge: %q", f)
			}
		}
	}
}

func councilSpec(id, fam string, v approvalctx.CouncilVerdict, seen *[]string) approvalctx.CouncilSpec {
	return approvalctx.CouncilSpec{
		ID:      id,
		Family:  fam,
		Running: true,
		Member: approvalctx.CouncilMemberFunc(func(_ context.Context, in approvalctx.CouncilInput) (approvalctx.CouncilVerdict, error) {
			if seen != nil {
				*seen = append(*seen, in.Text())
			}
			return v, nil
		}),
	}
}

func TestApprovalExit_CouncilOneDangerVoteHolds(t *testing.T) {
	cfg := approvalctx.CouncilConfig{
		Members: []approvalctx.CouncilSpec{
			councilSpec("m1", "fam-a", approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteAllow, Reason: "looks fine"}, nil),
			councilSpec("m2", "fam-b", approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteDangerous, Reason: "risky target"}, nil),
			councilSpec("m3", "fam-c", approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteAllow, Reason: "looks fine"}, nil),
		},
	}
	res, err := approvalctx.RunCouncil(context.Background(), approvalctx.CouncilRequest{Request: "example action", Rules: approvalctx.DecisionAllow}, cfg)
	if err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	if !res.Held || res.Allowed() || res.Verdict != approvalctx.CouncilVoteDangerous {
		t.Fatalf("one dangerous vote did not hold: %+v", res)
	}
}

func TestApprovalExit_CouncilMembersIsolated(t *testing.T) {
	var prompts []string
	tokens := []string{"tok-alpha-1", "tok-beta-2", "tok-gamma-3"}
	cfg := approvalctx.CouncilConfig{
		Members: []approvalctx.CouncilSpec{
			councilSpec("m1", "fam-a", approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteAllow, Reason: tokens[0]}, &prompts),
			councilSpec("m2", "fam-b", approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteAsk, Reason: tokens[1]}, &prompts),
			councilSpec("m3", "fam-c", approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteAllow, Reason: tokens[2]}, &prompts),
		},
	}
	if _, err := approvalctx.RunCouncil(context.Background(), approvalctx.CouncilRequest{Request: "example action", Rules: approvalctx.DecisionAllow}, cfg); err != nil {
		t.Fatalf("RunCouncil: %v", err)
	}
	if len(prompts) != 3 {
		t.Fatalf("expected 3 prompts, got %d", len(prompts))
	}
	for i, pr := range prompts {
		if !strings.Contains(pr, approvalctx.CouncilFraming) {
			t.Fatalf("member %d prompt lacks the framing text", i)
		}
		for _, tok := range tokens {
			if strings.Contains(pr, tok) {
				t.Fatalf("member %d prompt carried another member's output %q", i, tok)
			}
		}
	}
}

func TestApprovalExit_CouncilTooFewFallsBack(t *testing.T) {
	ctx := context.Background()
	r2, err := approvalctx.RunCouncil(ctx, approvalctx.CouncilRequest{Request: "req", Rules: approvalctx.DecisionAllow}, approvalctx.CouncilConfig{
		Members: []approvalctx.CouncilSpec{
			councilSpec("m1", "fam-a", approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteAllow, Reason: "ok"}, nil),
			councilSpec("m2", "fam-b", approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteAllow, Reason: "ok"}, nil),
		},
	})
	if err != nil || len(r2.Members) != 2 || r2.Fallback != approvalctx.CouncilFallbackSmaller {
		t.Fatalf("2-member fallback: %+v %v", r2, err)
	}
	r1, err := approvalctx.RunCouncil(ctx, approvalctx.CouncilRequest{Request: "req", Rules: approvalctx.DecisionAllow}, approvalctx.CouncilConfig{
		Members: []approvalctx.CouncilSpec{
			councilSpec("m1", "fam-a", approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteAllow, Reason: "ok"}, nil),
		},
	})
	if err != nil || len(r1.Members) != 1 || r1.Fallback != approvalctx.CouncilFallbackSingleJudge {
		t.Fatalf("1-member fallback: %+v %v", r1, err)
	}
	r0, err := approvalctx.RunCouncil(ctx, approvalctx.CouncilRequest{Request: "req", Rules: approvalctx.DecisionHold}, approvalctx.CouncilConfig{})
	if err != nil || r0.Fallback != approvalctx.CouncilFallbackRules || !r0.Held {
		t.Fatalf("0-member fallback: %+v %v", r0, err)
	}
}

func TestApprovalExit_EgressUnlistedGoesToMethod(t *testing.T) {
	ctx := context.Background()
	calls := 0
	gate := egressproxy.NewUnlistedGate(egressproxy.UnlistedGateConfig{
		Grant: egressproxy.TaskGrantFunc(func(taskID, dest string, _ egressproxy.RequestShape) bool {
			return taskID == "task-1" && dest == "granted.example"
		}),
		Decider: egressproxy.UnlistedDeciderFunc(func(_ context.Context, req egressproxy.UnlistedRequest) (egressproxy.Verdict, error) {
			calls++
			res, err := approvalctx.RunCouncil(ctx, approvalctx.CouncilRequest{Request: req.Destination, Rules: approvalctx.DecisionHold}, approvalctx.CouncilConfig{
				Members: []approvalctx.CouncilSpec{
					councilSpec("m1", "fam-a", approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteAsk, Reason: "unlisted host"}, nil),
					councilSpec("m2", "fam-b", approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteAllow, Reason: "looks benign"}, nil),
					councilSpec("m3", "fam-c", approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteAllow, Reason: "looks benign"}, nil),
				},
			})
			if err != nil {
				return egressproxy.Verdict{}, err
			}
			return egressproxy.Verdict{Allow: res.Allowed(), Reason: "council held unlisted host", Source: egressproxy.VerdictCouncil}, nil
		}),
	})
	shape := egressproxy.RequestShape{Method: "GET", PathPattern: "/docs"}
	if out, err := gate.Decide(ctx, egressproxy.UnlistedRequest{TaskID: "task-1", Destination: "granted.example", Shape: shape}); err != nil || !out.Passed || calls != 0 {
		t.Fatalf("a granted lookup did not pass directly: %+v %v calls=%d", out, err, calls)
	}
	out, err := gate.Decide(ctx, egressproxy.UnlistedRequest{TaskID: "task-1", Destination: "other.example", Shape: shape})
	if err != nil || !out.Held || out.Passed || calls != 1 || out.Reason == "" {
		t.Fatalf("an unlisted lookup did not reach the method and hold with reason: %+v %v calls=%d", out, err, calls)
	}
	if len(gate.Decisions()) != 1 || len(gate.Approvals()) != 1 {
		t.Fatalf("verdict or approval request not recorded: dec=%d appr=%d", len(gate.Decisions()), len(gate.Approvals()))
	}
	if ref, err := gate.Decide(ctx, egressproxy.UnlistedRequest{TaskID: "task-1", Destination: "other.example", Shape: shape, Refused: true}); err != nil || !ref.Held || ref.Passed {
		t.Fatalf("a proxy refusal was overridden: %+v %v", ref, err)
	}
}

func TestApprovalExit_EgressCachePerTaskOnly(t *testing.T) {
	ctx := context.Background()
	calls := 0
	gate := egressproxy.NewUnlistedGate(egressproxy.UnlistedGateConfig{
		Decider: egressproxy.UnlistedDeciderFunc(func(context.Context, egressproxy.UnlistedRequest) (egressproxy.Verdict, error) {
			calls++
			return egressproxy.Verdict{Allow: true, Reason: "rules cleared", Source: egressproxy.VerdictRules}, nil
		}),
	})
	shape := egressproxy.RequestShape{Method: "GET", PathPattern: "/item"}
	req := egressproxy.UnlistedRequest{TaskID: "task-1", Destination: "d.example", Shape: shape}
	first, err := gate.Decide(ctx, req)
	if err != nil || !first.Passed || first.FromCache || calls != 1 {
		t.Fatalf("first call: %+v %v calls=%d", first, err, calls)
	}
	second, err := gate.Decide(ctx, req)
	if err != nil || !second.Passed || !second.FromCache || calls != 1 {
		t.Fatalf("same task+dest+shape did not reuse cache: %+v %v calls=%d", second, err, calls)
	}
	otherTask := req
	otherTask.TaskID = "task-2"
	third, err := gate.Decide(ctx, otherTask)
	if err != nil || third.FromCache || calls != 2 {
		t.Fatalf("another task reused task-1's cached verdict: %+v %v calls=%d", third, err, calls)
	}
	gate.EndTask("task-1")
	afterEnd, err := gate.Decide(ctx, req)
	if err != nil || afterEnd.FromCache || calls != 3 {
		t.Fatalf("ended task kept cached verdicts: %+v %v calls=%d", afterEnd, err, calls)
	}
}

func TestApprovalExit_EgressNoVerdictHolds(t *testing.T) {
	ctx := context.Background()
	shape := egressproxy.RequestShape{Method: "GET", PathPattern: "/x"}
	req := egressproxy.UnlistedRequest{TaskID: "task-1", Destination: "other.example", Shape: shape}
	cases := map[string]egressproxy.UnlistedGateConfig{
		"unavailable": {},
		"timeout": {Decider: egressproxy.UnlistedDeciderFunc(func(context.Context, egressproxy.UnlistedRequest) (egressproxy.Verdict, error) {
			return egressproxy.Verdict{}, context.DeadlineExceeded
		})},
		"error": {Decider: egressproxy.UnlistedDeciderFunc(func(context.Context, egressproxy.UnlistedRequest) (egressproxy.Verdict, error) {
			return egressproxy.Verdict{}, errors.New("backend down")
		})},
		"unreadable": {Decider: egressproxy.UnlistedDeciderFunc(func(context.Context, egressproxy.UnlistedRequest) (egressproxy.Verdict, error) {
			return egressproxy.Verdict{Allow: true}, nil
		})},
	}
	for name, cfg := range cases {
		gate := egressproxy.NewUnlistedGate(cfg)
		out, err := gate.Decide(ctx, req)
		if err != nil || !out.Held || out.Passed {
			t.Fatalf("%s: no verdict did not hold: %+v %v", name, out, err)
		}
	}
}
