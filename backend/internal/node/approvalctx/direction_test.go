package approvalctx

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
)

const directionPrincipal = "owner-1"

// directionTier returns a tier that is not a hard gate. The package fixes only
// the hard-gate tier; every other tier is ordinary. It takes no testing.T so it
// can be used from plain table helpers.
func directionTier() Tier {
	for i := 0; i < 64; i++ {
		cand := Tier(i)
		if !cand.Hard() {
			return cand
		}
	}
	return Tier(0)
}

func directionKeys(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key is not ed25519")
	}
	return priv, directionPrincipal
}

func directionRegistry(t *testing.T, priv ed25519.PrivateKey, principal string) *DirectionRegistry {
	t.Helper()
	var humans DirectionHumanKeyFunc
	if priv != nil {
		pub := priv.Public().(ed25519.PublicKey)
		humans = func(p string) (ed25519.PublicKey, bool) {
			if p == principal {
				return pub, true
			}
			return nil, false
		}
	} else {
		humans = func(string) (ed25519.PublicKey, bool) { return nil, false }
	}
	r := NewDirectionRegistry(humans)
	r.SetAgentCheck(func(p string) bool { return p == "agent-1" || p == "model-1" })
	if err := r.StartProject("proj-1"); err != nil {
		t.Fatalf("start project: %v", err)
	}
	if err := r.StartProject("proj-2"); err != nil {
		t.Fatalf("start project: %v", err)
	}
	if err := r.StartTask("task-1", "proj-1"); err != nil {
		t.Fatalf("start task: %v", err)
	}
	if err := r.StartTask("task-2", "proj-1"); err != nil {
		t.Fatalf("start task: %v", err)
	}
	if err := r.StartTask("task-3", "proj-2"); err != nil {
		t.Fatalf("start task: %v", err)
	}
	return r
}

func directionCard(tool, taskID, projectID string, paths []string) AskCard {
	return AskCard{
		ID:            "card-" + taskID,
		Tool:          tool,
		Tier:          directionTier(),
		TaskID:        taskID,
		ProjectID:     projectID,
		WorkspaceRoot: "workspace/" + taskID,
		Paths:         append([]string(nil), paths...),
	}
}

func directionSign(t *testing.T, priv ed25519.PrivateKey, card AskCard, principal string, scope DirectionScope) []byte {
	t.Helper()
	return ed25519.Sign(priv, DirectionGrantPreimage(card, principal, scope))
}

func directionApprove(t *testing.T, priv ed25519.PrivateKey, card AskCard, principal string, scope DirectionScope) DirectionApproval {
	t.Helper()
	return DirectionApproval{
		CardID:    card.ID,
		Principal: principal,
		Origin:    DirectionOriginHuman,
		Scope:     scope,
		Signature: directionSign(t, priv, card, principal, scope),
	}
}

func TestG12Direction_CardDefaultScopeIsTask(t *testing.T) {
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	got := CardDirectionScope(card)
	if got.Kind != DirectionTask {
		t.Fatalf("default scope kind = %v, want task", got.Kind)
	}
	if got.TaskID != "task-1" {
		t.Fatalf("default scope task = %q, want task-1", got.TaskID)
	}
	if len(got.Paths) != 1 || got.Paths[0] != "notes" {
		t.Fatalf("default scope paths = %v, want [notes]", got.Paths)
	}
}

func TestG12Direction_TaskGrantCoversSameToolAndScope(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	scope := CardDirectionScope(card)
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, scope))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	ok, why := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file", Paths: []string{"notes/plan.md"}})
	if !ok {
		t.Fatalf("grant does not cover the same tool and scope: %s", why)
	}
	ok, why = r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file", Paths: []string{"notes"}})
	if !ok {
		t.Fatalf("grant does not cover the granted path itself: %s", why)
	}
}

func TestG12Direction_TaskGrantDoesNotCoverOtherTask(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, CardDirectionScope(card)))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-2", Tool: "read_file", Paths: []string{"notes"}}); ok {
		t.Fatal("a task grant covers another task")
	}
}

func TestG12Direction_TaskGrantDoesNotCoverOtherTool(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, CardDirectionScope(card)))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "write_file", Paths: []string{"notes"}}); ok {
		t.Fatal("a task grant covers another tool")
	}
}

func TestG12Direction_TaskGrantDoesNotCoverOtherScope(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, CardDirectionScope(card)))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file", Paths: []string{"secrets"}}); ok {
		t.Fatal("a task grant covers a path outside the scope")
	}
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file", Paths: []string{"notes/../secrets"}}); ok {
		t.Fatal("a task grant covers a path that escapes the scope")
	}
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file"}); ok {
		t.Fatal("a task grant covers an action with no path")
	}
}

func TestG12Direction_TaskGrantEndsWithTask(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, CardDirectionScope(card)))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	r.EndTask("task-1")
	if ok, why := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file", Paths: []string{"notes"}}); ok {
		t.Fatalf("a task grant outlives its task: %s", why)
	}
	for _, e := range r.Journal() {
		if e.Kind == DirectionEventEnd && e.GrantID == g.ID {
			return
		}
	}
	t.Fatal("the task end is not logged")
}

func TestG12Direction_ProjectGrantCoversOnlyItsProject(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	scope := CardDirectionScope(card)
	scope.Kind = DirectionProject
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, scope))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	if ok, why := r.Covers(g, DirectionRequest{TaskID: "task-2", ProjectID: "proj-1", Tool: "read_file", Paths: []string{"notes"}}); !ok {
		t.Fatalf("a project grant does not cover another task of its project: %s", why)
	}
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-3", ProjectID: "proj-2", Tool: "read_file", Paths: []string{"notes"}}); ok {
		t.Fatal("a project grant covers another project")
	}
}

func TestG12Direction_ProjectGrantEndsWithProject(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	scope := CardDirectionScope(card)
	scope.Kind = DirectionProject
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, scope))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	r.EndProject("proj-1")
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-2", ProjectID: "proj-1", Tool: "read_file", Paths: []string{"notes"}}); ok {
		t.Fatal("a project grant outlives its project")
	}
}

func TestG12Direction_StandingGrantLastsUntilRevoked(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	scope := CardDirectionScope(card)
	scope.Kind = DirectionStanding
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, scope))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	r.EndTask("task-1")
	if ok, why := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file", Paths: []string{"notes"}}); !ok {
		t.Fatalf("a standing grant ended with a task: %s", why)
	}
	if ok, why := r.Covers(g, DirectionRequest{TaskID: "task-9", Tool: "read_file", Paths: []string{"notes"}}); !ok {
		t.Fatalf("a standing grant does not cover a later task: %s", why)
	}
	pre := DirectionRevokePreimage(g.ID, principal)
	if err := r.Revoke(g.ID, principal, ed25519.Sign(priv, pre)); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-9", Tool: "read_file", Paths: []string{"notes"}}); ok {
		t.Fatal("a revoked standing grant still covers")
	}
}

func TestG12Direction_RevokeIsLogged(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, CardDirectionScope(card)))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	pre := DirectionRevokePreimage(g.ID, principal)
	if err := r.Revoke(g.ID, principal, ed25519.Sign(priv, pre)); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	found := false
	for _, e := range r.Journal() {
		if e.Kind == DirectionEventRevoke && e.GrantID == g.ID && e.Principal == principal {
			found = true
		}
	}
	if !found {
		t.Fatal("the revoke is not logged")
	}
	if len(r.Review()) != 0 {
		t.Fatalf("a revoked grant is still on the review list: %v", r.Review())
	}
}

func TestG12Direction_RevokeUnsignedRefused(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, CardDirectionScope(card)))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	if err := r.Revoke(g.ID, principal, nil); err == nil {
		t.Fatal("an unsigned revoke was accepted")
	}
	other, _ := directionKeys(t)
	wrong := DirectionRevokePreimage(g.ID, principal)
	if err := r.Revoke(g.ID, principal, ed25519.Sign(other, wrong)); err == nil {
		t.Fatal("a revoke signed by another human was accepted")
	}
	if err := r.Revoke("no-such-grant", principal, ed25519.Sign(priv, wrong)); err == nil {
		t.Fatal("revoking an unknown grant was accepted")
	}
	if err := r.Revoke(g.ID, principal, ed25519.Sign(priv, wrong)); err != nil {
		t.Fatalf("the signed revoke was refused: %v", err)
	}
	if err := r.Revoke(g.ID, principal, ed25519.Sign(priv, wrong)); err == nil {
		t.Fatal("a second revoke of the same grant was accepted")
	}
}

func TestG12Direction_RevokeByAgentRefused(t *testing.T) {
	priv, principal := directionKeys(t)
	agentPub, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate agent key: %v", err)
	}
	r := NewDirectionRegistry(func(p string) (ed25519.PublicKey, bool) {
		switch p {
		case principal:
			return priv.Public().(ed25519.PublicKey), true
		case "agent-1":
			return agentPub, true
		}
		return nil, false
	})
	r.SetAgentCheck(func(p string) bool { return p == "agent-1" })
	if err := r.StartTask("task-1", "proj-1"); err != nil {
		t.Fatalf("start task: %v", err)
	}
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, CardDirectionScope(card)))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	pre := DirectionRevokePreimage(g.ID, "agent-1")
	if err := r.Revoke(g.ID, "agent-1", ed25519.Sign(agentPriv, pre)); err == nil {
		t.Fatal("an agent revoked a grant")
	}
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file", Paths: []string{"notes"}}); !ok {
		t.Fatal("the grant stopped covering after a refused revoke")
	}
}

func TestG12Direction_NoClockChangesGrant(t *testing.T) {
	src, err := os.ReadFile("direction.go")
	if err != nil {
		t.Fatalf("read source: %v", err)
	}
	if strings.Contains(string(src), `"time"`) {
		t.Fatal("direction.go imports time; a grant must never change on a clock")
	}
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, CardDirectionScope(card)))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	before, why := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file", Paths: []string{"notes"}})
	// Simulated elapsed time: nothing but explicit events may change the grant.
	for i := 0; i < 1000; i++ {
		_ = i
	}
	after, why2 := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file", Paths: []string{"notes"}})
	if before != after || why != why2 {
		t.Fatal("the grant changed without a signed human act or an end event")
	}
	if g.Scope.Kind != DirectionTask {
		t.Fatal("the grant scope changed on its own")
	}
}

func TestG12Direction_TaintVoids(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, CardDirectionScope(card)))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	r.TaintTask("task-1")
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file", Paths: []string{"notes"}}); ok {
		t.Fatal("a tainted task is still covered")
	}
	stored, _ := r.GrantByID(g.ID)
	if !stored.Voided {
		t.Fatal("the grant is not void after taint")
	}
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file", Paths: []string{"notes"}, Tainted: true}); ok {
		t.Fatal("a tainted request is still covered")
	}
	taintedCard := directionCard("read_file", "task-2", "proj-1", []string{"notes"})
	taintedCard.Tainted = true
	if _, err := r.Grant(taintedCard, directionApprove(t, priv, taintedCard, principal, CardDirectionScope(taintedCard))); err == nil {
		t.Fatal("a grant was created from a tainted card")
	}
}

func TestG12Direction_HardGateNotCovered(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, CardDirectionScope(card)))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	if ok, why := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "read_file", Paths: []string{"notes"}, Tier: TierHardGate}); ok {
		t.Fatalf("a hard gate is covered: %s", why)
	}
	hardCard := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	hardCard.Tier = TierHardGate
	if _, err := r.Grant(hardCard, directionApprove(t, priv, hardCard, principal, CardDirectionScope(hardCard))); err == nil {
		t.Fatal("a grant was created for a hard gate card")
	}
}

func TestG12Direction_UnsignedRefused(t *testing.T) {
	_, principal := directionKeys(t)
	r := directionRegistry(t, nil, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	scope := CardDirectionScope(card)
	ap := DirectionApproval{CardID: card.ID, Principal: principal, Origin: DirectionOriginHuman, Scope: scope}
	if _, err := r.Grant(card, ap); err == nil {
		t.Fatal("an unsigned approval was accepted")
	}
	ap.Signature = []byte{1, 2, 3}
	if _, err := r.Grant(card, ap); err == nil {
		t.Fatal("an approval with a malformed signature was accepted")
	}
	ap.Principal = ""
	ap.Signature = []byte{1, 2, 3, 4}
	if _, err := r.Grant(card, ap); err == nil {
		t.Fatal("an approval with no principal was accepted")
	}
}

func TestG12Direction_AgentCreatedRefused(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	scope := CardDirectionScope(card)
	sig := directionSign(t, priv, card, principal, scope)
	agentAp := DirectionApproval{CardID: card.ID, Principal: principal, Origin: DirectionOriginAgent, Scope: scope, Signature: sig}
	if _, err := r.Grant(card, agentAp); err == nil {
		t.Fatal("an agent-created grant was accepted")
	}
	modelAp := DirectionApproval{CardID: card.ID, Principal: principal, Origin: DirectionOriginModel, Scope: scope, Signature: sig}
	if _, err := r.Grant(card, modelAp); err == nil {
		t.Fatal("a model-created grant was accepted")
	}
	agentAp2 := DirectionApproval{CardID: card.ID, Principal: "agent-1", Origin: DirectionOriginHuman, Scope: scope, Signature: sig}
	if _, err := r.Grant(card, agentAp2); err == nil {
		t.Fatal("a grant signed under an agent principal was accepted")
	}
	unknownAp := DirectionApproval{CardID: card.ID, Principal: "coowner-1", Origin: DirectionOriginHuman, Scope: scope, Signature: sig}
	if _, err := r.Grant(card, unknownAp); err == nil {
		t.Fatal("a grant signed under an unknown principal was accepted")
	}
}

func TestG12Direction_GrantNeverWidensItself(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	wide := CardDirectionScope(card)
	wide.Paths = append([]string(nil), card.Paths...)
	wide.Paths = append(wide.Paths, "secrets")
	if _, err := r.Grant(card, directionApprove(t, priv, card, principal, wide)); err == nil {
		t.Fatal("a wider scope than the card was accepted")
	}
	otherTool := CardDirectionScope(card)
	otherTool.Tool = "write_file"
	if _, err := r.Grant(card, directionApprove(t, priv, card, principal, otherTool)); err == nil {
		t.Fatal("another tool than the card was accepted")
	}
	otherTask := CardDirectionScope(card)
	otherTask.TaskID = "task-2"
	if _, err := r.Grant(card, directionApprove(t, priv, card, principal, otherTask)); err == nil {
		t.Fatal("another task than the card was accepted")
	}
}

func TestG12Direction_DomainGrantCoversOnlyThatDomain(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := AskCard{ID: "card-task-1", Tool: "fetch", Tier: directionTier(), TaskID: "task-1", ProjectID: "proj-1", Domain: "files.example"}
	scope := CardDirectionScope(card)
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, scope))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	if ok, why := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "fetch", Domain: "files.example"}); !ok {
		t.Fatalf("the domain grant does not cover its domain: %s", why)
	}
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "fetch", Domain: "other.example"}); ok {
		t.Fatal("the domain grant covers another domain")
	}
	if ok, _ := r.Covers(g, DirectionRequest{TaskID: "task-1", Tool: "fetch", Paths: []string{"notes"}}); ok {
		t.Fatal("the domain grant covers paths")
	}
	bad := AskCard{ID: "card-bad", Tool: "fetch", Tier: directionTier(), TaskID: "task-1", ProjectID: "proj-1", Domain: "https://files.example/x"}
	badScope := CardDirectionScope(bad)
	if _, err := r.Grant(bad, directionApprove(t, priv, bad, principal, badScope)); err == nil {
		t.Fatal("a malformed domain was accepted")
	}
	both := AskCard{ID: "card-both", Tool: "fetch", Tier: directionTier(), TaskID: "task-1", ProjectID: "proj-1", Domain: "files.example", Paths: []string{"notes"}}
	bothScope := CardDirectionScope(both)
	if _, err := r.Grant(both, directionApprove(t, priv, both, principal, bothScope)); err == nil {
		t.Fatal("a scope with both a domain and paths was accepted")
	}
}

func TestG12Direction_ReviewListsGrants(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	g, err := r.Grant(card, directionApprove(t, priv, card, principal, CardDirectionScope(card)))
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	list := r.Review()
	if len(list) != 1 || list[0].ID != g.ID {
		t.Fatalf("review list = %v, want the one grant", list)
	}
	if len(r.Journal()) == 0 {
		t.Fatal("the grant is not logged")
	}
}

func TestG12Direction_EndedTaskRefusesNewGrant(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	r.EndTask("task-1")
	card := directionCard("read_file", "task-1", "proj-1", []string{"notes"})
	if _, err := r.Grant(card, directionApprove(t, priv, card, principal, CardDirectionScope(card))); err == nil {
		t.Fatal("a grant was created for an ended task")
	}
}

func TestDirectionRegistry_ConcurrentRaceSafe(t *testing.T) {
	priv, principal := directionKeys(t)
	r := directionRegistry(t, priv, principal)
	tier := directionTier()
	const workers = 8
	const perWorker = 10

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		w := w
		go func() {
			defer wg.Done()
			proj := fmt.Sprintf("cproj-%d", w)
			_ = r.StartProject(proj)
			for i := 0; i < perWorker; i++ {
				taskID := fmt.Sprintf("ctask-%d-%d", w, i)
				_ = r.StartTask(taskID, proj)
				card := AskCard{
					ID:        fmt.Sprintf("ccard-%d-%d", w, i),
					TaskID:    taskID,
					ProjectID: proj,
					Tool:      "write_file",
					Tier:      tier,
					Paths:     []string{"src"},
				}
				scope := CardDirectionScope(card)
				g, err := r.Grant(card, directionApprove(t, priv, card, principal, scope))
				if err != nil {
					t.Errorf("worker %d iter %d Grant: %v", w, i, err)
					return
				}
				_, _ = r.Covers(g, DirectionRequest{
					TaskID:    taskID,
					ProjectID: proj,
					Tool:      "write_file",
					Tier:      tier,
					Paths:     []string{"src/main.go"},
				})
				_ = r.Review()
				_ = r.Journal()
				_, _ = r.GrantByID(g.ID)
				if i%2 == 0 {
					r.EndTask(taskID)
				} else {
					sig := ed25519.Sign(priv, DirectionRevokePreimage(g.ID, principal))
					_ = r.Revoke(g.ID, principal, sig)
				}
			}
			r.EndProject(proj)
		}()
	}
	wg.Wait()
}
