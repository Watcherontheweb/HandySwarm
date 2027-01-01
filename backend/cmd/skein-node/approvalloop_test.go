package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/grant"
	"skeinworks/shim/internal/node/toolpolicy"
)

func g525Card() (toolpolicy.Request, toolpolicy.Outcome) {
	req := toolpolicy.Request{Raw: []string{"notes.txt"}, Tool: "cat", Agent: "agent-1", Root: "/srv/ws-a", Fresh: true}
	out := toolpolicy.Outcome{Verdict: toolpolicy.VerdictCard, Class: "medium", Reasons: []string{"writes_inside_root"}}
	return req, out
}

func TestG525Proposals_RecordCarriesRootRoomCanon(t *testing.T) {
	tab := NewProposalTable(4)
	req, out := g525Card()
	id := tab.AddIn("agent:agent-1", "", "room-a", req, out, "", nil, []string{"--", "notes.txt"})
	if id == "" {
		t.Fatal("no id")
	}
	rec, ok := tab.Record(id)
	if !ok {
		t.Fatal("record missing")
	}
	if rec.ID != id || rec.Tool != "cat" || rec.Agent != "agent-1" || rec.Root != "/srv/ws-a" || rec.Room != "room-a" {
		t.Fatalf("record %+v", rec)
	}
	if len(rec.Argv) != 2 || rec.Argv[0] != "--" {
		t.Fatalf("argv %v, want the canonical argv", rec.Argv)
	}
	if _, ok := tab.Record("nope"); ok {
		t.Fatal("unknown id answered")
	}
}

func TestG525Proposals_AddKeepsRawArgvAndNoRoom(t *testing.T) {
	tab := NewProposalTable(4)
	req, out := g525Card()
	req.Agent = ""
	id := tab.Add("s1", "", req, out, "", nil)
	rec, ok := tab.Record(id)
	if !ok || rec.Room != "" || rec.Root != "/srv/ws-a" || len(rec.Argv) != 1 {
		t.Fatalf("record %+v ok=%v", rec, ok)
	}
}

func TestG525Adapter_UseIsSingle(t *testing.T) {
	tab := NewProposalTable(4)
	req, out := g525Card()
	id := tab.AddIn("agent:agent-1", "", "room-a", req, out, "", nil, nil)
	a := proposalGrantAdapter{tab}
	if _, ok := a.Proposal(id); !ok {
		t.Fatal("adapter lost the proposal")
	}
	if !a.Use(id) {
		t.Fatal("first use refused")
	}
	if a.Use(id) {
		t.Fatal("second use accepted")
	}
	if _, ok := a.Proposal(id); ok {
		t.Fatal("used proposal still readable")
	}
}

func g525Scope(t *testing.T, option string, calls int) []byte {
	t.Helper()
	raw, err := grant.Scope{ExpiresAtMs: 1, MaxCalls: int64(calls), ToolCall: &grant.ToolScope{Tool: "cat", Argv: []string{"--", "notes.txt"}, Agent: "agent-1", Root: "/srv/ws-a", Option: option}}.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestG525LiveGrants_Rules(t *testing.T) {
	scopes := map[string]fold.GrantScope{
		"g-live":    {Canonical: g525Scope(t, toolpolicy.OptionOnce, 1), ExpiresAtMs: 2000},
		"g-expired": {Canonical: g525Scope(t, toolpolicy.OptionOnce, 1), ExpiresAtMs: 1000},
		"g-revoked": {Canonical: g525Scope(t, toolpolicy.OptionOnce, 1), ExpiresAtMs: 2000},
		"g-used":    {Canonical: g525Scope(t, toolpolicy.OptionTime, 2), ExpiresAtMs: 2000},
		"g-deny":    {Canonical: g525Scope(t, toolpolicy.OptionDeny, 1), ExpiresAtMs: 2000},
		"g-other":   {Canonical: []byte(`{"room.read":true}`), ExpiresAtMs: 2000},
		"g-noexp":   {Canonical: g525Scope(t, toolpolicy.OptionOnce, 1)},
	}
	ids := []string{}
	for id := range scopes {
		ids = append(ids, id)
	}
	scope := func(id string) (fold.GrantScope, bool) { s, ok := scopes[id]; return s, ok }
	revoked := func(id string) bool { return id == "g-revoked" }
	got := liveToolGrantsFrom(ids, scope, revoked, 1000, map[string]int{"g-used": 2})
	if len(got) != 1 || got[0].id != "g-live" {
		t.Fatalf("live grants %+v, want only g-live", got)
	}
	g := got[0].grant
	if !g.Live || g.Tool != "cat" || g.Agent != "agent-1" || g.Root != "/srv/ws-a" || len(g.Argv) != 2 {
		t.Fatalf("grant %+v", g)
	}
}

func g525Set() toolpolicy.ToolSet {
	return toolpolicy.ToolSet{Room: "room-a", ByAgent: map[string]map[string]toolpolicy.ToolEntry{
		"agent-1": {"cat": {Spec: toolpolicy.ToolSpec{Allowed: true}, Schema: toolpolicy.ToolSchema{Name: "cat"}}},
	}}
}

func g525MediumReq() toolpolicy.Request {
	return toolpolicy.Request{Raw: []string{"notes.txt"}, Tool: "cat", Agent: "agent-1", Root: "/srv/ws-a", Fresh: true,
		Context: toolpolicy.Context{WorkspaceTrusted: true, WorkspaceClean: true}}
}

func TestG525GrantUse_OnceGrantSpentAfterOneCall(t *testing.T) {
	set, req := g525Set(), g525MediumReq()
	if out := toolpolicy.Decide(req, set, nil); out.Verdict != toolpolicy.VerdictCard || out.Class != "medium" {
		t.Fatalf("baseline %+v, want a medium card", out)
	}
	scopes := map[string]fold.GrantScope{"g1": {Canonical: g525Scope(t, toolpolicy.OptionOnce, 1), ExpiresAtMs: 5000}}
	use := &grantUse{}
	live := func() []liveGrant {
		return liveToolGrantsFrom([]string{"g1"}, func(id string) (fold.GrantScope, bool) { s, ok := scopes[id]; return s, ok }, func(string) bool { return false }, 1000, use.snapshot())
	}
	grants := func() []toolpolicy.Grant {
		out := []toolpolicy.Grant{}
		for _, g := range live() {
			out = append(out, g.grant)
		}
		return out
	}
	out := toolpolicy.Decide(req, set, grants())
	if out.Verdict != toolpolicy.VerdictAllow || !hasReason(out.Reasons, toolpolicy.ReasonLiveGrant) {
		t.Fatalf("with grant %+v, want allow by live grant", out)
	}
	use.spend(live(), req, set)
	if out := toolpolicy.Decide(req, set, grants()); out.Verdict != toolpolicy.VerdictCard {
		t.Fatalf("second call %+v, want a card again", out)
	}
	other := req
	other.Agent = "agent-2"
	set.ByAgent["agent-2"] = set.ByAgent["agent-1"]
	if out := toolpolicy.Decide(other, set, []toolpolicy.Grant{{Tool: "cat", Argv: []string{"--", "notes.txt"}, Agent: "agent-1", Root: "/srv/ws-a", Live: true}}); out.Verdict != toolpolicy.VerdictCard {
		t.Fatalf("another agent rode the grant: %+v", out)
	}
}

func TestG525AgentWire_CardStoredWithProposalID(t *testing.T) {
	st, keys := agentWireState(t)
	tab := NewProposalTable(4)
	h := NewAgentCheckHandler(agentCheckConfig{
		State: func() *fold.State { return st },
		Auth:  api.NewAgentAuth(func() *fold.State { return st }),
		Sets:  func(agent, room string) toolpolicy.ToolSet { return g525Set() },
		Decide: func(req toolpolicy.Request, set toolpolicy.ToolSet, g []toolpolicy.Grant) toolpolicy.Outcome {
			return toolpolicy.Outcome{Verdict: toolpolicy.VerdictCard, Class: "medium", Reasons: []string{"writes_inside_root"}}
		},
		Store: func(agent, room string, req toolpolicy.Request, out toolpolicy.Outcome, c []string) string {
			return tab.AddIn("agent:"+agent, "", room, req, out, "", nil, c)
		},
	})
	body := agentWireBody(t, keys["agent-1"], "agent-1", "nonce-25", "room-a")
	r := httptest.NewRequest(http.MethodPost, agentToolPath, bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var ans agentCheckAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil || w.Code != http.StatusOK {
		t.Fatalf("status %d body %s", w.Code, w.Body.String())
	}
	if ans.Verdict != toolpolicy.VerdictCard || ans.ProposalID == "" {
		t.Fatalf("answer %+v, want a card with a proposal id", ans)
	}
	rec, ok := tab.Record(ans.ProposalID)
	if !ok || rec.Room != "room-a" || rec.Agent != "agent-1" {
		t.Fatalf("stored %+v ok=%v", rec, ok)
	}
}

func TestG525AgentWire_RefuseHasNoProposalID(t *testing.T) {
	st, keys := agentWireState(t)
	stored := false
	h := NewAgentCheckHandler(agentCheckConfig{
		State:  func() *fold.State { return st },
		Auth:   api.NewAgentAuth(func() *fold.State { return st }),
		Decide: toolpolicy.Decide,
		Store: func(string, string, toolpolicy.Request, toolpolicy.Outcome, []string) string {
			stored = true
			return "x"
		},
	})
	body := agentWireBody(t, keys["agent-1"], "agent-1", "nonce-26", "room-a")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, agentToolPath, bytes.NewReader(body)))
	if stored || bytes.Contains(w.Body.Bytes(), []byte("proposal_id")) {
		t.Fatalf("a refusal was stored or answered an id: %s", w.Body.String())
	}
}

// The tool-grant family mounts beside the tool check and the agent check: no
// prefix of one is a string prefix of another.
func TestG525ToolGrant_MountsBesideToolFamilies(t *testing.T) {
	dir := t.TempDir()
	s, err := api.New(api.Config{StateDir: dir, Socket: filepath.Join(dir, "api.sock")})
	if err != nil {
		t.Fatalf("api server: %v", err)
	}
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, p := range []string{toolCheckPrefix, agentToolPrefix, api.ToolGrantPreparePath, api.ToolGrantDecidePath} {
		if err := api.Mount(s, p, ok); err != nil {
			t.Fatalf("mount %s: %v", p, err)
		}
	}
}
