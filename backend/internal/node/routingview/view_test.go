package routingview

import (
	"encoding/json"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/cheatflag"
)

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

func TestG8RoutingView_InventoryShowsMachines(t *testing.T) {
	in := []MachineInput{
		{ID: "node-a", Label: "node-a.example", State: "idle", GpuBytes: 8 << 30, SystemBytes: 16 << 30, Roles: []string{"chat", "code"}},
		{ID: "node-b", Label: "node-b.example", State: "busy"},
	}
	got := BuildInventory(in)
	if got.Count != 2 {
		t.Fatalf("count = %d, want 2", got.Count)
	}
	if got.Ready != 1 {
		t.Fatalf("ready = %d, want 1", got.Ready)
	}
	if !got.Machines[0].Available {
		t.Fatalf("node-a should be available")
	}
	if got.Machines[1].Available {
		t.Fatalf("node-b should not be available")
	}
	if len(got.Machines[0].Roles) != 2 || got.Machines[0].Roles[0] != "chat" {
		t.Fatalf("roles = %v", got.Machines[0].Roles)
	}
}

func TestG8RoutingView_InventorySkipsMachineWithoutID(t *testing.T) {
	got := BuildInventory([]MachineInput{
		{ID: "  ", Label: "node-c.example", State: "idle"},
		{ID: "node-c", Label: "node-c.example", State: "idle"},
	})
	if got.Count != 1 {
		t.Fatalf("count = %d, want 1", got.Count)
	}
	if got.Machines[0].ID != "node-c" {
		t.Fatalf("id = %q", got.Machines[0].ID)
	}
}

func TestG8RoutingView_CatalogSubtypeHiddenUnderTwentyResults(t *testing.T) {
	got := BuildCatalog(CatalogInput{
		LocalResults: 19,
		Models: []ModelInput{
			{ID: "model-a", Name: "Model A", Category: "chat", Subtype: "roleplay", CategoryScore: 0.8, SubtypeScore: 0.6, StyleFit: "warm"},
		},
	})
	if got.SubtypeRevealed {
		t.Fatalf("subtype must stay hidden under %d results", SubtypeRevealAfter)
	}
	m := got.Models[0]
	if !m.SubtypeHidden {
		t.Fatalf("subtype_hidden must be true")
	}
	if m.Subtype != "" {
		t.Fatalf("subtype = %q, want empty", m.Subtype)
	}
	if m.SubtypeScore != 0 {
		t.Fatalf("subtype score = %v, want 0", m.SubtypeScore)
	}
	raw := mustJSON(t, got)
	if strings.Contains(raw, "roleplay") {
		t.Fatalf("subtype leaked into the view: %s", raw)
	}
}

func TestG8RoutingView_CatalogSubtypeShownAtTwentyResults(t *testing.T) {
	got := BuildCatalog(CatalogInput{
		LocalResults: SubtypeRevealAfter,
		Models: []ModelInput{
			{ID: "model-a", Name: "Model A", Category: "chat", Subtype: "roleplay", CategoryScore: 0.8, SubtypeScore: 0.6, StyleFit: "warm"},
		},
	})
	if !got.SubtypeRevealed {
		t.Fatalf("subtype must be shown at %d results", SubtypeRevealAfter)
	}
	m := got.Models[0]
	if m.Subtype != "roleplay" || m.SubtypeScore != 0.6 || m.SubtypeHidden {
		t.Fatalf("model = %+v", m)
	}
}

func TestG8RoutingView_CatalogCheatFlagPendingAdminDecision(t *testing.T) {
	got := BuildCatalog(CatalogInput{
		LocalResults: 25,
		Models: []ModelInput{
			{ID: "model-a", Name: "Model A", Category: "chat", CheatStatus: cheatflag.Status("flagged")},
			{ID: "model-b", Name: "Model B", Category: "chat"},
		},
	})
	var flagged, clean ModelView
	for _, m := range got.Models {
		if m.ID == "model-a" {
			flagged = m
		} else {
			clean = m
		}
	}
	if !flagged.CheatFlagged || flagged.CheatDecision != PendingAdminDecision {
		t.Fatalf("flagged model = %+v", flagged)
	}
	if clean.CheatFlagged || clean.CheatDecision != "" {
		t.Fatalf("clean model = %+v", clean)
	}
}

func TestG8RoutingView_CatalogCheatEvidenceNeverReachesTheView(t *testing.T) {
	got := BuildCatalog(CatalogInput{
		LocalResults: 25,
		Models: []ModelInput{
			{ID: "model-a", Name: "Model A", Category: "chat", CheatStatus: cheatflag.Status("flagged"), CheatEvidence: "synthetic-evidence-token"},
		},
	})
	raw := mustJSON(t, got)
	if strings.Contains(raw, "synthetic-evidence-token") {
		t.Fatalf("evidence leaked into the view: %s", raw)
	}
	if strings.Contains(raw, "evidence") {
		t.Fatalf("evidence field leaked into the view: %s", raw)
	}
}

func TestG8RoutingView_PolicyHasNoProviderTokens(t *testing.T) {
	got := BuildPolicies(PolicyInput{
		CloudAllowed:        true,
		PrivateCloudAllowed: false,
		Providers: []ProviderInput{
			{Name: "provider-a", Token: "synthetic-provider-token"},
			{Name: "provider-b"},
		},
		MachineRules: []MachineRuleInput{{Label: "node-a", Agent: "agent-1", Hours: "any"}},
		Caps:         []CapInput{{Name: "spend", Limit: 100, Spent: 40}},
	})
	raw := mustJSON(t, got)
	if strings.Contains(raw, "synthetic-provider-token") {
		t.Fatalf("provider token leaked into the view: %s", raw)
	}
	if strings.Contains(raw, "token\"") && !strings.Contains(raw, "token_set") {
		t.Fatalf("a token field leaked into the view: %s", raw)
	}
	if !got.Providers[0].TokenSet || got.Providers[1].TokenSet {
		t.Fatalf("providers = %+v", got.Providers)
	}
	if got.Caps[0].Remaining != 60 {
		t.Fatalf("remaining = %d, want 60", got.Caps[0].Remaining)
	}
}

func TestG8RoutingView_PolicyCapNeverGoesNegative(t *testing.T) {
	got := BuildPolicies(PolicyInput{Caps: []CapInput{{Name: "spend", Limit: 10, Spent: 40}}})
	if got.Caps[0].Remaining != 0 {
		t.Fatalf("remaining = %d, want 0", got.Caps[0].Remaining)
	}
}

func TestG8RoutingView_PlanExplanationText(t *testing.T) {
	got := BuildPlanExplanation([]RoleInput{
		{Role: "chat", Model: "model-a", Machine: "node-a", CategoryScore: 0.8, SubtypeScore: 0.6, StyleFit: "warm", Reason: "best fit"},
	})
	if len(got.Roles) != 1 {
		t.Fatalf("roles = %d", len(got.Roles))
	}
	want := "Role chat runs on model model-a on machine node-a. Category score 0.80, subtype score 0.60, style fit warm. Reason: best fit"
	if got.Roles[0].Text != want {
		t.Fatalf("text = %q, want %q", got.Roles[0].Text, want)
	}
	if got.Text != want {
		t.Fatalf("view text = %q", got.Text)
	}
}

func TestG8RoutingView_PlanExplanationHoldsFlaggedModel(t *testing.T) {
	got := BuildPlanExplanation([]RoleInput{
		{Role: "chat", Model: "model-a", Machine: "node-a", CheatStatus: cheatflag.Status("flagged"), Reason: "best fit"},
	})
	ex := got.Roles[0]
	if !ex.Held {
		t.Fatalf("role must be held")
	}
	if strings.Contains(ex.Text, "runs on") {
		t.Fatalf("a held role must not be described as chosen: %q", ex.Text)
	}
	if !strings.Contains(ex.Text, PendingAdminDecision) {
		t.Fatalf("text = %q", ex.Text)
	}
}

func TestG8RoutingView_PlanExplanationIsPlainText(t *testing.T) {
	got := BuildPlanExplanation([]RoleInput{
		{Role: "chat", Model: "model-a", Machine: "node-a", StyleFit: "very\nwarm", Reason: "best\x01 fit"},
	})
	text := got.Roles[0].Text
	if strings.ContainsAny(text, "\n\r\t") {
		t.Fatalf("text is not one line: %q", text)
	}
	if strings.Contains(text, "\x01") {
		t.Fatalf("control character survived: %q", text)
	}
	if !strings.Contains(text, "very warm") || !strings.Contains(text, "best fit") {
		t.Fatalf("text = %q", text)
	}
}

func TestG8RoutingView_BuildIsPure(t *testing.T) {
	in := []MachineInput{{ID: "node-a", Label: "node-a.example", State: "idle"}}
	first := mustJSON(t, BuildInventory(in))
	second := mustJSON(t, BuildInventory(in))
	if first != second {
		t.Fatalf("BuildInventory is not pure: %s vs %s", first, second)
	}
}
