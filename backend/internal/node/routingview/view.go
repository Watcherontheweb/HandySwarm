// Package routingview builds the JSON view models for the routing pages.
//
// Every Build function is pure: it takes plain inputs and returns a struct
// with json tags. Nothing here reads the clock, opens a socket, touches a
// store or mounts a handler. The next slice mounts these views on the node.
package routingview

import (
	"fmt"
	"sort"
	"strings"

	"skeinworks/shim/internal/node/cheatflag"
	"skeinworks/shim/internal/node/inventory"
)

const (
	// SubtypeRevealAfter is the number of local results a household needs
	// before the catalog page shows a subtype score (O14).
	SubtypeRevealAfter = 20

	// PendingAdminDecision is the only decision a cheat flag may carry in a
	// view. Nothing in this package clears, confirms or approves a flag.
	PendingAdminDecision = "pending admin decision"
)

// plainText folds a string down to one line of plain text. Control
// characters are dropped and runs of whitespace collapse to a single space.
func plainText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			continue
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func sortedCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// MachineInput is the plain description of one machine. The next slice fills
// it from an inventory record.
type MachineInput struct {
	ID          string
	Label       string
	State       string
	GpuBytes    int64
	SystemBytes int64
	Roles       []string
}

// MachineView is one row of the inventory page.
type MachineView struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	State       string   `json:"state"`
	Available   bool     `json:"available"`
	GpuBytes    int64    `json:"gpu_bytes"`
	SystemBytes int64    `json:"system_bytes"`
	Roles       []string `json:"roles"`
}

// InventoryView is the whole inventory page.
type InventoryView struct {
	Machines []MachineView `json:"machines"`
	Count    int           `json:"count"`
	Ready    int           `json:"ready"`
}

// BuildInventory turns machine records into the inventory page view. A
// machine without an id is not shown: the page has nothing to point at.
func BuildInventory(machines []MachineInput) InventoryView {
	out := InventoryView{Machines: []MachineView{}}
	for _, m := range machines {
		id := strings.TrimSpace(m.ID)
		if id == "" {
			continue
		}
		mv := MachineView{
			ID:          id,
			Label:       plainText(m.Label),
			State:       strings.TrimSpace(m.State),
			Available:   inventory.Available(inventory.State(m.State)),
			GpuBytes:    m.GpuBytes,
			SystemBytes: m.SystemBytes,
			Roles:       sortedCopy(m.Roles),
		}
		out.Machines = append(out.Machines, mv)
		out.Count++
		if mv.Available {
			out.Ready++
		}
	}
	return out
}

// ModelInput is the plain description of one catalog model. CheatEvidence is
// input only: it never reaches a view, a log or an error string.
type ModelInput struct {
	ID            string
	Name          string
	Category      string
	Subtype       string
	CategoryScore float64
	SubtypeScore  float64
	StyleFit      string
	CheatStatus   cheatflag.Status
	CheatEvidence string
}

// CatalogInput is what the catalog page needs to draw.
type CatalogInput struct {
	LocalResults int
	Models       []ModelInput
}

// ModelView is one row of the catalog page.
type ModelView struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Category      string  `json:"category"`
	Subtype       string  `json:"subtype,omitempty"`
	SubtypeHidden bool    `json:"subtype_hidden"`
	CategoryScore float64 `json:"category_score"`
	SubtypeScore  float64 `json:"subtype_score,omitempty"`
	StyleFit      string  `json:"style_fit"`
	CheatFlagged  bool    `json:"cheat_flagged"`
	CheatDecision string  `json:"cheat_decision,omitempty"`
}

// CatalogView is the whole catalog page.
type CatalogView struct {
	LocalResults    int         `json:"local_results"`
	SubtypeRevealed bool        `json:"subtype_revealed"`
	Models          []ModelView `json:"models"`
}

// BuildCatalog draws the catalog page. The subtype score stays hidden until
// the household has SubtypeRevealAfter local results (O14). A cheat flag is
// only ever marked as pending an admin decision; the view never resolves it.
func BuildCatalog(in CatalogInput) CatalogView {
	revealed := in.LocalResults >= SubtypeRevealAfter
	out := CatalogView{
		LocalResults:    in.LocalResults,
		SubtypeRevealed: revealed,
		Models:          []ModelView{},
	}
	for _, m := range in.Models {
		id := strings.TrimSpace(m.ID)
		if id == "" {
			continue
		}
		mv := ModelView{
			ID:            id,
			Name:          plainText(m.Name),
			Category:      strings.TrimSpace(m.Category),
			CategoryScore: m.CategoryScore,
			StyleFit:      plainText(m.StyleFit),
		}
		if revealed {
			mv.Subtype = strings.TrimSpace(m.Subtype)
			mv.SubtypeScore = m.SubtypeScore
		} else {
			mv.SubtypeHidden = true
		}
		if m.CheatStatus != "" {
			mv.CheatFlagged = true
			mv.CheatDecision = PendingAdminDecision
		}
		out.Models = append(out.Models, mv)
	}
	sort.SliceStable(out.Models, func(i, j int) bool {
		if out.Models[i].CategoryScore != out.Models[j].CategoryScore {
			return out.Models[i].CategoryScore > out.Models[j].CategoryScore
		}
		return out.Models[i].ID < out.Models[j].ID
	})
	return out
}

// ProviderInput is one model provider. Token is input only and is never
// copied into a view.
type ProviderInput struct {
	Name  string
	Token string
}

// MachineRuleInput is one machine rule from the routing settings.
type MachineRuleInput struct {
	Label     string
	Agent     string
	Hours     string
	OnBattery bool
	Gaming    bool
}

// CapInput is one spend cap from the routing settings.
type CapInput struct {
	Name  string
	Limit int64
	Spent int64
}

// PolicyInput is the routing settings summary. It carries provider tokens so
// the page can say whether a token is set; the tokens never leave this
// package.
type PolicyInput struct {
	CloudAllowed        bool
	PrivateCloudAllowed bool
	Providers           []ProviderInput
	MachineRules        []MachineRuleInput
	Caps                []CapInput
}

// ProviderView names a provider and says only whether it has a token.
type ProviderView struct {
	Name     string `json:"name"`
	TokenSet bool   `json:"token_set"`
}

// MachineRuleView is one machine rule on the settings page.
type MachineRuleView struct {
	Label     string `json:"label"`
	Agent     string `json:"agent"`
	Hours     string `json:"hours"`
	OnBattery bool   `json:"on_battery"`
	Gaming    bool   `json:"gaming"`
}

// CapView is one spend cap on the settings page.
type CapView struct {
	Name      string `json:"name"`
	Limit     int64  `json:"limit"`
	Spent     int64  `json:"spent"`
	Remaining int64  `json:"remaining"`
}

// PolicyView is the routing settings summary. It has no token field at all.
type PolicyView struct {
	CloudAllowed        bool              `json:"cloud_allowed"`
	PrivateCloudAllowed bool              `json:"private_cloud_allowed"`
	Providers           []ProviderView    `json:"providers"`
	MachineRules        []MachineRuleView `json:"machine_rules"`
	Caps                []CapView         `json:"caps"`
}

// BuildPolicies draws the routing settings summary without secrets.
func BuildPolicies(in PolicyInput) PolicyView {
	out := PolicyView{
		CloudAllowed:        in.CloudAllowed,
		PrivateCloudAllowed: in.PrivateCloudAllowed,
		Providers:           []ProviderView{},
		MachineRules:        []MachineRuleView{},
		Caps:                []CapView{},
	}
	for _, p := range in.Providers {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			continue
		}
		out.Providers = append(out.Providers, ProviderView{
			Name:     name,
			TokenSet: strings.TrimSpace(p.Token) != "",
		})
	}
	for _, r := range in.MachineRules {
		label := strings.TrimSpace(r.Label)
		if label == "" {
			continue
		}
		out.MachineRules = append(out.MachineRules, MachineRuleView{
			Label:     label,
			Agent:     strings.TrimSpace(r.Agent),
			Hours:     strings.TrimSpace(r.Hours),
			OnBattery: r.OnBattery,
			Gaming:    r.Gaming,
		})
	}
	for _, c := range in.Caps {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			continue
		}
		remaining := c.Limit - c.Spent
		if remaining < 0 {
			remaining = 0
		}
		out.Caps = append(out.Caps, CapView{
			Name:      name,
			Limit:     c.Limit,
			Spent:     c.Spent,
			Remaining: remaining,
		})
	}
	return out
}

// RoleInput is one role of a routing plan.
type RoleInput struct {
	Role          string
	Model         string
	Machine       string
	CategoryScore float64
	SubtypeScore  float64
	StyleFit      string
	CheatStatus   cheatflag.Status
	Reason        string
}

// RoleExplanation is one role in plain text.
type RoleExplanation struct {
	Role    string `json:"role"`
	Model   string `json:"model"`
	Machine string `json:"machine"`
	Held    bool   `json:"held"`
	Text    string `json:"text"`
}

// PlanExplanationView is the whole plan explanation.
type PlanExplanationView struct {
	Roles []RoleExplanation `json:"roles"`
	Text  string            `json:"text"`
}

// BuildPlanExplanation writes, in plain text, why each role got its model. A
// role whose model is cheat flagged is held for an admin decision and is not
// described as chosen.
func BuildPlanExplanation(roles []RoleInput) PlanExplanationView {
	out := PlanExplanationView{Roles: []RoleExplanation{}}
	lines := []string{}
	for _, r := range roles {
		role := strings.TrimSpace(r.Role)
		if role == "" {
			continue
		}
		model := strings.TrimSpace(r.Model)
		machine := strings.TrimSpace(r.Machine)
		ex := RoleExplanation{Role: role, Model: model, Machine: machine}
		if r.CheatStatus != "" {
			ex.Held = true
			ex.Text = fmt.Sprintf("Role %s is held: model %s is flagged and the decision is %s.", role, model, PendingAdminDecision)
		} else {
			ex.Text = fmt.Sprintf("Role %s runs on model %s on machine %s. Category score %.2f, subtype score %.2f, style fit %s. Reason: %s",
				role, model, machine, r.CategoryScore, r.SubtypeScore, plainText(r.StyleFit), plainText(r.Reason))
		}
		out.Roles = append(out.Roles, ex)
		lines = append(lines, ex.Text)
	}
	out.Text = strings.Join(lines, "\n")
	return out
}
