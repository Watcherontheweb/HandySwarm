// Package seed embeds seed.json: the permission catalogue, role templates and privacy-clean personas exported from
// the frontend's TypeScript (npm run export-seed). One source of truth for both sides.
//
// PRIVACY RULE: household titles and staff names only (Owner, Madam, Young Master, Miss; Aide, Coordinator,
// Coder One, Coder Three, Coder Two, Checker, Homework Helper). Hosts are generic labels.
package seed

import (
	_ "embed"
	"encoding/json"

	"skeinworks/shim/internal/model"
)

//go:embed seed.json
var raw []byte

type PermInfo struct {
	Key       string `json:"key"`
	Bit       uint64 `json:"bit"`
	Label     string `json:"label"`
	HumanOnly bool   `json:"human_only"`
}

type TemplateRole struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Color       string `json:"color"`
	Position    int    `json:"position"`
	Permissions uint64 `json:"permissions"`
	Hoist       bool   `json:"hoist"`
	Scope       string `json:"scope"`
	Note        string `json:"note,omitempty"`
}

type TemplateRoom struct {
	Name  string `json:"name"`
	Topic string `json:"topic"`
}

type Template struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Blurb    string         `json:"blurb"`
	Everyone uint64         `json:"everyone"`
	Roles    []TemplateRole `json:"roles"`
	Folders  []struct {
		Name  string         `json:"name"`
		Rooms []TemplateRoom `json:"rooms"`
	} `json:"folders"`
	Assign struct {
		Owner string `json:"owner"`
		Adult string `json:"adult"`
		Minor string `json:"minor"`
		Agent string `json:"agent"`
	} `json:"assign"`
	Highlight string `json:"highlight"`
}

type SeedGuild struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	IconColor string   `json:"icon_color"`
	OwnerID   string   `json:"owner_id"`
	Template  string   `json:"template"`
	Members   []string `json:"members"`
}

type SeedTool struct {
	Name   string `json:"name"`
	Args   string `json:"args"`
	Status string `json:"status"`
	Result string `json:"result"`
	MS     int    `json:"ms"`
}

type SeedMessage struct {
	Channel string     `json:"channel"`
	Author  string     `json:"author"`
	Content string     `json:"content"`
	MinAgo  int        `json:"minAgo"`
	Tools   []SeedTool `json:"tools,omitempty"`
}

type SeedJob struct {
	model.Job
	CreatedMinAgo int `json:"created_min_ago"`
	UpdatedMinAgo int `json:"updated_min_ago"`
}

type DMSeed struct {
	Agent    string `json:"agent"`
	Messages []struct {
		Author  string `json:"author"`
		Content string `json:"content"`
		MinAgo  int    `json:"minAgo"`
	} `json:"messages"`
}

type Data struct {
	Perms         []PermInfo                   `json:"perms"`
	HumanOnly     uint64                       `json:"human_only"`
	All           uint64                       `json:"all"`
	Templates     []Template                   `json:"templates"`
	Users         []model.User                 `json:"users"`
	Guilds        []SeedGuild                  `json:"guilds"`
	RoleOverrides map[string]map[string]string `json:"role_overrides"`
	Layout        []model.LayoutItem           `json:"layout"`
	Jobs          []SeedJob                    `json:"jobs"`
	SeedMessages  map[string][]SeedMessage     `json:"seed_messages"`
	DMSeeds       []DMSeed                     `json:"dm_seeds"`
}

// Load parses a fresh copy (callers may mutate it).
func Load() Data {
	var d Data
	if err := json.Unmarshal(raw, &d); err != nil {
		panic("seed.json: " + err.Error())
	}
	return d
}

// TemplateByID returns the template or nil.
func (d Data) TemplateByID(id string) *Template {
	for i := range d.Templates {
		if d.Templates[i].ID == id {
			return &d.Templates[i]
		}
	}
	return newWorkspaceTemplate(id)
}
