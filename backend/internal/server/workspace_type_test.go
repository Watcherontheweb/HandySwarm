package server

import (
	"testing"

	"skeinworks/shim/internal/model"
)

func TestCreateWorkspaceByType(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	cases := []struct {
		name, typ string
		rooms     int
		bots      bool
		wantTpl   string
	}{
		{"Family test", "family", 4, false, "family"},
		{"Team test", "team", 2, false, "team"},
		{"Project test", "project", 2, true, "project"},
		{"Personal test", "personal", 0, false, "personal"},
		{"test", "blank", 0, false, "blank"},
		{"No type supplied", "", 0, false, "blank"},
	}
	owned := 0
	for _, u := range readyOf(t, e, owner).Users {
		if u.AccountType == model.Agent && u.OwnerID != nil && *u.OwnerID == "u-owner" {
			owned++
		}
	}
	for _, c := range cases {
		body := map[string]any{"name": c.name}
		if c.typ != "" {
			body["template"] = c.typ
		}
		if c.bots {
			body["add_bots"] = true
		}
		r := e.do("POST", "/api/guilds", body, reqOpt{cookie: owner})
		if r.status != 200 && r.status != 201 {
			t.Fatalf("%s: %d %s", c.name, r.status, r.body)
		}
		var g model.Guild
		r.json(t, &g)
		if g.Template == nil || *g.Template != c.wantTpl {
			t.Fatalf("%s: unexpected template %v", c.name, g.Template)
		}
		ready := readyOf(t, e, owner)
		rooms, channels, members := 0, 0, 0
		for _, ch := range ready.Channels {
			if ch.GuildID != nil && *ch.GuildID == g.ID {
				channels++
				if ch.Kind == "text" {
					rooms++
				}
			}
		}
		for _, m := range ready.Members {
			if m.GuildID == g.ID {
				members++
			}
		}
		if rooms != c.rooms || (c.rooms == 0 && channels != 0) {
			t.Errorf("%s: got %d rooms (%d channels), want %d", c.name, rooms, channels, c.rooms)
		}
		want := 1
		if c.bots {
			want += owned
		}
		if members != want {
			t.Errorf("%s: got %d members, want %d", c.name, members, want)
		}
		createRoomT(t, e, owner, g.ID, map[string]any{"name": "my-room", "kind": "text"})
	}
	r := e.do("POST", "/api/guilds", map[string]any{"name": "Invalid", "template": "unknown"}, reqOpt{cookie: owner})
	wantStatus(t, r, 400, "Choose a workspace type.")
	for _, g := range readyOf(t, e, owner).Guilds {
		if g.Name == "Invalid" {
			t.Fatal("invalid workspace was created")
		}
	}
}
