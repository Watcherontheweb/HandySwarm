package server

import (
	"testing"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

func TestFreshInstallHasNoWorkspaces(t *testing.T) {
	path := t.TempDir() + "/fresh.db"
	st := openDB(t, path)
	e := newEnvOn(t, st, path, nil)

	check := func(stage string, want ...string) {
		t.Helper()
		err := st.View(func(db *store.DB) error {
			got := db.GuildIDs()
			if len(got) != len(want) {
				t.Fatalf("%s: workspaces = %v, want %v", stage, got, want)
			}
			for _, id := range want {
				if db.Guild(id) == nil {
					t.Fatalf("%s: workspace %s is missing", stage, id)
				}
			}
			if len(want) == 0 && len(db.Layout()) != 0 {
				t.Fatalf("%s: layout = %+v, want empty", stage, db.Layout())
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	ok := func(stage string, r resp) resp {
		t.Helper()
		if r.status < 200 || r.status >= 300 {
			t.Fatalf("%s: HTTP %d: %s", stage, r.status, string(r.body))
		}
		return r
	}
	check("before setup")
	body := bootstrapBody(setupCode(t, st, time.Now), "owner")
	delete(body, "workspace_name")
	c := cookieOf(t, ok("setup", e.do("POST", "/api/auth/bootstrap", body, reqOpt{})))
	o := reqOpt{cookie: c}
	check("after first-run setup")

	var bot model.User
	ok("create bot", e.do("POST", "/api/agents", map[string]any{"display_name": "Helper"}, o)).json(t, &bot)
	check("after creating a bot")

	var dm model.Channel
	ok("open direct chat", e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": bot.ID}, o)).json(t, &dm)
	owner := readyAs(e, c).UserID
	err := st.View(func(db *store.DB) error {
		if ws := worldsFor(db, &dm, owner, bot.ID); len(ws) != 1 {
			t.Errorf("direct chat permission worlds = %d, want 1", len(ws))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ok("send direct message", e.do("POST", "/api/channels/"+dm.ID+"/messages", map[string]string{"content": "Hello"}, o))
	check("after direct message")
	if got := readyAs(e, c).Guilds; len(got) != 0 {
		t.Fatalf("fresh client sees workspaces: %+v", got)
	}

	// Only an explicit user action creates a workspace.
	var g model.Guild
	ok("create workspace", e.do("POST", "/api/guilds", map[string]any{"name": "Garden"}, o)).json(t, &g)
	check("after creating a workspace", g.ID)
	ok("rename workspace", e.do("PATCH", "/api/guilds/"+g.ID, map[string]string{"name": "Yard"}, o))
	_ = st.View(func(db *store.DB) error {
		if got := db.Guild(g.ID); got == nil || got.Name != "Yard" {
			t.Errorf("renamed workspace = %+v", got)
		}
		return nil
	})
	e2 := newEnvOn(t, st, path, nil)
	c2 := e2.loginAs("owner", testPW)
	if got := readyAs(e2, c2).Guilds; len(got) != 1 || got[0].ID != g.ID {
		t.Fatalf("existing workspace changed after restart: %+v", got)
	}

	ok("delete workspace", e.do("DELETE", "/api/guilds/"+g.ID, nil, o))
	check("after deleting the last workspace")
	_ = st.View(func(db *store.DB) error {
		if db.User(bot.ID) == nil {
			t.Error("deleting a workspace deleted the bot")
		}
		if db.Channel(dm.ID) == nil {
			t.Error("deleting a workspace deleted the direct chat")
		}
		return nil
	})
}
