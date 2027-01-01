package server

import (
	"net/http"
	"testing"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
)

func chanByName(t *testing.T, e *env, cookie, name string) string {
	t.Helper()
	for _, ch := range readyAs(e, cookie).Channels {
		if ch.Kind == "text" && ch.Name == name {
			return ch.ID
		}
	}
	t.Fatalf("room %q not found", name)
	return ""
}

func TestPermFixes_NewMinorStartsWithNoRoomsAndNoBots(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	var inv struct {
		Token string `json:"token"`
	}
	e.do("POST", "/api/guilds/g-home/invites", map[string]any{
		"minor":       true,
		"guardian_id": "u-owner",
	}, reqOpt{cookie: owner}).json(t, &inv)

	r := e.do("POST", "/api/auth/enroll", map[string]any{
		"invite_token": inv.Token,
		"username":     "new-kid-test",
		"display_name": "New Kid",
		"password":     "KidPass123!@#",
	}, reqOpt{})
	wantStatus(t, r, 200, "")
	kidCookie := cookieOf(t, r)
	ready := readyAs(e, kidCookie)
	if !ready.RoomsLimited || len(ready.AllowedRooms) != 0 {
		t.Fatalf("new minor should start with rooms_limited=true and 0 rooms; got limited=%v rooms=%v", ready.RoomsLimited, ready.AllowedRooms)
	}
	if !ready.BotsLimited || len(ready.AllowedBots) != 0 {
		t.Fatalf("new minor should start with bots_limited=true and 0 bots; got limited=%v bots=%v", ready.BotsLimited, ready.AllowedBots)
	}
	if len(ready.Channels) != 0 {
		t.Fatalf("new minor should see 0 channels initially; got %d", len(ready.Channels))
	}
	// Direct API attempt to read a room must be 403.
	wantStatus(t, e.do("GET", "/api/channels/" + chanByName(t, e, owner, "family") + "/messages", nil, reqOpt{cookie: kidCookie}), 403, "not allowed into this room")
	// Direct API attempt to start a bot chat must be 403.
	wantStatus(t, e.do("POST", "/api/users/@me/channels", map[string]any{"recipient_id": "a-aide"}, reqOpt{cookie: kidCookie}), 403, "not permitted to talk with this bot")
}

func TestPermFixes_SendMessagesOffBlocksBotDMs(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	ym := e.login("u-miss")

	// Open a DM between Young Master and Homework Helper.
	var dm model.Channel
	e.do("POST", "/api/users/@me/channels", map[string]any{"recipient_id": "a-homework"}, reqOpt{cookie: ym}).json(t, &dm)

	// Turn off SendMessages on Child role.
	child := roleByName(e, owner, "g-home", "Child")
	wantStatus(t, e.do("PATCH", "/api/guilds/g-home/roles/"+child.ID, map[string]any{
		"permissions": child.Permissions &^ perms.SendMessages,
	}, reqOpt{cookie: owner}), 200, "")

	// Sending in room is blocked (403).
	wantStatus(t, e.do("POST", "/api/channels/" + chanByName(t, e, owner, "homework") + "/messages", map[string]any{"content": "hi room"}, reqOpt{cookie: ym}), 403, "cannot send")
	// Sending in bot DM is ALSO blocked (403).
	wantStatus(t, e.do("POST", "/api/channels/"+dm.ID+"/messages", map[string]any{"content": "hi bot"}, reqOpt{cookie: ym}), 403, "cannot send")
}

func TestPermFixes_ViewRoomsOffRestrictsChildDespiteEveryone(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	ym := e.login("u-miss")
	madam := e.login("u-madam")

	child := roleByName(e, owner, "g-home", "Child")
	wantStatus(t, e.do("PATCH", "/api/guilds/g-home/roles/"+child.ID, map[string]any{
		"permissions": child.Permissions &^ perms.ViewRooms,
	}, reqOpt{cookie: owner}), 200, "")

	// Child cannot read or post in room, and room is hidden from READY.
	wantStatus(t, e.do("GET", "/api/channels/" + chanByName(t, e, owner, "homework") + "/messages", nil, reqOpt{cookie: ym}), 403, "cannot view")
	wantStatus(t, e.do("POST", "/api/channels/" + chanByName(t, e, owner, "homework") + "/messages", map[string]any{"content": "hi"}, reqOpt{cookie: ym}), 403, "cannot view")
	ready := readyAs(e, ym)
	for _, ch := range ready.Channels {
		if ch.GuildID != nil && *ch.GuildID == "g-home" {
			t.Fatalf("child with ViewRooms OFF still saw guild room %s in READY", ch.ID)
		}
	}
	// Adult Parent is unaffected.
	wantStatus(t, e.do("GET", "/api/channels/" + chanByName(t, e, owner, "family") + "/messages", nil, reqOpt{cookie: madam}), 200, "")
}

func TestPermFixes_ReadHistoryOffHidesEarlierMessages(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	ym := e.login("u-miss")

	// Post a message as owner so history is non-empty.
	wantStatus(t, e.do("POST", "/api/channels/" + chanByName(t, e, owner, "homework") + "/messages", map[string]any{"content": "earlier secret homework note"}, reqOpt{cookie: owner}), 200, "")

	// Baseline: Child with ReadHistory ON sees messages.
	var before []messageRow
	e.do("GET", "/api/channels/" + chanByName(t, e, owner, "homework") + "/messages", nil, reqOpt{cookie: ym}).json(t, &before)
	if len(before) == 0 {
		t.Fatal("expected messages before disabling ReadHistory")
	}

	// Turn off ReadHistory on Child.
	child := roleByName(e, owner, "g-home", "Child")
	wantStatus(t, e.do("PATCH", "/api/guilds/g-home/roles/"+child.ID, map[string]any{
		"permissions": child.Permissions &^ perms.ReadHistory,
	}, reqOpt{cookie: owner}), 200, "")

	// Child now gets empty history list.
	var after []messageRow
	e.do("GET", "/api/channels/" + chanByName(t, e, owner, "homework") + "/messages", nil, reqOpt{cookie: ym}).json(t, &after)
	if len(after) != 0 {
		t.Fatalf("expected 0 messages when ReadHistory is OFF, got %d", len(after))
	}
}

func TestPermFixes_MentionEveryoneEnforced(t *testing.T) {
	e := newEnv(t, nil)
	ym := e.login("u-miss")
	owner := e.login("u-owner")

	wantStatus(t, e.do("POST", "/api/channels/" + chanByName(t, e, owner, "homework") + "/messages", map[string]any{"content": "hey @everyone look"}, reqOpt{cookie: ym}), 403, "Mention Everyone")
	wantStatus(t, e.do("POST", "/api/channels/" + chanByName(t, e, owner, "homework") + "/messages", map[string]any{"content": "hey @here look"}, reqOpt{cookie: ym}), 403, "Mention Everyone")
	wantStatus(t, e.do("POST", "/api/channels/" + chanByName(t, e, owner, "homework") + "/messages", map[string]any{"content": "hey @everyone look"}, reqOpt{cookie: owner}), 200, "")
}

func TestPermFixes_DeleteCustomRoleAndProtectBuiltIn(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")

	// Built-in roles cannot be deleted.
	child := roleByName(e, owner, "g-home", "Child")
	wantStatus(t, e.do("DELETE", "/api/guilds/g-home/roles/g-home", nil, reqOpt{cookie: owner}), http.StatusForbidden, "Built-in roles")
	wantStatus(t, e.do("DELETE", "/api/guilds/g-home/roles/"+child.ID, nil, reqOpt{cookie: owner}), http.StatusForbidden, "Built-in roles")

	// Custom role can be created and deleted.
	var created model.Role
	e.do("POST", "/api/guilds/g-home/roles", map[string]any{"name": "Temp Helper"}, reqOpt{cookie: owner}).json(t, &created)
	wantStatus(t, e.do("DELETE", "/api/guilds/g-home/roles/"+created.ID, nil, reqOpt{cookie: owner}), 200, "")
	// Deleting again returns 404.
	wantStatus(t, e.do("DELETE", "/api/guilds/g-home/roles/"+created.ID, nil, reqOpt{cookie: owner}), 404, "Unknown role")
}
