package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"skeinworks/shim/internal/model"
)

func textRooms(t *testing.T, e *env, cookie string) []model.Channel {
	t.Helper()
	var rooms []model.Channel
	for _, c := range readyOf(t, e, cookie).Channels {
		if c.Kind == "text" && c.GuildID != nil && *c.GuildID == "g-home" {
			rooms = append(rooms, c)
		}
	}
	return rooms
}

func postText(t *testing.T, e *env, cookie, cid, content string) messageRow {
	t.Helper()
	r := e.do("POST", "/api/channels/"+cid+"/messages", map[string]string{"content": content}, reqOpt{cookie: cookie})
	if r.status != 200 && r.status != 201 {
		t.Fatalf("post message: %d %s", r.status, r.body)
	}
	var m messageRow
	r.json(t, &m)
	return m
}

func TestChatWave_RoomsNeedManageRooms(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	minor := e.login("u-ym")

	for _, c := range []string{minor} {
		r := e.do("POST", "/api/guilds/g-home/channels", map[string]any{"name": "secret-room", "kind": "text"}, reqOpt{cookie: c})
		if r.status != http.StatusForbidden {
			t.Errorf("non-admin create room: %d %s, want 403", r.status, r.body)
		}
	}
	r := e.do("POST", "/api/guilds/g-home/channels", map[string]any{"name": "Wave Room", "kind": "text"}, reqOpt{cookie: owner})
	if r.status != 200 && r.status != 201 {
		t.Fatalf("owner create room: %d %s", r.status, r.body)
	}
	var created model.Channel
	r.json(t, &created)
	if created.ID == "" {
		t.Fatalf("create room returned no id: %s", r.body)
	}
	r = e.do("PATCH", "/api/channels/"+created.ID, map[string]any{"name": "wave-renamed"}, reqOpt{cookie: minor})
	if r.status != http.StatusForbidden {
		t.Errorf("member rename: %d, want 403", r.status)
	}
	r = e.do("PATCH", "/api/channels/"+created.ID, map[string]any{"name": "wave-renamed"}, reqOpt{cookie: owner})
	if r.status != 200 {
		t.Errorf("owner rename: %d %s", r.status, r.body)
	}
	r = e.do("DELETE", "/api/channels/"+created.ID, nil, reqOpt{cookie: minor})
	if r.status != http.StatusForbidden {
		t.Errorf("minor delete room: %d, want 403", r.status)
	}
	r = e.do("DELETE", "/api/channels/"+created.ID, nil, reqOpt{cookie: owner})
	if r.status != 200 {
		t.Errorf("owner delete room: %d %s", r.status, r.body)
	}
	for _, c := range readyOf(t, e, owner).Channels {
		if c.ID == created.ID {
			t.Errorf("deleted room still listed")
		}
	}
}

func TestChatWave_EditDeleteReactionsAndSearch(t *testing.T) {
	e := newEnv(t, nil)
	member := e.login("u-madam")
	owner := e.login("u-owner")
	rooms := textRooms(t, e, owner)
	if len(rooms) < 2 {
		t.Fatalf("rooms %d", len(rooms))
	}
	room := rooms[0]
	other := rooms[1]

	mine := postText(t, e, member, room.ID, "pineapple search token alpha")
	r := e.do("PATCH", "/api/channels/"+room.ID+"/messages/"+mine.ID, map[string]string{"content": "pineapple search token beta"}, reqOpt{cookie: member})
	if r.status != 200 {
		t.Fatalf("author edit: %d %s", r.status, r.body)
	}
	var edited messageRow
	r.json(t, &edited)
	if !strings.Contains(edited.Content, "beta") || edited.EditedAt == nil {
		t.Errorf("edit not applied: %+v", edited)
	}
	r = e.do("PATCH", "/api/channels/"+room.ID+"/messages/"+mine.ID, map[string]string{"content": "hijack"}, reqOpt{cookie: owner})
	if r.status != http.StatusForbidden {
		t.Errorf("editing someone else's message: %d, want 403", r.status)
	}

	emoji := url.PathEscape("👍")
	r = e.do("PUT", "/api/channels/"+room.ID+"/messages/"+mine.ID+"/reactions/"+emoji, nil, reqOpt{cookie: owner})
	if r.status != 200 {
		t.Fatalf("react: %d %s", r.status, r.body)
	}
	var reacted messageRow
	r.json(t, &reacted)
	if len(reacted.Reactions) == 0 {
		t.Errorf("reaction missing: %s", r.body)
	}

	hidden := postText(t, e, owner, other.ID, "pineapple hidden room phrase")
	_ = hidden
	minor := e.login("u-ym")
	if r := e.do("PUT", "/api/guilds/g-home/chat-access/u-ym", map[string]any{"rooms": []string{room.ID}, "bots": []string{}}, reqOpt{cookie: owner}); r.status != 200 {
		t.Fatalf("limit rooms: %d %s", r.status, r.body)
	}
	r = e.do("GET", "/api/search?q=pineapple&guild_id=g-home", nil, reqOpt{cookie: minor})
	if r.status != 200 {
		t.Fatalf("search: %d %s", r.status, r.body)
	}
	if strings.Contains(string(r.body), "hidden room phrase") {
		t.Errorf("search leaked a room the user cannot open: %s", r.body)
	}
	if !strings.Contains(string(r.body), "beta") {
		t.Errorf("search missed allowed room: %s", r.body)
	}

	r = e.do("DELETE", "/api/channels/"+room.ID+"/messages/"+mine.ID, nil, reqOpt{cookie: member})
	if r.status != 200 {
		t.Fatalf("author delete: %d %s", r.status, r.body)
	}
}

func TestChatWave_ReadbackPrefsAndProfiles(t *testing.T) {
	e := newEnv(t, nil)
	member := e.login("u-madam")
	owner := e.login("u-owner")
	r := e.do("PUT", "/api/users/@me/prefs", map[string]any{"readback": true}, reqOpt{cookie: member})
	if r.status != 200 {
		t.Fatalf("save readback: %d %s", r.status, r.body)
	}
	r = e.do("GET", "/api/users/@me/prefs", nil, reqOpt{cookie: member})
	if r.status != 200 || !strings.Contains(string(r.body), "true") {
		t.Errorf("readback not saved: %d %s", r.status, r.body)
	}
	if rb := readyOf(t, e, member).Readback; rb == nil || !*rb {
		t.Errorf("ready did not include saved readback")
	}
	if rb := readyOf(t, e, owner).Readback; rb != nil && *rb {
		t.Errorf("readback leaked to another person")
	}

	r = e.do("GET", "/api/guilds/g-home/account-profiles", nil, reqOpt{cookie: owner})
	if r.status != 200 {
		t.Fatalf("profiles: %d %s", r.status, r.body)
	}
	minorReady := readyOf(t, e, e.login("u-ym"))
	var profile string
	for _, u := range minorReady.Users {
		if u.ID == "u-ym" {
			profile = u.AccountProfile
		}
	}
	if profile != "kid" {
		t.Errorf("kid profile = %q", profile)
	}
	memberReady := readyOf(t, e, member)
	for _, u := range memberReady.Users {
		if u.ID == "u-madam" && u.AccountProfile != "standard" && u.AccountProfile != "administrator" {
			t.Errorf("member profile = %q", u.AccountProfile)
		}
	}
}

func TestChatWave_WorkspaceAndMemberRemovalPermissions(t *testing.T) {
	e := newEnv(t, nil)
	member := e.login("u-madam")
	owner := e.login("u-owner")
	r := e.do("PATCH", "/api/guilds/g-home", map[string]any{"name": "Renamed Home"}, reqOpt{cookie: member})
	if r.status != http.StatusForbidden {
		t.Errorf("member rename workspace: %d, want 403", r.status)
	}
	r = e.do("PATCH", "/api/guilds/g-home", map[string]any{"name": "Renamed Home"}, reqOpt{cookie: owner})
	if r.status != 200 {
		t.Errorf("owner rename workspace: %d %s", r.status, r.body)
	}
	r = e.do("DELETE", "/api/guilds/g-home/members/u-miss", nil, reqOpt{cookie: member})
	if r.status != http.StatusForbidden {
		t.Errorf("member remove member: %d, want 403", r.status)
	}
}
