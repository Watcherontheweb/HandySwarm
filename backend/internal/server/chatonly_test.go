package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
)

func readyOf(t *testing.T, e *env, cookie string) model.ReadyPayload {
	t.Helper()
	r := e.do("GET", "/api/gateway/ready", nil, reqOpt{cookie: cookie})
	if r.status != 200 {
		t.Fatalf("ready: %d %s", r.status, r.body)
	}
	var out model.ReadyPayload
	r.json(t, &out)
	return out
}

func channelIDs(r model.ReadyPayload) map[string]bool {
	m := map[string]bool{}
	for _, c := range r.Channels {
		m[c.ID] = true
	}
	return m
}

func TestChatOnly_WhoIsChatOnly(t *testing.T) {
	e := newEnv(t, nil)
	for uid, want := range map[string]bool{"u-owner": false, "u-madam": true, "u-ym": true, "u-miss": true} {
		got := readyOf(t, e, e.login(uid)).ChatOnly
		if got != want {
			t.Errorf("%s chat_only = %v, want %v", uid, got, want)
		}
	}
}

func TestChatOnly_ServerRefusesAdminPagesAndAPIs(t *testing.T) {
	dist := t.TempDir()
	if err := os.WriteFile(filepath.Join(dist, "index.html"), []byte("<html>app</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(o *Options) { o.DistDir = dist })
	member := e.login("u-madam")
	minor := e.login("u-ym")
	owner := e.login("u-owner")

	for _, p := range []string{"/models", "/swarm", "/settings/g-home/chat", "/permissions", "/office", "/jobs", "/approvals", "/agents/a-aide", "/setup"} {
		for _, c := range []string{member, minor} {
			r := e.do("GET", p, nil, reqOpt{cookie: c})
			if r.status != http.StatusForbidden {
				t.Errorf("chat-only GET %s: %d, want 403", p, r.status)
			}
		}
		if r := e.do("GET", p, nil, reqOpt{cookie: owner}); r.status != 200 {
			t.Errorf("owner GET %s: %d, want 200", p, r.status)
		}
	}
	for _, p := range []string{"/channels/@me", "/channels/g-home"} {
		if r := e.do("GET", p, nil, reqOpt{cookie: member}); r.status != 200 {
			t.Errorf("chat-only GET %s: %d, want 200", p, r.status)
		}
	}
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/jobs"}, {"POST", "/api/agents"}, {"GET", "/api/agents/mine"}, {"GET", "/api/agent-links"},
		{"GET", "/api/guilds/g-home/chat-access"}, {"POST", "/api/guilds"},
		{"PATCH", "/api/agents/a-aide"}, {"GET", "/api/node/v1/models/status"}, {"GET", "/api/node/v1/swarm/overview"},
	} {
		for _, c := range []string{member, minor} {
			if r := e.do(tc.method, tc.path, map[string]any{}, reqOpt{cookie: c}); r.status != http.StatusForbidden {
				t.Errorf("chat-only %s %s: %d, want 403", tc.method, tc.path, r.status)
			}
		}
	}
	if r := e.do("GET", "/api/jobs", nil, reqOpt{cookie: owner}); r.status != 200 {
		t.Errorf("owner GET /api/jobs: %d", r.status)
	}
	if r := e.do("GET", "/api/guilds/g-home/chat-access", nil, reqOpt{cookie: owner}); r.status != 200 {
		t.Errorf("owner GET chat-access: %d %s", r.status, r.body)
	}
	// Signed out, the login page still loads.
	if r := e.do("GET", "/models", nil, reqOpt{}); r.status != 200 {
		t.Errorf("signed-out GET /models: %d", r.status)
	}
}

func TestChatOnly_RoomsAndBotsFollowTheAdministratorsLists(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	minor := e.login("u-ym")

	before := readyOf(t, e, minor)
	ids := channelIDs(before)
	var rooms []model.Channel
	for _, c := range before.Channels {
		if c.Kind == "text" && c.GuildID != nil && *c.GuildID == "g-home" {
			rooms = append(rooms, c)
		}
	}
	if len(rooms) < 2 {
		t.Fatalf("seed rooms: %d", len(rooms))
	}
	keep, hide := rooms[0], rooms[1]

	// Pick a bot the minor can see.
	var bot string
	for _, u := range before.Users {
		if u.AccountType == model.Agent {
			bot = u.ID
			break
		}
	}
	if bot == "" {
		t.Fatal("no bot visible to the minor")
	}

	r := e.do("PUT", "/api/guilds/g-home/chat-access/u-ym", map[string]any{"rooms": []string{keep.ID}, "bots": []string{}}, reqOpt{cookie: owner})
	if r.status != 200 {
		t.Fatalf("save chat access: %d %s", r.status, r.body)
	}

	after := readyOf(t, e, minor)
	ids = channelIDs(after)
	if !ids[keep.ID] || ids[hide.ID] {
		t.Errorf("rooms after limit: keep %v hidden %v", ids[keep.ID], ids[hide.ID])
	}
	if !after.RoomsLimited || !after.BotsLimited {
		t.Errorf("limited flags: rooms %v bots %v", after.RoomsLimited, after.BotsLimited)
	}
	for _, c := range after.Channels {
		if c.Kind == "dm" {
			t.Errorf("bot chat %s still listed with no bots allowed", c.ID)
		}
	}
	if r := e.do("GET", "/api/channels/"+hide.ID+"/messages", nil, reqOpt{cookie: minor}); r.status != http.StatusForbidden {
		t.Errorf("hidden room messages: %d, want 403", r.status)
	}
	if r := e.do("POST", "/api/channels/"+hide.ID+"/messages", map[string]string{"content": "hi"}, reqOpt{cookie: minor}); r.status != http.StatusForbidden {
		t.Errorf("hidden room send: %d, want 403", r.status)
	}
	if r := e.do("GET", "/api/channels/"+keep.ID+"/messages", nil, reqOpt{cookie: minor}); r.status != 200 {
		t.Errorf("allowed room messages: %d %s", r.status, r.body)
	}
	if r := e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": bot}, reqOpt{cookie: minor}); r.status != http.StatusForbidden {
		t.Errorf("bot chat with no bots allowed: %d, want 403", r.status)
	}
	if r := e.do("GET", "/api/bots/"+bot+"/history", nil, reqOpt{cookie: minor}); r.status != http.StatusForbidden {
		t.Errorf("bot history with no bots allowed: %d, want 403", r.status)
	}

	// Allow that one bot.
	if r := e.do("PUT", "/api/guilds/g-home/chat-access/u-ym", map[string]any{"bots": []string{bot}}, reqOpt{cookie: owner}); r.status != 200 {
		t.Fatalf("allow bot: %d %s", r.status, r.body)
	}
	if r := e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": bot}, reqOpt{cookie: minor}); r.status != 200 {
		t.Errorf("permitted bot chat: %d %s", r.status, r.body)
	}

	// A non-admin cannot change chat access.
	if r := e.do("PUT", "/api/guilds/g-home/chat-access/u-ym", map[string]any{"rooms_all": true}, reqOpt{cookie: minor}); r.status != http.StatusForbidden {
		t.Errorf("minor changing chat access: %d, want 403", r.status)
	}

	// Back to every room and every bot.
	if r := e.do("PUT", "/api/guilds/g-home/chat-access/u-ym", map[string]any{"rooms_all": true, "bots_all": true}, reqOpt{cookie: owner}); r.status != 200 {
		t.Fatalf("reset: %d %s", r.status, r.body)
	}
	reset := readyOf(t, e, minor)
	if !channelIDs(reset)[hide.ID] || reset.RoomsLimited || reset.BotsLimited {
		t.Errorf("after reset: hidden room back %v, rooms limited %v, bots limited %v", channelIDs(reset)[hide.ID], reset.RoomsLimited, reset.BotsLimited)
	}
	// The owner is never limited.
	if r := e.do("PUT", "/api/guilds/g-home/chat-access/u-owner", map[string]any{"rooms": []string{}}, reqOpt{cookie: owner}); r.status != http.StatusBadRequest {
		t.Errorf("limiting the owner: %d, want 400", r.status)
	}
}

func TestChatOnly_MentionOfUnpermittedBotDoesNotReachIt(t *testing.T) {
	e, _ := newJobEnv(t, nil, nil)
	owner := e.login("u-owner")
	minor := e.login("u-ym")
	ready := readyOf(t, e, minor)
	var room string
	for _, c := range ready.Channels {
		if c.Kind == "text" && c.GuildID != nil && *c.GuildID == "g-home" {
			room = c.ID
			break
		}
	}
	if room == "" {
		t.Fatal("no household room for the minor")
	}
	jobsFor := func(agent string) int {
		n := 0
		for _, j := range e.jobs("") {
			if j.AgentID == agent {
				n++
			}
		}
		return n
	}
	// The minor may talk only with Aide.
	if r := e.do("PUT", "/api/guilds/g-home/chat-access/u-ym", map[string]any{"bots": []string{"a-aide"}}, reqOpt{cookie: owner}); r.status != 200 {
		t.Fatalf("save chat access: %d %s", r.status, r.body)
	}
	before := jobsFor("a-homework")
	if r := e.do("POST", "/api/channels/"+room+"/messages", map[string]string{"content": "@Homework Helper can you help me?"}, reqOpt{cookie: minor}); r.status != 200 {
		t.Fatalf("send mention: %d %s", r.status, r.body)
	}
	time.Sleep(1500 * time.Millisecond)
	if got := jobsFor("a-homework"); got != before {
		t.Errorf("unpermitted bot got %d new jobs from a mention", got-before)
	}
	r := e.do("GET", "/api/channels/"+room+"/messages", nil, reqOpt{cookie: minor})
	if !strings.Contains(string(r.body), "not permitted to talk with Homework Helper") {
		t.Errorf("no refusal note in the room: %s", r.body)
	}
	// The permitted bot still answers a mention.
	beforeAide := jobsFor("a-aide")
	if r := e.do("POST", "/api/channels/"+room+"/messages", map[string]string{"content": "@Aide hello"}, reqOpt{cookie: minor}); r.status != 200 {
		t.Fatalf("send mention: %d %s", r.status, r.body)
	}
	deadline := time.Now().Add(10 * time.Second)
	for jobsFor("a-aide") == beforeAide && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if jobsFor("a-aide") == beforeAide {
		t.Errorf("permitted bot was not asked to answer a mention")
	}
}
