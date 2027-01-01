package server

import (
	"testing"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

func directContactsOf(t *testing.T, e *env, cookie string) map[string]directContact {
	t.Helper()
	r := e.do("GET", "/api/users/@me/private-contacts", nil, reqOpt{cookie: cookie})
	if r.status != 200 {
		t.Fatalf("contacts: %d %s", r.status, r.body)
	}
	var out struct {
		Contacts []directContact `json:"contacts"`
	}
	r.json(t, &out)
	m := map[string]directContact{}
	for _, c := range out.Contacts {
		m[c.ID] = c
	}
	return m
}

func openDirectForTest(t *testing.T, e *env, cookie, recipient string) model.Channel {
	t.Helper()
	r := e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": recipient}, reqOpt{cookie: cookie})
	if r.status != 200 {
		t.Fatalf("open direct chat with %s: %d %s", recipient, r.status, r.body)
	}
	var c model.Channel
	r.json(t, &c)
	return c
}

func TestDirectMessagesBetweenPeopleArePrivate(t *testing.T) {
	e := newEnv(t, nil)
	a, b, outsider := e.login("u-madam"), e.login("u-miss"), e.login("u-owner")
	if _, ok := directContactsOf(t, e, a)["u-miss"]; !ok {
		t.Fatal("permitted person missing from contacts")
	}
	c := openDirectForTest(t, e, a, "u-miss")
	if c.Kind != "dm" || c.GuildID != nil || len(c.Recipients) != 2 {
		t.Fatalf("unexpected channel: %+v", c)
	}
	if again := openDirectForTest(t, e, b, "u-madam"); again.ID != c.ID {
		t.Fatalf("reopening created another channel: %s != %s", again.ID, c.ID)
	}
	if r := e.do("POST", "/api/channels/"+c.ID+"/messages", map[string]string{"content": "private hello @Aide"}, reqOpt{cookie: a}); r.status != 200 {
		t.Fatalf("send: %d %s", r.status, r.body)
	}
	if r := e.do("POST", "/api/channels/"+c.ID+"/messages", map[string]string{"content": "private reply"}, reqOpt{cookie: b}); r.status != 200 {
		t.Fatalf("reply: %d %s", r.status, r.body)
	}
	if !channelIDs(readyOf(t, e, b))[c.ID] {
		t.Error("recipient cannot see the conversation")
	}
	if channelIDs(readyOf(t, e, outsider))[c.ID] {
		t.Error("another user can see the conversation")
	}
	r := e.do("GET", "/api/channels/"+c.ID+"/messages", nil, reqOpt{cookie: b})
	if r.status != 200 {
		t.Fatalf("recipient read: %d %s", r.status, r.body)
	}
	var rows []messageRow
	r.json(t, &rows)
	if len(rows) != 2 {
		t.Errorf("want two messages, got %d: %s", len(rows), r.body)
	}
	if r := e.do("GET", "/api/channels/"+c.ID+"/messages", nil, reqOpt{cookie: outsider}); r.status != 404 && r.status != 403 {
		t.Errorf("outsider read: %d", r.status)
	}
	if r := e.do("POST", "/api/channels/"+c.ID+"/messages", map[string]string{"content": "intrusion"}, reqOpt{cookie: outsider}); r.status != 404 && r.status != 403 {
		t.Errorf("outsider send: %d", r.status)
	}
	if r := e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": "u-madam"}, reqOpt{cookie: a}); r.status != 403 {
		t.Errorf("self chat: %d", r.status)
	}
	if r := e.do("GET", "/api/users/@me/private-contacts", nil, reqOpt{}); r.status != 401 {
		t.Errorf("signed-out contacts: %d", r.status)
	}
}

func TestDirectMessagesRespectKidChatAccess(t *testing.T) {
	e := newEnv(t, nil)
	owner, kid := e.login("u-owner"), e.login("u-ym")
	var peer string
	for _, id := range []string{"u-miss", "u-madam"} {
		if _, ok := directContactsOf(t, e, kid)[id]; ok {
			var special bool
			_ = e.srv.view(func(db *store.DB) error {
				u := db.User("u-ym")
				special = (u.GuardianID != nil && *u.GuardianID == id) || isAppAdmin(db, id)
				return nil
			})
			if !special {
				peer = id
				break
			}
		}
	}
	if peer == "" {
		t.Fatal("kid has no permitted peer before limiting access")
	}
	c := openDirectForTest(t, e, kid, peer)
	if r := e.do("PUT", "/api/guilds/g-home/chat-access/u-ym", map[string]any{"rooms": []string{}, "bots": []string{}}, reqOpt{cookie: owner}); r.status != 200 {
		t.Fatalf("limit access: %d %s", r.status, r.body)
	}
	contacts := directContactsOf(t, e, kid)
	if _, ok := contacts[peer]; ok {
		t.Error("kid can still pick a person without shared chat access")
	}
	for id, c := range contacts {
		if c.AccountType == "agent" {
			t.Errorf("kid can pick disallowed bot %s", id)
		}
	}
	if r := e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": peer}, reqOpt{cookie: kid}); r.status != 403 {
		t.Errorf("kid open restricted chat: %d", r.status)
	}
	peerCookie := e.login(peer)
	if _, ok := directContactsOf(t, e, peerCookie)["u-ym"]; ok {
		t.Error("peer can still pick restricted kid")
	}
	if r := e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": "u-ym"}, reqOpt{cookie: peerCookie}); r.status != 403 {
		t.Errorf("peer open restricted chat: %d", r.status)
	}
	if r := e.do("POST", "/api/channels/"+c.ID+"/messages", map[string]string{"content": "still here?"}, reqOpt{cookie: peerCookie}); r.status != 403 {
		t.Errorf("send after restriction: %d", r.status)
	}
	if r := e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": "a-aide"}, reqOpt{cookie: kid}); r.status != 403 {
		t.Errorf("disallowed bot: %d", r.status)
	}
	if r := e.do("PUT", "/api/guilds/g-home/chat-access/u-ym", map[string]any{"bots": []string{"a-aide"}}, reqOpt{cookie: owner}); r.status != 200 {
		t.Fatalf("allow bot: %d %s", r.status, r.body)
	}
	if _, ok := directContactsOf(t, e, kid)["a-aide"]; !ok {
		t.Error("allowed bot missing from kid contacts")
	}
	bot := openDirectForTest(t, e, kid, "a-aide")
	if channelIDs(readyOf(t, e, peerCookie))[bot.ID] {
		t.Error("another user can see the kid's bot chat")
	}
}

func TestFeatureTourPreferencesArePerUser(t *testing.T) {
	e := newEnv(t, nil)
	owner, kid := e.login("u-owner"), e.login("u-ym")
	get := func(cookie string) map[string]any {
		r := e.do("GET", "/api/users/@me/prefs", nil, reqOpt{cookie: cookie})
		if r.status != 200 {
			t.Fatalf("prefs: %d %s", r.status, r.body)
		}
		var m map[string]any
		r.json(t, &m)
		return m
	}
	if got := get(owner)["feature_tour"]; got != "" {
		t.Fatalf("initial tour status = %v", got)
	}
	if got := get(kid)["tour_limited"]; got != true {
		t.Errorf("kid tour_limited = %v", got)
	}
	if r := e.do("PUT", "/api/users/@me/prefs", map[string]any{"feature_tour": "invalid"}, reqOpt{cookie: owner}); r.status != 400 {
		t.Errorf("invalid status: %d", r.status)
	}
	if r := e.do("PUT", "/api/users/@me/prefs", map[string]any{"feature_tour": "completed"}, reqOpt{cookie: owner}); r.status != 200 {
		t.Fatalf("save: %d %s", r.status, r.body)
	}
	if got := get(e.login("u-owner"))["feature_tour"]; got != "completed" {
		t.Errorf("new session tour status = %v", got)
	}
	if got := get(kid)["feature_tour"]; got != "" {
		t.Errorf("another user's tour status changed: %v", got)
	}
	if r := e.do("PUT", "/api/users/@me/prefs", map[string]any{"feature_tour": "skipped"}, reqOpt{cookie: kid}); r.status != 200 {
		t.Fatalf("kid skip: %d %s", r.status, r.body)
	}
	if got := get(kid)["feature_tour"]; got != "skipped" {
		t.Errorf("kid tour status = %v", got)
	}
}
