package server

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

// Regression tests for the bugs confirmed from Chonk's HandySwarm review (December 26, 2026).

func readyPayloadOf(t *testing.T, ev model.Event) model.ReadyPayload {
	t.Helper()
	b, _ := json.Marshal(ev.D)
	var rp model.ReadyPayload
	if err := json.Unmarshal(b, &rp); err != nil {
		t.Fatalf("READY payload: %v", err)
	}
	return rp
}

func wsReady(t *testing.T, e *env, cookie string) model.ReadyPayload {
	t.Helper()
	c, _, err := e.dial(cookie, e.origin, "")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close(websocket.StatusNormalClosure, "")
	ev := next(t, c)
	if ev.T != "READY" {
		t.Fatalf("first frame %s, want READY", ev.T)
	}
	return readyPayloadOf(t, ev)
}

func pollReady(t *testing.T, e *env, cookie string) model.ReadyPayload {
	t.Helper()
	r, a := pollOnce(t, e, cookie, "")
	wantStatus(t, r, 200, "")
	if len(a.Events) == 0 || eventType(t, a.Events[0]) != "READY" {
		t.Fatalf("poll open did not start with READY: %s", r.body)
	}
	var ev model.Event
	_ = json.Unmarshal(a.Events[0], &ev)
	return readyPayloadOf(t, ev)
}

func hasChannel(rp model.ReadyPayload, id string) bool {
	for _, c := range rp.Channels {
		if c.ID == id {
			return true
		}
	}
	return false
}

func guildRoomCount(rp model.ReadyPayload, gid string) int {
	n := 0
	for _, c := range rp.Channels {
		if c.GuildID != nil && *c.GuildID == gid {
			n++
		}
	}
	return n
}

func profilesFilled(rp model.ReadyPayload) bool {
	for _, u := range rp.Users {
		if u.AccountType == model.Human && u.AccountProfile != "" {
			return true
		}
	}
	return false
}

func createRoomT(t *testing.T, e *env, cookie, gid string, body map[string]any) model.Channel {
	t.Helper()
	r := e.do("POST", "/api/guilds/"+gid+"/channels", body, reqOpt{cookie: cookie})
	if r.status != 200 && r.status != 201 {
		t.Fatalf("create room: %d %s", r.status, r.body)
	}
	var c model.Channel
	r.json(t, &c)
	return c
}

// 1. WebSocket and long-poll READY use the same filtering and decoration as GET /api/ready.
func TestChonkFixes_LiveReadyMatchesRESTReady(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	kid := e.login("u-miss")

	gone := createRoomT(t, e, owner, "g-home", map[string]any{"name": "soon-gone", "kind": "text"})
	wantStatus(t, e.do("DELETE", "/api/channels/"+gone.ID, nil, reqOpt{cookie: owner}), 200, "")

	child := roleByName(e, owner, "g-home", "Child")
	wantStatus(t, e.do("PATCH", "/api/guilds/g-home/roles/"+child.ID, map[string]any{
		"permissions": child.Permissions &^ perms.ViewRooms,
	}, reqOpt{cookie: owner}), 200, "")

	for _, who := range []struct {
		name, cookie string
		kid          bool
	}{{"owner", owner, false}, {"kid", kid, true}} {
		rest := readyOf(t, e, who.cookie)
		for _, live := range []struct {
			name string
			rp   model.ReadyPayload
		}{{"websocket", wsReady(t, e, who.cookie)}, {"long-poll", pollReady(t, e, who.cookie)}} {
			if hasChannel(live.rp, gone.ID) {
				t.Errorf("%s %s READY lists deleted room %s", who.name, live.name, gone.ID)
			}
			if who.kid && guildRoomCount(live.rp, "g-home") != 0 {
				t.Errorf("%s %s READY shows %d workspace rooms although View Rooms is off", who.name, live.name, guildRoomCount(live.rp, "g-home"))
			}
			if guildRoomCount(live.rp, "g-home") != guildRoomCount(rest, "g-home") || len(live.rp.Channels) != len(rest.Channels) {
				t.Errorf("%s %s READY has %d channels, REST READY has %d", who.name, live.name, len(live.rp.Channels), len(rest.Channels))
			}
			if profilesFilled(rest) && !profilesFilled(live.rp) {
				t.Errorf("%s %s READY lacks the account profiles that REST READY carries", who.name, live.name)
			}
		}
	}
	if hasChannel(readyOf(t, e, owner), gone.ID) {
		t.Errorf("REST READY lists deleted room")
	}
}

func uploadT(t *testing.T, e *env, cookie, cid, name string, data []byte) resp {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="file"; filename="`+name+`"`)
	h.Set("Content-Type", "text/plain")
	fw, err := mw.CreatePart(h)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(data)
	_ = mw.Close()
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/channels/"+cid+"/attachments", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Skein-Request", "1")
	req.Header.Set("Origin", e.origin)
	req.Header.Set("Cookie", "skein_session="+cookie)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(res.Body)
	return resp{res.StatusCode, res.Header, b.Bytes()}
}

func attachmentRows(t *testing.T, e *env) int {
	t.Helper()
	n := 0
	_ = e.db.View(func(db *store.DB) error {
		for _, c := range db.Ready("u-owner").Channels {
			n += len(db.AttachmentsOf(c.ID))
		}
		return nil
	})
	return n
}

// 2. A message whose files cannot be attached is not reported as a plain success, and one upload cannot ride on two messages.
func TestChonkFixes_AttachmentBindFailuresAreReported(t *testing.T) {
	dir := t.TempDir()
	prev := attachmentDir
	SetAttachmentDir(dir)
	defer SetAttachmentDir(prev)
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	cid := chanByName(t, e, owner, "family")

	r := uploadT(t, e, owner, cid, "note.txt", []byte("hello attachment"))
	wantStatus(t, r, 200, "")
	var a store.Attachment
	r.json(t, &a)
	if a.ID == "" {
		t.Fatalf("upload returned no id: %s", r.body)
	}

	// The same upload listed twice cannot be attached twice: refused before anything is sent.
	wantStatus(t, e.do("POST", "/api/channels/"+cid+"/messages", map[string]any{"content": "dup", "attachment_ids": []string{a.ID, a.ID}}, reqOpt{cookie: owner}), 400, "unsent uploads")

	r = e.do("POST", "/api/channels/"+cid+"/messages", map[string]any{"content": "with file", "attachment_ids": []string{a.ID}}, reqOpt{cookie: owner})
	wantStatus(t, r, 200, "")
	var bound string
	_ = e.db.View(func(db *store.DB) error {
		x, _ := db.Attachment(a.ID)
		bound = x.MessageID
		return nil
	})
	if bound == "" {
		t.Fatalf("attachment was not bound to the message")
	}

	// Re-using an already sent upload is refused.
	wantStatus(t, e.do("POST", "/api/channels/"+cid+"/messages", map[string]any{"content": "again", "attachment_ids": []string{a.ID}}, reqOpt{cookie: owner}), 400, "unsent uploads")

	// Unknown upload id is refused.
	wantStatus(t, e.do("POST", "/api/channels/"+cid+"/messages", map[string]any{"content": "ghost", "attachment_ids": []string{"att-nope"}}, reqOpt{cookie: owner}), 400, "unsent uploads")

	// Claims are released after each send.
	e.srv.attachMu.Lock()
	left := len(e.srv.claimed)
	e.srv.attachMu.Unlock()
	if left != 0 {
		t.Errorf("%d attachment claims left after sending", left)
	}

	// A second send cannot reserve an upload that another send is holding.
	r = uploadT(t, e, owner, cid, "two.txt", []byte("second"))
	wantStatus(t, r, 200, "")
	var b store.Attachment
	r.json(t, &b)
	if err := e.srv.claimAttachments([]string{b.ID}, cid, "u-owner"); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	wantStatus(t, e.do("POST", "/api/channels/"+cid+"/messages", map[string]any{"content": "race", "attachment_ids": []string{b.ID}}, reqOpt{cookie: owner}), 400, "unsent uploads")
	e.srv.releaseAttachments([]string{b.ID})
	wantStatus(t, e.do("POST", "/api/channels/"+cid+"/messages", map[string]any{"content": "after release", "attachment_ids": []string{b.ID}}, reqOpt{cookie: owner}), 200, "")
}

// 5. A failed file write leaves no attachment record behind.
func TestChonkFixes_FailedUploadLeavesNoRecord(t *testing.T) {
	prev := attachmentDir
	defer SetAttachmentDir(prev)
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	cid := chanByName(t, e, owner, "family")

	// Make the upload folder unwritable: a read-only directory.
	dir := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	SetAttachmentDir(dir)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	r := uploadT(t, e, owner, cid, "fail.txt", []byte("cannot be stored"))
	wantStatus(t, r, 500, "Could not store")

	var unsent int
	_ = e.db.View(func(db *store.DB) error {
		unsent = len(db.StaleAttachments("9999-12-31T00:00:00Z"))
		return nil
	})
	if unsent != 0 {
		t.Errorf("failed upload left %d attachment records", unsent)
	}

	// A working folder still uploads normally afterwards.
	_ = os.Chmod(dir, 0o700)
	wantStatus(t, uploadT(t, e, owner, cid, "ok.txt", []byte("stored fine")), 200, "")
}

// 3. Reordering cannot put a room under something that is not a live category in the same workspace.
func TestChonkFixes_ReorderValidatesParent(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	cat := createRoomT(t, e, owner, "g-home", map[string]any{"name": "Group", "kind": "category"})
	room := createRoomT(t, e, owner, "g-home", map[string]any{"name": "movable", "kind": "text"})
	other := createRoomT(t, e, owner, "g-home", map[string]any{"name": "other-room", "kind": "text"})

	reorder := func(id string, parent any) resp {
		item := map[string]any{"id": id, "position": 1}
		if parent != nil {
			item["parent_id"] = parent
		}
		return e.do("PATCH", "/api/guilds/g-home/channels/positions", map[string]any{"items": []any{item}}, reqOpt{cookie: owner})
	}
	wantStatus(t, reorder(room.ID, cat.ID), 200, "")
	wantStatus(t, reorder(room.ID, other.ID), 400, "not in this workspace")
	wantStatus(t, reorder(room.ID, room.ID), 400, "not in this workspace")
	wantStatus(t, reorder(room.ID, "c-does-not-exist"), 400, "")

	// A category in another workspace is refused.
	r := e.do("POST", "/api/guilds", map[string]any{"name": "Second"}, reqOpt{cookie: owner})
	if r.status == 200 || r.status == 201 {
		var g model.Guild
		r.json(t, &g)
		foreign := createRoomT(t, e, owner, g.ID, map[string]any{"name": "Foreign", "kind": "category"})
		wantStatus(t, reorder(room.ID, foreign.ID), 400, "not in this workspace")
	} else {
		t.Logf("workspace create: %d %s", r.status, r.body)
	}

	// A refused reorder leaves the room where it was.
	for _, c := range readyOf(t, e, owner).Channels {
		if c.ID == room.ID && (c.ParentID == nil || *c.ParentID != cat.ID) {
			t.Errorf("refused reorder changed the room's parent to %v", c.ParentID)
		}
	}

	// A deleted category is refused.
	wantStatus(t, e.do("DELETE", "/api/channels/"+cat.ID, nil, reqOpt{cookie: owner}), 200, "")
	wantStatus(t, reorder(other.ID, cat.ID), 400, "not in this workspace")

	// Clearing the parent still works.
	wantStatus(t, reorder(room.ID, ""), 200, "")
	for _, c := range readyOf(t, e, owner).Channels {
		if c.ID == room.ID && c.ParentID != nil {
			t.Errorf("room still has parent %s after clearing", *c.ParentID)
		}
		if c.ID == room.ID && c.ParentID == nil {
		}
	}
}

// 4. Bot settings that cannot be saved are reported, and the in-memory profile is not changed.
func TestChonkFixes_BotProfileSaveErrorsSurface(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(blocker, "bot-profiles.json") // parent is a file, so saving must fail
	b := newBotProfileStore(path)
	if err := b.Set("a-aide", BotProfileMeta{Directives: "be kind"}); err == nil {
		t.Fatalf("Set reported success although the file could not be written")
	}
	if _, ok := b.Get("a-aide"); ok {
		t.Errorf("failed save left the new profile in memory")
	}

	good := filepath.Join(dir, "profiles", "bot-profiles.json")
	g := newBotProfileStore(good)
	if err := g.Set("a-aide", BotProfileMeta{Directives: "first"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(good)
	if err != nil || !strings.Contains(string(raw), "first") {
		t.Fatalf("profile not saved: %v %s", err, raw)
	}

	// Through the API: a bot edit whose settings cannot be saved answers 500 instead of pretending it saved.
	e := newEnv(t, func(o *Options) { o.BotProfilesPath = path })
	owner := e.login("u-owner")
	r := e.do("PATCH", "/api/agents/a-aide", map[string]any{"directives": "new directives"}, reqOpt{cookie: owner})
	wantStatus(t, r, 500, "Could not save")
	r = e.do("DELETE", "/api/agents/a-aide", nil, reqOpt{cookie: owner})
	wantStatus(t, r, 500, "Could not save")
	if e.srv.botProfiles.isDeleted("a-aide") {
		t.Errorf("bot marked deleted in memory although the delete could not be saved")
	}
}

// 6. Editing a message needs Send Messages, like posting one.
func TestChonkFixes_EditNeedsSendMessages(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	kid := e.login("u-miss")
	cid := chanByName(t, e, owner, "homework")
	m := postText(t, e, kid, cid, "my first words")

	wantStatus(t, e.do("PATCH", "/api/channels/"+cid+"/messages/"+m.ID, map[string]any{"content": "edited while allowed"}, reqOpt{cookie: kid}), 200, "")

	child := roleByName(e, owner, "g-home", "Child")
	wantStatus(t, e.do("PATCH", "/api/guilds/g-home/roles/"+child.ID, map[string]any{
		"permissions": child.Permissions &^ perms.SendMessages,
	}, reqOpt{cookie: owner}), 200, "")
	wantStatus(t, e.do("POST", "/api/channels/"+cid+"/messages", map[string]any{"content": "blocked"}, reqOpt{cookie: kid}), 403, "cannot send")
	wantStatus(t, e.do("PATCH", "/api/channels/"+cid+"/messages/"+m.ID, map[string]any{"content": "rewritten without permission"}, reqOpt{cookie: kid}), 403, "cannot send")

	// The owner can still edit their own messages.
	om := postText(t, e, owner, cid, "owner words")
	wantStatus(t, e.do("PATCH", "/api/channels/"+cid+"/messages/"+om.ID, map[string]any{"content": "owner edit"}, reqOpt{cookie: owner}), 200, "")
}

func pendingSignals(t *testing.T, e *env, cid, bot string) int {
	t.Helper()
	n := 0
	_ = e.db.View(func(db *store.DB) error {
		n = len(db.PeekReactionSignals(cid, bot))
		return nil
	})
	return n
}

// 7. Reaction signals are only marked delivered once the bot was actually handed them.
func TestChonkFixes_ReactionSignalsKeptWhenDispatchFails(t *testing.T) {
	e := newEnv(t, nil)
	cid := chanByName(t, e, e.login("u-owner"), "family")
	queue := func(channel, bot string) {
		if err := e.db.Update(func(db *store.DB) error {
			db.QueueReactionSignal(channel, bot, "m-1", "u-owner", "🔁")
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Dispatch fails (unknown room): the signal stays waiting.
	queue("c-no-such-room", "a-aide")
	e.srv.wakeBotForReaction(model.Channel{ID: "c-no-such-room", Kind: "text"}, loadedMessage{row: messageRow{ID: "m-1", AuthorID: "a-aide", Content: "hi"}}, "u-owner")
	if n := pendingSignals(t, e, "c-no-such-room", "a-aide"); n != 1 {
		t.Errorf("after a failed dispatch %d signals are waiting, want 1", n)
	}

	// Dispatch succeeds: the signal is marked delivered.
	queue(cid, "a-aide")
	e.srv.wakeBotForReaction(model.Channel{ID: cid, Kind: "text"}, loadedMessage{row: messageRow{ID: "m-1", AuthorID: "a-aide", Content: "hi"}}, "u-owner")
	if n := pendingSignals(t, e, cid, "a-aide"); n != 0 {
		t.Errorf("after a successful dispatch %d signals are still waiting, want 0", n)
	}
}

// 8. New rooms get the same topic length limit as edited rooms, and workspace colors must be hex colors.
func TestChonkFixes_TopicLimitAndWorkspaceColor(t *testing.T) {
	e := newEnv(t, nil)
	owner := e.login("u-owner")
	long := strings.Repeat("t", 1025)
	wantStatus(t, e.do("POST", "/api/guilds/g-home/channels", map[string]any{"name": "too-long-topic", "kind": "text", "topic": long}, reqOpt{cookie: owner}), 400, "1024")
	ok := createRoomT(t, e, owner, "g-home", map[string]any{"name": "fine-topic", "kind": "text", "topic": strings.Repeat("t", 1024)})
	if len([]rune(ok.Topic)) != 1024 {
		t.Errorf("1024-character topic was not kept")
	}

	for _, bad := range []string{"red", "url(javascript:alert(1))", "#12", "#12345", "#gghhii", "e67e22"} {
		wantStatus(t, e.do("PATCH", "/api/guilds/g-home", map[string]any{"icon_color": bad}, reqOpt{cookie: owner}), 400, "hex color")
	}
	for _, good := range []string{"#e67e22", "#abc", "#abcd", "#11223344"} {
		wantStatus(t, e.do("PATCH", "/api/guilds/g-home", map[string]any{"icon_color": good}, reqOpt{cookie: owner}), 200, "")
	}
	for _, g := range readyOf(t, e, owner).Guilds {
		if g.ID == "g-home" && g.IconColor != "#11223344" {
			t.Errorf("workspace color %q, want the last valid one", g.IconColor)
		}
	}
}

var _ = context.Background
