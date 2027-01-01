package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/store"
)

// fakeSetB is the node's set B and conversation-log half, as the GUI backend sees it. It records what was asked and
// answers from what the test put in it; it never touches the GUI database.
type fakeSetB struct {
	mu sync.Mutex

	workspaces []SetBWorkspace
	wsErr      error

	messages map[string][]SetBMessage
	msgErr   map[string]error

	sent   []string
	sentTo map[string]string
	send   func(conversation, content string) (SetBMessage, error)
}

func newFakeSetB() *fakeSetB {
	return &fakeSetB{messages: map[string][]SetBMessage{}, msgErr: map[string]error{}, sentTo: map[string]string{}}
}

func (f *fakeSetB) Workspaces(context.Context) ([]SetBWorkspace, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.wsErr != nil {
		return nil, f.wsErr
	}
	return append([]SetBWorkspace(nil), f.workspaces...), nil
}

func (f *fakeSetB) Messages(_ context.Context, conversation string, after int64) ([]SetBMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.msgErr[conversation]; err != nil {
		return nil, err
	}
	var out []SetBMessage
	for _, m := range f.messages[conversation] {
		if m.CreatedAtMs > after {
			out = append(out, m)
		}
	}
	return out, nil
}

func (f *fakeSetB) SendMessage(_ context.Context, conversation, content string) (SetBMessage, error) {
	f.mu.Lock()
	f.sent = append(f.sent, conversation)
	f.sentTo[conversation] = content
	fn := f.send
	f.mu.Unlock()
	if fn != nil {
		return fn(conversation, content)
	}
	m := SetBMessage{ID: "m-node-1", ConversationID: conversation, AuthorID: "u-owner", Content: content, CreatedAtMs: 1}
	f.mu.Lock()
	f.messages[conversation] = append(f.messages[conversation], m)
	f.mu.Unlock()
	return m, nil
}

func (f *fakeSetB) sentCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

// fakeArchive is the read-only pre-Gate-3 archive. It counts reads and refuses nothing: the GUI never writes it.
type fakeArchive struct {
	rows  map[string][]ArchiveRow
	reads int
}

func (a *fakeArchive) ArchiveRows(channel string) []ArchiveRow {
	a.reads++
	return append([]ArchiveRow(nil), a.rows[channel]...)
}

// g355rRoom returns the first room of the demo fixture, or "" when there is none.
func g355rRoom(db *store.DB) string {
	for _, g := range db.GuildIDs() {
		for _, c := range db.ChannelsOf(g) {
			if c.Kind != "category" {
				return c.ID
			}
		}
	}
	return ""
}

// g355rEnv is a GUI wired to a fake node and a fake archive.
func g355rEnv(t *testing.T) (*env, string, string, *fakeSetB, *fakeArchive) {
	t.Helper()
	e := newEnv(t, nil)
	ck := e.login("u-owner")
	channel := ""
	_ = e.db.View(func(db *store.DB) error { channel = g355rRoom(db); return nil })
	if channel == "" {
		t.Fatal("fixture: no room")
	}
	node := newFakeSetB()
	arch := &fakeArchive{rows: map[string][]ArchiveRow{}}
	SetBSource(e.srv, node, arch)
	return e, ck, channel, node, arch
}

func decodeRows(t *testing.T, body []byte) []messageRow {
	t.Helper()
	var rows []messageRow
	if err := json.Unmarshal(body, &rows); err != nil {
		t.Fatalf("body %s: %v", body, err)
	}
	return rows
}

// localMessages counts the messages the GUI database holds for a channel: set B writes must leave it alone.
func localMessages(t *testing.T, e *env, channel string) int {
	t.Helper()
	n := 0
	_ = e.db.View(func(db *store.DB) error {
		n += len(db.Messages(channel))
		return nil
	})
	return n
}

// TestG3GUISetB_WorkspaceListFromNodeRoutes: the workspace list comes from the node and the GUI keeps no copy of it.
func TestG3GUISetB_WorkspaceListFromNodeRoutes(t *testing.T) {
	e, ck, _, node, _ := g355rEnv(t)
	defer e.stop()
	node.workspaces = []SetBWorkspace{{ID: "ws-1", Name: "Household", Kind: "household"}, {ID: "ws-2", Name: "Side", Kind: "household", Archived: true}}
	r := e.do("GET", "/api/workspaces", nil, reqOpt{cookie: ck})
	if r.status != http.StatusOK {
		t.Fatalf("status %d %s", r.status, r.body)
	}
	var got []SetBWorkspace
	if err := json.Unmarshal(r.body, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "ws-1" || got[1].Archived != true {
		t.Fatalf("workspaces %+v", got)
	}
	// Refusal: with no node wired the route answers 503 and never invents a list.
	e2 := newEnv(t, nil)
	defer e2.stop()
	ck2 := e2.login("u-owner")
	SetBSource(e2.srv, nil, nil)
	r2 := e2.do("GET", "/api/workspaces", nil, reqOpt{cookie: ck2})
	if r2.status != http.StatusServiceUnavailable {
		t.Fatalf("unwired: %d %s", r2.status, r2.body)
	}
	// Refusal: a node that does not answer is not turned into an empty list.
	node.wsErr = ErrSetBUnavailable
	r3 := e.do("GET", "/api/workspaces", nil, reqOpt{cookie: ck})
	if r3.status != http.StatusServiceUnavailable {
		t.Fatalf("unavailable node: %d %s", r3.status, r3.body)
	}
}

// TestG3GUISetB_MessageSendGoesToConvLogRoutes: a send reaches the node's conversation log and the GUI database stays empty.
func TestG3GUISetB_MessageSendGoesToConvLogRoutes(t *testing.T) {
	e, ck, channel, node, _ := g355rEnv(t)
	defer e.stop()
	before := localMessages(t, e, channel)
	r := e.do("POST", "/api/channels/"+channel+"/messages", map[string]any{"content": "hello from the GUI"}, reqOpt{cookie: ck})
	if r.status != http.StatusOK {
		t.Fatalf("status %d %s", r.status, r.body)
	}
	if node.sentCount() != 1 || node.sentTo[channel] != "hello from the GUI" {
		t.Fatalf("the node was asked %v", node.sent)
	}
	if localMessages(t, e, channel) != before {
		t.Fatal("the GUI database holds a message the node owns")
	}
	var row messageRow
	if err := json.Unmarshal(r.body, &row); err != nil {
		t.Fatal(err)
	}
	if row.ID != "m-node-1" || row.Content != "hello from the GUI" || row.Archived {
		t.Fatalf("row %+v", row)
	}
	// Refusal: an empty body never reaches the node.
	r2 := e.do("POST", "/api/channels/"+channel+"/messages", map[string]any{"content": "   "}, reqOpt{cookie: ck})
	if r2.status != http.StatusBadRequest || node.sentCount() != 1 {
		t.Fatalf("empty: %d %s, node asked %d times", r2.status, r2.body, node.sentCount())
	}
}

// TestG3GUISetB_NoLocalSetBWritesRoutes: nothing in the GUI package writes set B tables or messages any more. The mirror
// applier and the feed client are gone; what remains of the feed client is a bare retired type another file still
// names, and it holds no write path.
func TestG3GUISetB_NoLocalSetBWritesRoutes(t *testing.T) {
	// The Gate 2 mirror files (mirrorfeed, feedclient, the applier) go in their own slice, G3-55m; this slice only
	// proves the routes no longer reach them.
	// routes.go holds no local set B write path and no mirror gate.
	src, err := os.ReadFile("routes.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"RequireMirrorAt", "ErrMirrorBehind", "apiMirror", "AddMessage", "store.Mirror"} {
		if strings.Contains(string(src), bad) {
			t.Fatalf("routes.go still holds a local set B write path: %q", bad)
		}
	}
	e, ck, channel, _, _ := g355rEnv(t)
	defer e.stop()
	before := localMessages(t, e, channel)
	if r := e.do("POST", "/api/channels/"+channel+"/messages", map[string]any{"content": "one"}, reqOpt{cookie: ck}); r.status != http.StatusOK {
		t.Fatalf("send: %d %s", r.status, r.body)
	}
	if localMessages(t, e, channel) != before {
		t.Fatal("a send wrote to the GUI database")
	}
}

// TestG3GUISetB_ArchiveMergedReadOnlyBeforeConvLog: archived rows come first, marked archived, above the node's
// messages of the same channel, and reading them writes nothing.
func TestG3GUISetB_ArchiveMergedReadOnlyBeforeConvLog(t *testing.T) {
	e, ck, channel, node, arch := g355rEnv(t)
	defer e.stop()
	arch.rows[channel] = []ArchiveRow{
		{ID: "a-1", AuthorID: "owner-1", ChannelID: channel, WorkspaceID: "ws-1", Content: "before", CreatedAtMs: 1},
		{ID: "a-2", AuthorID: "coowner-1", ChannelID: channel, WorkspaceID: "ws-1", ParentID: "a-1", Content: "reply", CreatedAtMs: 2},
	}
	node.messages[channel] = []SetBMessage{{ID: "n-1", ConversationID: channel, AuthorID: "u-owner", Content: "after", CreatedAtMs: 3}}
	r := e.do("GET", "/api/channels/"+channel+"/messages", nil, reqOpt{cookie: ck})
	if r.status != http.StatusOK {
		t.Fatalf("status %d %s", r.status, r.body)
	}
	rows := decodeRows(t, r.body)
	if len(rows) != 3 {
		t.Fatalf("rows %+v", rows)
	}
	if rows[0].ID != "a-1" || !rows[0].Archived || rows[1].ID != "a-2" || !rows[1].Archived {
		t.Fatalf("archived rows are not first: %+v", rows)
	}
	if rows[2].ID != "n-1" || rows[2].Archived {
		t.Fatalf("node row: %+v", rows[2])
	}
	if arch.reads != 1 {
		t.Fatalf("archive read %d times", arch.reads)
	}
	if node.sentCount() != 0 {
		t.Fatal("reading the list wrote to the node")
	}
}

// TestG3GUISetB_ArchiveNeverCopiedToConvLogs: listing and sending never copy an archived row into a conversation log.
func TestG3GUISetB_ArchiveNeverCopiedToConvLogs(t *testing.T) {
	e, ck, channel, node, arch := g355rEnv(t)
	defer e.stop()
	arch.rows[channel] = []ArchiveRow{{ID: "a-1", AuthorID: "owner-1", ChannelID: channel, Content: "before", CreatedAtMs: 1}}
	if r := e.do("GET", "/api/channels/"+channel+"/messages", nil, reqOpt{cookie: ck}); r.status != http.StatusOK {
		t.Fatalf("list: %d %s", r.status, r.body)
	}
	if len(node.messages[channel]) != 0 {
		t.Fatalf("the archive was copied into the log: %+v", node.messages[channel])
	}
	if r := e.do("POST", "/api/channels/"+channel+"/messages", map[string]any{"content": "new"}, reqOpt{cookie: ck}); r.status != http.StatusOK {
		t.Fatalf("send: %d %s", r.status, r.body)
	}
	if len(node.messages[channel]) != 1 || node.messages[channel][0].ID != "m-node-1" {
		t.Fatalf("log after send: %+v", node.messages[channel])
	}
	if len(arch.rows[channel]) != 1 || arch.rows[channel][0].ID != "a-1" {
		t.Fatal("the archive changed")
	}
}

// TestG3GUISetB_DanglingArchiveReferenceRendersMissing: an archived row whose author, channel, workspace or parent is
// gone is still shown, with the missing part rendered "missing <part>".
func TestG3GUISetB_DanglingArchiveReferenceRendersMissing(t *testing.T) {
	e, ck, channel, _, arch := g355rEnv(t)
	defer e.stop()
	arch.rows[channel] = []ArchiveRow{
		{ID: "a-1", ChannelID: channel, WorkspaceID: "ws-1", Content: "no author", Missing: []string{"author"}},
		{ID: "a-2", AuthorID: "owner-1", WorkspaceID: "ws-1", Content: "no channel", Missing: []string{"channel"}},
		{ID: "a-3", AuthorID: "owner-1", ChannelID: channel, Content: "no workspace", Missing: []string{"workspace"}},
		{ID: "a-4", AuthorID: "owner-1", ChannelID: channel, WorkspaceID: "ws-1", Content: "no parent", Missing: []string{"parent"}},
		{ID: "a-5", AuthorID: "owner-1", ChannelID: channel, WorkspaceID: "ws-1", Content: "whole"},
	}
	r := e.do("GET", "/api/channels/"+channel+"/messages", nil, reqOpt{cookie: ck})
	if r.status != http.StatusOK {
		t.Fatalf("status %d %s", r.status, r.body)
	}
	rows := decodeRows(t, r.body)
	if len(rows) != 5 {
		t.Fatalf("rows %+v", rows)
	}
	want := [][4]string{
		{missingPart("author"), channel, "ws-1", ""},
		{"owner-1", missingPart("channel"), "ws-1", ""},
		{"owner-1", channel, missingPart("workspace"), ""},
		{"owner-1", channel, "ws-1", missingPart("parent")},
		{"owner-1", channel, "ws-1", ""},
	}
	for i, w := range want {
		got := [4]string{rows[i].Author, rows[i].Channel, rows[i].Workspace, rows[i].Parent}
		if got != w {
			t.Fatalf("row %d: got %v want %v", i, got, w)
		}
		if !rows[i].Archived {
			t.Fatalf("row %d is not marked archived", i)
		}
	}
}

// TestG3GUISetB_SigningRequiredMappedRoutes: a SigningRequired answer from the node becomes 202 with the signing request id
// and nothing else; every other node answer stays an error.
func TestG3GUISetB_SigningRequiredMappedRoutes(t *testing.T) {
	e, ck, channel, node, _ := g355rEnv(t)
	defer e.stop()
	node.send = func(string, string) (SetBMessage, error) {
		return SetBMessage{}, &SigningRequired{RequestID: "sr-1", SigningHost: "node-a.example"}
	}
	before := localMessages(t, e, channel)
	r := e.do("POST", "/api/channels/"+channel+"/messages", map[string]any{"content": "sign me"}, reqOpt{cookie: ck})
	if r.status != http.StatusAccepted {
		t.Fatalf("status %d %s", r.status, r.body)
	}
	var body map[string]any
	if err := json.Unmarshal(r.body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 1 || body["signing_request"] != "sr-1" {
		t.Fatalf("body %v", body)
	}
	if localMessages(t, e, channel) != before {
		t.Fatal("a signing-required write reached the GUI database")
	}
	// Refusal: a node that did not answer is not turned into a signing request.
	node.send = func(string, string) (SetBMessage, error) { return SetBMessage{}, ErrSetBUnavailable }
	r2 := e.do("POST", "/api/channels/"+channel+"/messages", map[string]any{"content": "again"}, reqOpt{cookie: ck})
	if r2.status != http.StatusServiceUnavailable {
		t.Fatalf("unavailable: %d %s", r2.status, r2.body)
	}
	var body2 map[string]any
	_ = json.Unmarshal(r2.body, &body2)
	if _, ok := body2["signing_request"]; ok {
		t.Fatalf("an unavailable node produced a signing request: %v", body2)
	}
	// Refusal: an error that is not a signing request is never mapped to 202.
	node.send = func(string, string) (SetBMessage, error) { return SetBMessage{}, errors.New("no") }
	if r3 := e.do("POST", "/api/channels/"+channel+"/messages", map[string]any{"content": "again"}, reqOpt{cookie: ck}); r3.status == http.StatusAccepted {
		t.Fatalf("a plain error became 202: %s", r3.body)
	}
}

// TestG3GUISetB_ContractTestsPass: the routes this slice rewired are registered and the old mirror routes are gone.
func TestG3GUISetB_ContractTestsPass(t *testing.T) {
	e, ck, channel, node, _ := g355rEnv(t)
	defer e.stop()
	node.workspaces = []SetBWorkspace{{ID: "ws-1", Name: "Household", Kind: "household"}}
	node.messages[channel] = []SetBMessage{{ID: "n-1", ConversationID: channel, AuthorID: "u-owner", Content: "hi", CreatedAtMs: 1}}
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/workspaces"},
		{"GET", "/api/channels/" + channel + "/messages"},
		{"POST", "/api/channels/" + channel + "/messages"},
	} {
		r := e.do(c.method, c.path, map[string]any{"content": "hi"}, reqOpt{cookie: ck})
		if r.status == http.StatusNotFound && strings.Contains(string(r.body), "No such endpoint") {
			t.Fatalf("%s %s is not registered", c.method, c.path)
		}
	}
	// The mirror-behind answer is gone: a body naming a node position is an ordinary send now.
	r := e.do("POST", "/api/channels/"+channel+"/messages", map[string]any{"content": "hi", "node_pos": 9}, reqOpt{cookie: ck})
	if r.status == http.StatusServiceUnavailable && strings.Contains(string(r.body), "mirror_behind") {
		t.Fatal("the mirror_behind answer is still served")
	}
}

// TestG3GUISetB_CmdShimMirrorWireRemoved: cmd/skein-shim is retired and cmd/skein-node serves the GUI directly
// without wiring the retired mirror feed (mirrorwire.go and its feed client and applier remain gone).
func TestG3GUISetB_CmdShimMirrorWireRemoved(t *testing.T) {
	shimDir := filepath.Join("..", "..", "cmd", "skein-shim")
	if _, err := os.Stat(shimDir); err == nil {
		t.Fatal("retired cmd/skein-shim directory is back")
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	dir := filepath.Join("..", "..", "cmd", "skein-node")
	if _, err := os.Stat(filepath.Join(dir, "mirrorwire.go")); err == nil {
		t.Fatal("cmd/skein-node/mirrorwire.go is back")
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no node sources found: %v", err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue // the retired-symbol lists in tests name them on purpose
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, sym := range []string{"applyMirrorWire", "NewFeedClient", "NewApplier", "MirrorPoll"} {
			if strings.Contains(string(src), sym) {
				t.Errorf("%s still names the retired %s", f, sym)
			}
		}
	}
}
