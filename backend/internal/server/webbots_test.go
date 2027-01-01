package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/webbots"
	"skeinworks/shim/internal/store"
)

func TestWebBotMentionSendsSignedAndNotesChat(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]string
	bad := 0
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte("s3cret"))
		mac.Write(b)
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("X-Hub-Signature-256") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			bad++
			w.WriteHeader(401)
			return
		}
		var m map[string]string
		_ = json.Unmarshal(b, &m)
		bodies = append(bodies, m)
	}))
	defer hook.Close()

	profiles := filepath.Join(t.TempDir(), "profiles.json")
	e := newEnv(t, func(o *Options) { o.BotProfilesPath = profiles; o.AgentReplies = true })
	c := e.login("u-owner")

	r := e.do("POST", "/api/webbots", map[string]any{"name": "ExampleBot", "handle": "examplebot", "preset": "grokbot", "url": hook.URL + "/wake", "secret": "s3cret"}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	if strings.Contains(string(r.body), "s3cret") {
		t.Fatal("secret returned after saving")
	}
	var saved webbots.Public
	r.json(t, &saved)
	if !saved.SecretSet {
		t.Fatal("secret_set should be true")
	}
	e.srv.webBots().UseClient(hook.Client())

	r = e.do("GET", "/api/webbots", nil, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	if strings.Contains(string(r.body), "s3cret") {
		t.Fatal("secret returned in list")
	}

	bot := makeBot(t, e, c, "LocalBot")
	var ch model.Channel
	r = e.do("POST", "/api/users/@me/channels", map[string]string{"recipient_id": bot.ID}, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	r.json(t, &ch)
	wantStatus(t, e.do("POST", "/api/channels/"+ch.ID+"/messages", map[string]string{"content": "@ExampleBot please check the build"}, reqOpt{cookie: c}), 200, "")

	var note string
	for deadline := time.Now().Add(5 * time.Second); note == "" && time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		_ = e.db.View(func(db *store.DB) error {
			for _, m := range db.Messages(ch.ID) {
				if strings.HasPrefix(m.Content, "Sent to ExampleBot") {
					note = m.Content
				}
			}
			return nil
		})
	}
	if note != "Sent to ExampleBot; the reply will show in your Grok Bot app." {
		t.Fatalf("note = %q", note)
	}
	mu.Lock()
	defer mu.Unlock()
	if bad != 0 || len(bodies) != 1 {
		t.Fatalf("bad=%d bodies=%d", bad, len(bodies))
	}
	if bodies[0]["message"] != "please check the build" || bodies[0]["conversation_id"] != ch.ID || bodies[0]["bot"] != "ExampleBot" {
		t.Fatalf("body %v", bodies[0])
	}
	// The local bot must not have answered the mention.
	_ = e.db.View(func(db *store.DB) error {
		for _, j := range db.JobsWithStatus() {
			if j.ChannelID == ch.ID {
				t.Errorf("a local model job was started for a web bot mention")
			}
		}
		return nil
	})

	r = e.do("GET", "/api/webbots/audit", nil, reqOpt{cookie: c})
	wantStatus(t, r, 200, "")
	if !strings.Contains(string(r.body), "\"status\":\"sent\"") || strings.Contains(string(r.body), "s3cret") {
		t.Fatalf("audit: %s", r.body)
	}

	// http addresses are refused.
	wantStatus(t, e.do("POST", "/api/webbots", map[string]any{"name": "Plain", "preset": "generic", "url": "http://example.com/h"}, reqOpt{cookie: c}), 400, "")
	wantStatus(t, e.do("DELETE", "/api/webbots/"+saved.ID, nil, reqOpt{cookie: c}), 200, "")
}
