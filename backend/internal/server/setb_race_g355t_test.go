package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/store"
)

// Gate 2 exit item 3.9, replaced (G3-55t): a set B route that races the node client gets a retryable answer, not a
// hard failure and not a wrong answer. The GUI no longer keeps a users mirror, so the race is with the node: the
// node is not up yet, or a read or write overlaps a node that is not answering. Synthetic ids only.

// g355tRoom is the first room of the demo household.
func g355tRoom(t *testing.T, e *env) string {
	t.Helper()
	room := ""
	_ = e.db.View(func(db *store.DB) error {
		for _, g := range db.GuildIDs() {
			for _, c := range db.ChannelsOf(g) {
				if room == "" && c.Kind != "category" {
					room = c.ID
				}
			}
		}
		return nil
	})
	if room == "" {
		t.Fatal("fixture: no room")
	}
	return room
}

// g355tRetryable: the answer is the retryable 503 "the node is not answering", quotes nothing of the node's error,
// and does not pretend to be a result.
func g355tRetryable(t *testing.T, r resp, what string) {
	t.Helper()
	var body map[string]any
	_ = json.Unmarshal(r.body, &body)
	if r.status != http.StatusServiceUnavailable || body["error"] != "the node is not answering" {
		t.Fatalf("%s: want the retryable 503, got %d %s", what, r.status, r.body)
	}
	if strings.Contains(string(r.body), "socket closed") {
		t.Fatalf("%s: the answer quotes the node's error: %s", what, r.body)
	}
}

func TestG2Exit_SetBRouteRacingNodeIsRetryable(t *testing.T) {
	e := newEnv(t, nil)
	ck := e.login("u-owner")
	room := g355tRoom(t, e)
	node := wireFakeNode(e.srv)
	node.workspaces = []SetBWorkspace{{ID: "ws-1", Name: "Household", Kind: "household"}}
	local0 := localMessages(t, e, room)

	// The node is not up yet: every set B route is retryable, and nothing is written.
	node.failAll = errors.New("node socket closed")
	g355tRetryable(t, e.do("GET", "/api/workspaces", nil, reqOpt{cookie: ck}), "workspaces before the node is up")
	g355tRetryable(t, e.do("GET", "/api/channels/"+room+"/messages", nil, reqOpt{cookie: ck}), "messages before the node is up")
	g355tRetryable(t, e.do("POST", "/api/channels/"+room+"/messages", map[string]any{"content": "raced the node"}, reqOpt{cookie: ck}), "posting before the node is up")
	if localMessages(t, e, room) != local0 {
		t.Fatal("a refused post was written to the GUI database")
	}

	// The node answers again: the same requests succeed and the message is on the node once.
	node.failAll = nil
	if r := e.do("POST", "/api/channels/"+room+"/messages", map[string]any{"content": "raced the node"}, reqOpt{cookie: ck}); r.status != http.StatusOK {
		t.Fatalf("posting after the node answers: %d %s", r.status, r.body)
	}
	r := e.do("GET", "/api/channels/"+room+"/messages", nil, reqOpt{cookie: ck})
	if r.status != http.StatusOK {
		t.Fatalf("listing after the node answers: %d %s", r.status, r.body)
	}
	n := 0
	for _, row := range decodeRows(t, r.body) {
		if row.Content == "raced the node" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("the node holds %d copies of the message, want 1 (the refused post must not have been stored)", n)
	}
	if r := e.do("GET", "/api/workspaces", nil, reqOpt{cookie: ck}); r.status != http.StatusOK || !strings.Contains(string(r.body), "ws-1") {
		t.Fatalf("workspaces after the node answers: %d %s", r.status, r.body)
	}
	if localMessages(t, e, room) != local0 {
		t.Fatal("a post was written to the GUI database")
	}

	// Concurrent reads and writes while the node drops out and comes back: each answer is either the retryable 503
	// or a correct result, never a hard failure, never an empty or partial list passed off as the answer.
	var wg sync.WaitGroup
	bad := make(chan string, 300)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 6; j++ {
				node.mu.Lock()
				if (i+j)%3 == 0 {
					node.failAll = errors.New("node socket closed")
				} else {
					node.failAll = nil
				}
				node.mu.Unlock()
				for _, q := range []struct{ m, p string }{{"GET", "/api/workspaces"}, {"GET", "/api/channels/" + room + "/messages"}} {
					r := e.do(q.m, q.p, nil, reqOpt{cookie: ck})
					switch {
					case r.status == http.StatusServiceUnavailable:
					case r.status == http.StatusOK && q.p == "/api/workspaces" && strings.Contains(string(r.body), "ws-1"):
					case r.status == http.StatusOK && q.p != "/api/workspaces" && strings.Contains(string(r.body), "raced the node"):
					default:
						bad <- q.p + ": " + string(r.body)
					}
				}
			}
		}(i)
	}
	wg.Wait()
	close(bad)
	for b := range bad {
		t.Errorf("a racing read got neither the retryable 503 nor a correct result: %s", b)
	}
	node.failAll = nil
}
