package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// G2-39aR: the node's /v1/session/reload (G2-47a) is how a page reload ends a shared-device session. The client must
// ask it; answering "not ended" without asking leaves every shared session alive across reloads.

func reloadClient(t *testing.T, h http.HandlerFunc) (*Client, *atomic.Int64) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "node.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int64
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1); h(w, r) })}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return NewClient(sock), &n
}

func TestG239aR_ReloadAsksTheNodeAndReportsItsAnswer(t *testing.T) {
	var path, session string
	c, n := reloadClient(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		path, session = r.URL.Path, body["session_id"]
		cliWriteJSON(w, map[string]any{"ended": true})
	})
	ended, err := c.Reload(context.Background(), "sess-1")
	if err != nil || !ended {
		t.Fatalf("Reload = %v, %v; want ended", ended, err)
	}
	if path != "/v1/session/reload" || session != "sess-1" || n.Load() != 1 {
		t.Fatalf("asked %q for %q, %d requests", path, session, n.Load())
	}
}

func TestG239aR_ReloadOfAPersonalSessionIsNotEnded(t *testing.T) {
	c, _ := reloadClient(t, func(w http.ResponseWriter, r *http.Request) { cliWriteJSON(w, map[string]any{"ended": false}) })
	if ended, err := c.Reload(context.Background(), "sess-1"); err != nil || ended {
		t.Fatalf("Reload = %v, %v; want not ended", ended, err)
	}
}

// A session the node says is already over has no power left: that is ended, not an error.
func TestG239aR_ReloadOfAnEndedSessionIsEnded(t *testing.T) {
	c, _ := reloadClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		cliWriteJSON(w, map[string]string{"error": "session_ended"})
	})
	if ended, err := c.Reload(context.Background(), "sess-1"); err != nil || !ended {
		t.Fatalf("Reload = %v, %v; want ended", ended, err)
	}
}

// Anything else is the node failing: an error, and never "ended" or "not ended" as if the node had answered.
func TestG239aR_ReloadNodeFailuresAreErrors(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"503": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			cliWriteJSON(w, map[string]string{"error": "unavailable"})
		},
		"400": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			cliWriteJSON(w, map[string]string{"error": "bad_request"})
		},
		"not json": func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("nope")) },
	}
	for name, h := range cases {
		c, _ := reloadClient(t, h)
		if ended, err := c.Reload(context.Background(), "sess-1"); err == nil || ended {
			t.Errorf("%s: Reload = %v, %v; want an error and not ended", name, ended, err)
		}
	}
	if ended, err := NewClient("/nonexistent/node.sock").Reload(context.Background(), "sess-1"); err == nil || ended {
		t.Errorf("no socket: Reload = %v, %v; want an error and not ended", ended, err)
	}
}
