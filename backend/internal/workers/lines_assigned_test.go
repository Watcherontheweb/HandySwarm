package workers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestAssignedModelLines(t *testing.T) {
	var busy atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/props":
			_, _ = w.Write([]byte("{\"total_slots\":3,\"default_generation_settings\":{\"n_ctx\":8192}}"))
		case "/slots":
			if busy.Load() {
				_, _ = w.Write([]byte("[{\"is_processing\":false},{\"is_processing\":true}]"))
			} else {
				_, _ = w.Write([]byte("[{\"is_processing\":false}]"))
			}
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	ep := EngineEndpoint{Endpoint: srv.URL, Prefix: "/v1"}
	l := NewLines()
	assignments := []string{"bot:b1", "person:p1", ""}
	l.SetAssignedLines(func(e EngineEndpoint) ([]string, bool) {
		if CanonicalEndpoint(e) == CanonicalEndpoint(ep) {
			return assignments, true
		}
		return nil, false
	}, ModelLineRestarting)
	for _, c := range []struct {
		req  JobRequest
		want int
	}{
		{JobRequest{AgentID: "b1", RequestedBy: "p1"}, 0},
		{JobRequest{AgentID: "b2", RequestedBy: "p1"}, 1},
		{JobRequest{AgentID: "b2", RequestedBy: "p2"}, 2},
	} {
		got, release := l.Pick(ctx, ep, c.req)
		if got != c.want {
			t.Errorf("got line %d, want %d", got, c.want)
		}
		if _, ok := BeginModelLineRestart(ep); ok {
			t.Fatal("restart allowed during an active request")
		}
		release()
		release()
	}
	if idle, known := ModelServerIdle(ctx, ep); !idle || !known {
		t.Fatal("idle server not reported idle")
	}
	busy.Store(true)
	if idle, known := ModelServerIdle(ctx, ep); idle || !known {
		t.Fatal("one busy slot must prevent a restart")
	}
	end, ok := BeginModelLineRestart(ep)
	if !ok {
		t.Fatal("idle server could not restart")
	}
	done := make(chan int, 1)
	go func() {
		slot, release := l.Pick(ctx, ep, JobRequest{AgentID: "b1"})
		release()
		done <- slot
	}()
	select {
	case <-done:
		t.Fatal("request did not wait for restart")
	case <-time.After(80 * time.Millisecond):
	}
	end()
	select {
	case slot := <-done:
		if slot != 0 {
			t.Fatalf("after restart: %d", slot)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("request did not resume")
	}
	missing := httptest.NewServer(http.NotFoundHandler())
	defer missing.Close()
	if idle, known := ModelServerIdle(ctx, EngineEndpoint{Endpoint: missing.URL}); idle || known {
		t.Fatal("unknown status must not count as idle")
	}
}
