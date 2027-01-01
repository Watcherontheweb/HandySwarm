package workers_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/workers"
	"skeinworks/shim/internal/workers/fakeskeind"
)

func req(id string, tools ...model.PlannedTool) workers.JobRequest {
	return workers.JobRequest{JobID: id, Kind: "mention", AgentID: "a-coder-1", AgentName: "Coder One", RequestedBy: "u-owner", RequesterName: "Owner",
		ChannelID: "c-1", Prompt: "fix the member list", Tools: tools}
}

var coderPlan = []model.PlannedTool{{Name: "read_file", Args: "x.ts", Need: perms.UseTools}, {Name: "run_tests", Args: "npm test", Need: perms.UseTools}}

// collect drains a stream (with a deadline) and returns its events.
func collect(t *testing.T, ch <-chan workers.Event, onEvent func(workers.Event)) []workers.Event {
	t.Helper()
	var out []workers.Event
	deadline := time.After(10 * time.Second)
	for {
		select {
		case e, ok := <-ch:
			if !ok {
				return out
			}
			out = append(out, e)
			if onEvent != nil {
				onEvent(e)
			}
		case <-deadline:
			t.Fatalf("stream did not end; got %d events", len(out))
		}
	}
}

func types(evs []workers.Event) string {
	var s []string
	for _, e := range evs {
		s = append(s, e.Type)
	}
	return strings.Join(s, ",")
}

func checkLifecycle(t *testing.T, evs []workers.Event) {
	t.Helper()
	ty := types(evs)
	if !strings.HasPrefix(ty, "started,tool_start,tool_end,tool_start,tool_end,chunk") || !strings.HasSuffix(ty, ",done") {
		t.Fatalf("lifecycle = %s", ty)
	}
	var text strings.Builder
	for _, e := range evs {
		text.WriteString(e.Text)
		if e.Type == workers.EvToolEnd && (e.Tool.Status != "ok" || e.Tool.Result == "") {
			t.Fatalf("tool end = %+v", e.Tool)
		}
	}
	if !strings.Contains(text.String(), "fix the member list") {
		t.Fatalf("reply = %q", text.String())
	}
	if last := evs[len(evs)-1]; last.Progress != 1 {
		t.Fatalf("final progress %v", last.Progress)
	}
}

func TestLocal_LifecycleAndCancel(t *testing.T) {
	l := workers.NewLocal(0.01)
	ch, err := l.Dispatch(context.Background(), req("j1", coderPlan...))
	if err != nil {
		t.Fatal(err)
	}
	checkLifecycle(t, collect(t, ch, nil))
	if h := l.Health(context.Background()); !h.OK || h.Queue != 0 {
		t.Fatalf("health %+v", h)
	}

	slow := workers.NewLocal(1) // run_tests takes ~5 s: cancel it mid-tool
	ch, _ = slow.Dispatch(context.Background(), req("j2", coderPlan...))
	if _, err := slow.Dispatch(context.Background(), req("j2")); err == nil {
		t.Fatal("same job dispatched twice")
	}
	evs := collect(t, ch, func(e workers.Event) {
		if e.Type == workers.EvToolStart && e.Tool.Name == "run_tests" {
			if err := slow.Cancel(context.Background(), "j2"); err != nil {
				t.Error(err)
			}
		}
	})
	if last := evs[len(evs)-1]; last.Type != workers.EvCanceled {
		t.Fatalf("after cancel: %s", types(evs))
	}
	if err := slow.Cancel(context.Background(), "j2"); err == nil {
		t.Fatal("cancel of a finished job succeeded")
	}
}

func TestPlan(t *testing.T) {
	hh := &model.User{ID: "a-homework", AccountType: model.Agent, Agent: &model.AgentInfo{Tools: []string{"search_web (gated)", "explain"}}}
	p := workers.Plan(hh, "Can you find volcano pictures for my report?")
	if len(p) != 1 || p[0].Name != "search_web" || workers.Need(p) != perms.WebAccess|perms.UseTools {
		t.Fatalf("web plan %+v", p)
	}
	if p := workers.Plan(hh, "How do volcanoes work?"); len(p) != 1 || p[0].Name != "explain" || workers.Need(p) != 0 {
		t.Fatalf("explain plan %+v", p)
	}
}

func TestParseSkeindURL(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:8090", "http://[::1]:8090/", "http://localhost:9000/prefix", "unix:///run/skeind/skeind.sock"} {
		if _, _, err := workers.ParseSkeindURL(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://192.0.2.7:8090", "http://198.51.100.4:80", "https://skeind.example:443", "http://example.com:80", "http://127.0.0.1",
		"http://user:pw@127.0.0.1:8090", "http://127.0.0.1:8090/?token=x", "unix://relative.sock", "unix:///", "ws://127.0.0.1:8090", "ftp://127.0.0.1:21", "http://0.0.0.0:8090"} {
		if _, _, err := workers.ParseSkeindURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := workers.NewSkeind("http://203.0.113.9:8090", "", workers.SkeindOptions{}); err == nil {
		t.Fatal("NewSkeind accepted a remote URL")
	}
}

// startTCP serves the fake on a loopback httptest server.
func startTCP(t *testing.T, f *fakeskeind.Server) string {
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	return ts.URL
}

// startUnix serves the fake on a Unix socket in a temp dir.
func startUnix(t *testing.T, f *fakeskeind.Server) string {
	sock := filepath.Join(t.TempDir(), "skeind.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return "unix://" + sock
}

func TestSkeind_StreamsCancelsAndAuthenticates(t *testing.T) {
	for name, start := range map[string]func(*testing.T, *fakeskeind.Server) string{"tcp": startTCP, "unix": startUnix} {
		t.Run(name, func(t *testing.T) {
			f := fakeskeind.New("s3cret-token", 0.01)
			u := start(t, f)
			k, err := workers.NewSkeind(u, "s3cret-token", workers.SkeindOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if h := k.Health(context.Background()); !h.OK || h.Workers != 3 || h.Adapter != "skeind" {
				t.Fatalf("health %+v", h)
			}
			ch, err := k.Dispatch(context.Background(), req("j1", coderPlan...))
			if err != nil {
				t.Fatal(err)
			}
			checkLifecycle(t, collect(t, ch, nil))
			if rs := f.Requests(); len(rs) != 1 || rs[0].JobID != "j1" || len(rs[0].Tools) != 2 {
				t.Fatalf("skeind saw %+v", rs)
			}
			for _, a := range f.Auths() {
				if a != "Bearer s3cret-token" {
					t.Fatalf("auth header %q", a)
				}
			}

			f.Local().SetDelay(1) // slow enough to cancel mid-run
			ch, _ = k.Dispatch(context.Background(), req("j2", coderPlan...))
			evs := collect(t, ch, func(e workers.Event) {
				if e.Type == workers.EvToolStart && e.Tool.Name == "run_tests" {
					if err := k.Cancel(context.Background(), "j2"); err != nil {
						t.Error(err)
					}
				}
			})
			if last := evs[len(evs)-1]; last.Type != workers.EvCanceled {
				t.Fatalf("after cancel: %s", types(evs))
			}
			if err := k.Cancel(context.Background(), "nope"); err == nil {
				t.Fatal("cancel of an unknown job succeeded")
			}

			bad, _ := workers.NewSkeind(u, "wrong", workers.SkeindOptions{})
			if _, err := bad.Dispatch(context.Background(), req("j3")); err == nil || !strings.Contains(err.Error(), "SKEIND_TOKEN") {
				t.Fatalf("wrong token: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "wrong") {
				t.Fatal("token leaked into an error")
			}
			if h := bad.Health(context.Background()); h.OK {
				t.Fatal("health OK with a wrong token")
			}
		})
	}
}

func TestSkeind_ErrorsAndTimeouts(t *testing.T) {
	f := fakeskeind.New("", 0.01)
	u := startTCP(t, f)

	f.SetFaults(fakeskeind.Faults{FailWith: http.StatusServiceUnavailable})
	k, _ := workers.NewSkeind(u, "", workers.SkeindOptions{})
	if _, err := k.Dispatch(context.Background(), req("e1")); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("503: %v", err)
	}
	f.SetFaults(fakeskeind.Faults{})

	f.SetFaults(fakeskeind.Faults{Stall: true}) // started, then silence → idle timeout fails the job
	k, _ = workers.NewSkeind(u, "", workers.SkeindOptions{IdleTimeout: 300 * time.Millisecond})
	ch, err := k.Dispatch(context.Background(), req("e2", coderPlan...))
	if err != nil {
		t.Fatal(err)
	}
	evs := collect(t, ch, nil)
	if last := evs[len(evs)-1]; last.Type != workers.EvFailed || !strings.Contains(last.Error, "timed out") {
		t.Fatalf("idle: %s %+v", types(evs), last)
	}
	f.SetFaults(fakeskeind.Faults{})

	f.SetFaults(fakeskeind.Faults{HeaderWait: 2 * time.Second}) // headers too slow → dispatch error
	k, _ = workers.NewSkeind(u, "", workers.SkeindOptions{HeaderTimeout: 200 * time.Millisecond})
	if _, err := k.Dispatch(context.Background(), req("e3")); err == nil {
		t.Fatal("header timeout not enforced")
	}
	f.SetFaults(fakeskeind.Faults{})

	// nothing listening
	dead, _ := workers.NewSkeind("http://127.0.0.1:1", "", workers.SkeindOptions{DialTimeout: 500 * time.Millisecond})
	if _, err := dead.Dispatch(context.Background(), req("e4")); err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("dead skeind: %v", err)
	}
	if h := dead.Health(context.Background()); h.OK {
		t.Fatal("dead skeind healthy")
	}

	// malformed stream and wrong content type
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("x") {
			return
		}
		if strings.HasSuffix(r.Header.Get("User-Agent"), "shim") && r.Header.Get("X-Plain") == "" {
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.Write([]byte("{\"type\":\"started\"}\nnot json\n"))
		}
	}))
	defer bad.Close()
	k, _ = workers.NewSkeind(bad.URL, "", workers.SkeindOptions{})
	ch, err = k.Dispatch(context.Background(), req("e5"))
	if err != nil {
		t.Fatal(err)
	}
	evs = collect(t, ch, nil)
	if last := evs[len(evs)-1]; last.Type != workers.EvFailed || !strings.Contains(last.Error, "malformed") {
		t.Fatalf("malformed: %s", types(evs))
	}

	// a stream that ends without a terminal event fails the job
	short := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Write([]byte("{\"type\":\"started\"}\n"))
	}))
	defer short.Close()
	k, _ = workers.NewSkeind(short.URL, "", workers.SkeindOptions{})
	ch, _ = k.Dispatch(context.Background(), req("e6"))
	evs = collect(t, ch, nil)
	if last := evs[len(evs)-1]; last.Type != workers.EvFailed || !strings.Contains(last.Error, "closed the stream") {
		t.Fatalf("short stream: %s %+v", types(evs), last)
	}

	// redirects are not followed (a redirect could point off-box)
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://203.0.113.9:8090/v1/jobs", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	k, _ = workers.NewSkeind(redir.URL, "", workers.SkeindOptions{})
	if _, err := k.Dispatch(context.Background(), req("e7")); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("redirect: %v", err)
	}
}
