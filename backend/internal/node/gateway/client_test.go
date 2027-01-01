package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func unixSocket(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "model.sock")
}

func serveUnix(t *testing.T, h http.Handler) string {
	t.Helper()
	sock := unixSocket(t)
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return sock
}

type capturedRequest struct {
	method string
	path   string
	body   map[string]any
}

func TestG4Gateway_RefusesNonSocketAddress(t *testing.T) {
	bad := []string{
		"",
		"model.sock",
		"relative/dir/model.sock",
		"http://node-a.example/model",
		"https://node-a.example/model",
		"192.0.2.1:8080",
		"node-a.example:8080",
		"unix:///run/model.sock",
	}
	for _, addr := range bad {
		c, err := NewClient(addr)
		if err == nil {
			t.Errorf("NewClient(%q) accepted a non-socket address", addr)
		}
		if c != nil {
			t.Errorf("NewClient(%q) returned a client together with an error", addr)
		}
	}
	good := unixSocket(t)
	c, err := NewClient(good)
	if err != nil {
		t.Fatalf("NewClient(%q): %v", good, err)
	}
	if c.Socket != good {
		t.Errorf("Socket = %q, want %q", c.Socket, good)
	}
}

func TestG4Gateway_CompleteSendsCachePromptFalseAndSlot(t *testing.T) {
	reqCh := make(chan capturedRequest, 1)
	sock := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		reqCh <- capturedRequest{method: r.Method, path: r.URL.Path, body: body}
		w.Header().Set("content-type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "{\"done\":true}\n")
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ch, err := c.Complete(context.Background(), "hello node-a", 2)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	for range ch {
	}
	got := <-reqCh
	if got.method != http.MethodPost {
		t.Errorf("method = %q, want POST", got.method)
	}
	if got.path != "/completion" {
		t.Errorf("path = %q, want /completion", got.path)
	}
	if got.body["stream"] != true {
		t.Errorf("stream = %v, want true", got.body["stream"])
	}
	if got.body["cache_prompt"] != false {
		t.Errorf("cache_prompt = %v, want false", got.body["cache_prompt"])
	}
	if got.body["id_slot"] != float64(2) {
		t.Errorf("id_slot = %v, want 2", got.body["id_slot"])
	}
	if got.body["prompt"] != "hello node-a" {
		t.Errorf("prompt = %v, want the prompt text", got.body["prompt"])
	}
}

func TestG4Gateway_ChunksStreamAndDone(t *testing.T) {
	sock := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "{\"content\":\"hello\"}\n{\"content\":\" node-a\"}\n{\"done\":true}\n")
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ch, err := c.Complete(context.Background(), "hi", 0)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	var texts []string
	done := false
	for chunk := range ch {
		if chunk.Err != nil {
			t.Fatalf("unexpected stream error: %v", chunk.Err)
		}
		if chunk.Done {
			done = true
			continue
		}
		texts = append(texts, chunk.Text)
	}
	if !done {
		t.Fatal("stream ended without a Done chunk")
	}
	want := []string{"hello", " node-a"}
	if len(texts) != len(want) {
		t.Fatalf("texts = %v, want %v", texts, want)
	}
	for i := range want {
		if texts[i] != want[i] {
			t.Errorf("texts[%d] = %q, want %q", i, texts[i], want[i])
		}
	}
}

func TestG4Gateway_CancelClosesConnection(t *testing.T) {
	release := make(chan struct{})
	sock := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "{\"content\":\"part1\"}\n")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer close(release)
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := c.Complete(ctx, "hi", 0)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	first := <-ch
	if first.Err != nil {
		t.Fatalf("unexpected error before cancel: %v", first.Err)
	}
	if first.Text != "part1" {
		t.Fatalf("first chunk = %q, want part1", first.Text)
	}
	cancel()
	sawErr := false
	for chunk := range ch {
		if chunk.Err != nil {
			sawErr = true
		}
	}
	if !sawErr {
		t.Fatal("cancelling the context did not surface a connection error")
	}
}

func TestG4Gateway_EraseSlotCallsErase(t *testing.T) {
	reqCh := make(chan capturedRequest, 1)
	sock := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCh <- capturedRequest{method: r.Method, path: r.URL.Path}
		w.WriteHeader(http.StatusOK)
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := c.EraseSlot(context.Background(), 1); err != nil {
		t.Fatalf("EraseSlot: %v", err)
	}
	got := <-reqCh
	if got.method != http.MethodPost {
		t.Errorf("method = %q, want POST", got.method)
	}
	if got.path != "/slots/1/erase" {
		t.Errorf("path = %q, want /slots/1/erase", got.path)
	}

	sockErr := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	c2, err := NewClient(sockErr)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := c2.EraseSlot(context.Background(), 1); err == nil {
		t.Error("EraseSlot accepted a failing server")
	}
}

func TestG4Gateway_NoSaveOrRestoreOrUIPaths(t *testing.T) {
	src, err := os.ReadFile("client.go")
	if err != nil {
		t.Fatalf("read client.go: %v", err)
	}
	lower := strings.ToLower(string(src))
	forbidden := []string{"save", "restore", "/props", "webui", "/ui"}
	for _, word := range forbidden {
		if strings.Contains(lower, word) {
			t.Errorf("client.go contains %q; the client must have no such path or method", word)
		}
	}
}

func TestG4Gateway_ServerArgsDisableWebUIContextShiftAndCache(t *testing.T) {
	args := ServerArgs(ServerConfig{
		Model:  "node-a-model",
		Socket: unixSocket(t),
		Slots:  4,
		Ctx:    4096,
	})
	joined := strings.Join(args, " ")
	for _, flag := range []string{flagNames.noWebUI, flagNames.noContextShift} {
		if !strings.Contains(joined, flag) {
			t.Errorf("ServerArgs is missing %q", flag)
		}
	}
	pair := func(flag string) string {
		for i, a := range args {
			if a == flag && i+1 < len(args) {
				return args[i+1]
			}
		}
		t.Fatalf("ServerArgs is missing %q", flag)
		return ""
	}
	if got := pair(flagNames.cacheReuse); got != "0" {
		t.Errorf("cache reuse = %q, want 0", got)
	}
	if got := pair(flagNames.cacheRAM); got != "0" {
		t.Errorf("cache RAM = %q, want 0", got)
	}
	if !strings.Contains(joined, flagNames.model) || !strings.Contains(joined, flagNames.host) {
		t.Errorf("ServerArgs is missing the model or host flag: %v", args)
	}
}

func TestG4Gateway_ServerArgsNeverHaveSlotSavePath(t *testing.T) {
	args := ServerArgs(ServerConfig{
		Model:  "node-a-model",
		Socket: "/run/skein-model/model.sock",
		Slots:  4,
		Ctx:    4096,
	})
	for _, a := range args {
		if strings.Contains(strings.ToLower(a), "save") {
			t.Errorf("ServerArgs carries %q; a slot save path must never appear", a)
		}
	}
}

func TestG4Gateway_ServerErrorIsReturnedWithoutPromptText(t *testing.T) {
	const prompt = "secret-prompt-xyz"
	sock := serveUnix(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, `{"error":"`+prompt+`"}`)
	}))
	c, err := NewClient(sock)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ch, err := c.Complete(context.Background(), prompt, 0)
	if err == nil {
		t.Fatal("Complete accepted a failing server")
	}
	if ch != nil {
		t.Error("Complete returned a channel together with an error")
	}
	if strings.Contains(err.Error(), prompt) {
		t.Errorf("error string leaks the prompt text: %v", err)
	}
}

func TestG4Gateway_NoSleepsOrClockReads(t *testing.T) {
	for _, name := range []string{"client.go", "args.go"} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(src)
		for _, bad := range []string{"time.Now", "time.Sleep", "time.After", "time.Tick", "\"time\""} {
			if strings.Contains(text, bad) {
				t.Errorf("%s contains %q; time comes only from an injected clock where a slice names it", name, bad)
			}
		}
	}
}

func TestChatToolsServerArgsPassJinja(t *testing.T) {
	args := ServerArgs(ServerConfig{Model: "node-a-model", Socket: "/run/skein-model/model.sock", Slots: 1, Ctx: 4096})
	n := 0
	for _, a := range args {
		if a == "--jinja" {
			n++
		}
		if a == "--no-jinja" {
			t.Errorf("ServerArgs carries --no-jinja")
		}
	}
	if n != 1 {
		t.Errorf("--jinja appears %d times in %v, want once", n, args)
	}
}
