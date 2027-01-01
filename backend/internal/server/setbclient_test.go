package server

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeSetBNode serves /v1/setb/ and /v1/conv/ on a Unix socket in a temp dir, counting every request it sees.
type fakeSetBNode struct {
	mu       sync.Mutex
	h        func(r *http.Request) (int, string)
	requests []string
	bodies   []string
	srv      *http.Server
	ln       net.Listener
	path     string
}

func defaultSetBHandler(r *http.Request) (int, string) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/setb/workspaces":
		return 200, `{"workspaces":[{"id":"w-1","name":"House","kind":"workspace","archived":false}]}`
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/conv/"):
		return 200, `{"after":4,"messages":[{"id":"m-1","conversation_id":"c-1","author_id":"owner-1","content":"hello","created_at_ms":1765713600000}]}`
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/conv/"):
		return 200, `{"message":{"id":"m-2","conversation_id":"c-1","author_id":"owner-1","content":"hi","created_at_ms":1765713601000}}`
	}
	return 404, `{"error":"not_found"}`
}

func newFakeSetBNode(t *testing.T) *fakeSetBNode {
	t.Helper()
	dir, err := os.MkdirTemp("", "setb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	n := &fakeSetBNode{path: filepath.Join(dir, "node.sock"), h: defaultSetBHandler}
	ln, err := net.Listen("unix", n.path)
	if err != nil {
		t.Fatal(err)
	}
	n.ln = ln
	n.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, maxSetBBody+1))
		n.mu.Lock()
		n.requests = append(n.requests, r.Method+" "+r.URL.RequestURI())
		n.bodies = append(n.bodies, string(body))
		h := n.h
		n.mu.Unlock()
		code, out := h(r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(out))
	})}
	go func() { _ = n.srv.Serve(ln) }()
	t.Cleanup(func() { _ = n.srv.Close() })
	return n
}

func (n *fakeSetBNode) seen() ([]string, []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string{}, n.requests...), append([]string{}, n.bodies...)
}

func newSetBClient(t *testing.T, n *fakeSetBNode) *SetBClient {
	t.Helper()
	c, err := NewSetBClient(n.path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestG3GUISetB_WorkspaceListFromNode: the workspace list comes from the node over the socket, not from the GUI
// database, and one call makes exactly one request.
func TestG3GUISetB_WorkspaceListFromNode(t *testing.T) {
	n := newFakeSetBNode(t)
	c := newSetBClient(t, n)
	ws, err := c.Workspaces(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 1 || ws[0].ID != "w-1" || ws[0].Name != "House" || ws[0].Archived {
		t.Fatalf("workspaces %+v", ws)
	}
	reqs, _ := n.seen()
	if len(reqs) != 1 || reqs[0] != "GET /v1/setb/workspaces" {
		t.Fatalf("requests %v", reqs)
	}
}

// TestG3GUISetB_MessageSendGoesToConvLog: a send is a POST to the conversation log on the node, and a list is a GET
// of the same log after a sequence number.
func TestG3GUISetB_MessageSendGoesToConvLog(t *testing.T) {
	n := newFakeSetBNode(t)
	c := newSetBClient(t, n)
	m, err := c.SendMessage(context.Background(), "c-1", "hi")
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "m-2" || m.ConversationID != "c-1" || m.AuthorID != "owner-1" {
		t.Fatalf("message %+v", m)
	}
	got, err := c.Messages(context.Background(), "c-1", 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "m-1" {
		t.Fatalf("messages %+v", got)
	}
	reqs, bodies := n.seen()
	if len(reqs) != 2 || reqs[0] != "POST /v1/conv/c-1/messages" || reqs[1] != "GET /v1/conv/c-1/messages?after=4" {
		t.Fatalf("requests %v", reqs)
	}
	if !strings.Contains(bodies[0], `"content":"hi"`) {
		t.Fatalf("the send did not carry the content")
	}
	if bodies[1] != "" {
		t.Fatalf("a list sent a body")
	}
}

// TestG3GUISetB_SigningRequiredMapped: a 202 with a signing request id is the one documented wire change. It maps to
// ErrSigningRequired, carries the request id, and is never retried and never turned into a result.
func TestG3GUISetB_SigningRequiredMapped(t *testing.T) {
	n := newFakeSetBNode(t)
	n.h = func(r *http.Request) (int, string) {
		return 202, `{"signing_request_id":"sr-1","signing_host":"node-a.example"}`
	}
	c := newSetBClient(t, n)
	_, err := c.SendMessage(context.Background(), "c-1", "hi")
	var sr *SigningRequired
	if !errors.As(err, &sr) || !errors.Is(err, ErrSigningRequired) {
		t.Fatalf("send: %v", err)
	}
	if sr.RequestID != "sr-1" || sr.SigningHost != "node-a.example" {
		t.Fatalf("ticket %+v", sr)
	}
	if _, err := c.Messages(context.Background(), "c-1", 0); !errors.Is(err, ErrSigningRequired) {
		t.Fatalf("list: %v", err)
	}
	if _, err := c.Workspaces(context.Background()); !errors.Is(err, ErrSigningRequired) {
		t.Fatalf("workspaces: %v", err)
	}
	reqs, _ := n.seen()
	if len(reqs) != 3 {
		t.Fatalf("the client retried: %v", reqs)
	}
	t.Run("no request id", func(t *testing.T) {
		n2 := newFakeSetBNode(t)
		n2.h = func(*http.Request) (int, string) { return 202, `{"signing_host":"node-a.example"}` }
		if _, err := newSetBClient(t, n2).SendMessage(context.Background(), "c-1", "hi"); !errors.Is(err, ErrSetBUnavailable) {
			t.Fatalf("a 202 without a request id is not a signing answer: %v", err)
		}
	})
	t.Run("the error never quotes the body", func(t *testing.T) {
		if strings.Contains(err.Error(), "sr-1") {
			t.Fatal("the error carries the signing request id")
		}
	})
}

// TestG3GUISetB_NoLocalSetBWrites: the client writes nothing locally. It does not import the store and never calls a
// set B or message insert; the only place a new message exists is the node's conversation log.
func TestG3GUISetB_NoLocalSetBWrites(t *testing.T) {
	src, err := os.ReadFile("setbclient.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"skeinworks/shim/internal/store", "store.", "AddMessage", "AddChannel", "AddRole", "AddWorkspace",
		"AddMember", "PutSession", "db.", "t.db",
	} {
		if strings.Contains(string(src), bad) {
			t.Fatalf("setbclient.go contains %q", bad)
		}
	}
}

// setBCodeLines returns setbclient.go without its comment lines, so a word in prose can never trip a source check
// while real code always does.
func setBCodeLines(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("setbclient.go")
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, line := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.String()
}

// TestG3GUISetB_NoGoroutineSleepOrTimer: the client starts nothing, waits for nothing, reads no clock and logs
// nothing. The scan runs over the parsed syntax tree (a package qualifier, a goroutine statement, a bare call) and
// over the file's code lines, so prose in a comment is never a false positive and real code is always caught.
func TestG3GUISetB_NoGoroutineSleepOrTimer(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "setbclient.go", nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	blocked := map[string]bool{"time": true, "log": true}
	bareCalls := map[string]bool{"Sleep": true, "AfterFunc": true, "NewTimer": true, "NewTicker": true, "Tick": true}
	var bad []string
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		if blocked[p] {
			bad = append(bad, "imports "+p)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch n := n.(type) {
		case *ast.GoStmt:
			bad = append(bad, "a goroutine statement")
		case *ast.SelectorExpr:
			if id, ok := n.X.(*ast.Ident); ok && blocked[id.Name] {
				bad = append(bad, "the "+id.Name+" package")
			}
		case *ast.CallExpr:
			if id, ok := n.Fun.(*ast.Ident); ok && bareCalls[id.Name] {
				bad = append(bad, "a call to "+id.Name)
			}
		}
		return true
	})
	code := setBCodeLines(t)
	for _, bad2 := range []string{"time.", "log.", "time.Now", "Sleep(", "Ticker", "AfterFunc", "go func"} {
		if strings.Contains(code, bad2) {
			bad = append(bad, "the code line token "+bad2)
		}
	}
	if len(bad) != 0 {
		t.Fatalf("setbclient.go starts nothing and reads no clock, but contains: %s", strings.Join(bad, "; "))
	}
}

// TestG3GUISetB_BadAnswersGiveErrorAndNoResult: every answer the client does not understand is an error and never a
// result, and each call is one request.
func TestG3GUISetB_BadAnswersGiveErrorAndNoResult(t *testing.T) {
	cases := map[string]func(*http.Request) (int, string){
		"unknown workspace field": func(*http.Request) (int, string) {
			return 200, `{"workspaces":[{"id":"w-1","name":"House","secret":"x"}]}`
		},
		"workspace without id": func(*http.Request) (int, string) {
			return 200, `{"workspaces":[{"name":"House"}]}`
		},
		"message of another conversation": func(*http.Request) (int, string) {
			return 200, `{"after":4,"messages":[{"id":"m-1","conversation_id":"c-2","author_id":"owner-1","content":"hi","created_at_ms":1}]}`
		},
		"message without id": func(*http.Request) (int, string) {
			return 200, `{"after":4,"messages":[{"conversation_id":"c-1","content":"hi","created_at_ms":1}]}`
		},
		"answer older than asked": func(*http.Request) (int, string) {
			return 200, `{"after":1,"messages":[]}`
		},
		"no after": func(*http.Request) (int, string) {
			return 200, `{"messages":[]}`
		},
		"oversized": func(*http.Request) (int, string) {
			return 200, `{"workspaces":[{"id":"` + strings.Repeat("a", 8<<20) + `"}]}`
		},
		"malformed": func(*http.Request) (int, string) { return 200, `{"workspaces":[` },
		"trailing":  func(*http.Request) (int, string) { return 200, `{"workspaces":[]}{"workspaces":[]}` },
		"non-200":   func(*http.Request) (int, string) { return 500, `{"error":"boom"}` },
		"not found": func(*http.Request) (int, string) { return 404, `{"error":"not_found"}` },
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			n := newFakeSetBNode(t)
			n.h = h
			c := newSetBClient(t, n)
			if ws, err := c.Workspaces(context.Background()); err == nil || ws != nil {
				t.Fatalf("workspaces: %v %+v", err, ws)
			}
			if ms, err := c.Messages(context.Background(), "c-1", 4); err == nil || ms != nil {
				t.Fatalf("messages: %v %+v", err, ms)
			}
			if m, err := c.SendMessage(context.Background(), "c-1", "hi"); err == nil || m.ID != "" {
				t.Fatalf("send: %v %+v", err, m)
			}
			if reqs, _ := n.seen(); len(reqs) != 3 {
				t.Fatalf("requests %v", reqs)
			}
		})
	}
}

// TestG3GUISetB_NoConversationIsRefused: a call with no conversation never reaches the socket.
func TestG3GUISetB_NoConversationIsRefused(t *testing.T) {
	n := newFakeSetBNode(t)
	c := newSetBClient(t, n)
	for _, conv := range []string{"", "c/1", "c?1", "c#1"} {
		if _, err := c.Messages(context.Background(), conv, 0); !errors.Is(err, ErrSetBUnavailable) {
			t.Fatalf("messages %q: %v", conv, err)
		}
		if _, err := c.SendMessage(context.Background(), conv, "hi"); !errors.Is(err, ErrSetBUnavailable) {
			t.Fatalf("send %q: %v", conv, err)
		}
	}
	if reqs, _ := n.seen(); len(reqs) != 0 {
		t.Fatalf("requests %v", reqs)
	}
}

// TestG3GUISetB_ClosedSocket: a node that is not there is an unavailable answer, never a result and never a retry.
func TestG3GUISetB_ClosedSocket(t *testing.T) {
	n := newFakeSetBNode(t)
	c := newSetBClient(t, n)
	_ = n.srv.Close()
	if _, err := c.Workspaces(context.Background()); !errors.Is(err, ErrSetBUnavailable) {
		t.Fatalf("workspaces: %v", err)
	}
	if _, err := c.Messages(context.Background(), "c-1", 0); !errors.Is(err, ErrSetBUnavailable) {
		t.Fatalf("messages: %v", err)
	}
	if _, err := c.SendMessage(context.Background(), "c-1", "hi"); !errors.Is(err, ErrSetBUnavailable) {
		t.Fatalf("send: %v", err)
	}
}

// TestG3GUISetB_NoSocketPath: a client without a socket path is refused at construction.
func TestG3GUISetB_NoSocketPath(t *testing.T) {
	if _, err := NewSetBClient(""); err == nil {
		t.Fatal("no error")
	}
}
