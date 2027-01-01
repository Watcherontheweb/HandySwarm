//go:build linux

package dockproc

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/egressproxy"
)

func TestLookupBridge_ForcesTaskAndKeepsProxyForm(t *testing.T) {
	var gotTask, gotURI, gotMethod string
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTask = r.Header.Get(egressproxy.HeaderTask)
		gotURI = r.RequestURI
		gotMethod = r.Method
		fmt.Fprint(w, "looked up")
	}))
	defer px.Close()
	u, _ := url.Parse(px.URL)
	dir := t.TempDir()
	bh := &bridgeHost{dir: dir}
	if err := bh.addLookup("agent-7", func() string { return u.Host }); err != nil {
		t.Fatal(err)
	}
	defer bh.close()
	c, err := net.Dial("unix", dir+"/lookups.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "GET https://example.com/page HTTP/1.1\r\nHost: example.com\r\nX-Skein-Task: someone-else\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "looked up" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if gotTask != "agent-7" {
		t.Fatalf("task header = %q, want forced agent-7", gotTask)
	}
	if !strings.HasPrefix(gotURI, "https://example.com/page") || gotMethod != "GET" {
		t.Fatalf("proxy saw %s %s, want absolute https GET", gotMethod, gotURI)
	}
}

func TestLookupBridge_NoProxyRefuses(t *testing.T) {
	dir := t.TempDir()
	bh := &bridgeHost{dir: dir}
	if err := bh.addLookup("agent-8", func() string { return "" }); err != nil {
		t.Fatal(err)
	}
	defer bh.close()
	c, err := net.Dial("unix", dir+"/lookups.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
}

func TestBwrapArgv_LookupHelperOnlyWhenGranted(t *testing.T) {
	base := BwrapProfile{BwrapPath: "bwrap", WorkDir: "/w", BridgeDir: "/b", HelperPath: "/h", Argv: []string{"/bin/sleep", "1"}}
	off, err := BuildAgentBwrapArgv(base)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(off, " "), "lookup") {
		t.Fatalf("no grant must not mention lookups: %v", off)
	}
	base.Lookups = true
	on, _ := BuildAgentBwrapArgv(base)
	j := strings.Join(on, " ")
	if !strings.Contains(j, "--lookup-sock /bridge/lookups.sock --lookup-port 18433") {
		t.Fatalf("granted launch must open the lookup helper: %v", on)
	}
}
