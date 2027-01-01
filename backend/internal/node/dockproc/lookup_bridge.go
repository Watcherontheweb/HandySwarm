//go:build linux

package dockproc

import (
	"bufio"
	"os"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"skeinworks/shim/internal/node/egressproxy"
)

// addLookup creates socket 3 (lookups) in the instance bridge folder. Each
// request that arrives is forwarded to the node's egress proxy with the
// X-Skein-Task header forced to this instance's task id, so a sandboxed agent
// cannot borrow another task's grant. Every egress rule (GET only, https
// only, size caps, screening, unlisted-domain approval, logging) is applied
// by the proxy itself.
func (bh *bridgeHost) addLookup(taskID string, addr func() string) error {
	p := filepath.Join(bh.dir, "lookups.sock")
	ln, err := net.Listen("unix", p)
	if err != nil {
		return err
	}
	_ = os.Chmod(p, 0o600)
	bh.lns = append(bh.lns, ln)
	go serveLookupUnix(ln, taskID, addr)
	return nil
}

func serveLookupUnix(ln net.Listener, taskID string, addr func() string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go handleLookupConn(c, taskID, addr)
	}
}

func handleLookupConn(c net.Conn, taskID string, addr func() string) {
	defer c.Close()
	br := bufio.NewReader(c)
	for {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Minute))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		keep := forwardLookup(c, req, taskID, addr)
		if !keep {
			return
		}
	}
}

// forwardLookup sends one request to the egress proxy in proxy form (absolute
// URL) and copies the answer back. It reports whether the connection may be
// reused.
func forwardLookup(c net.Conn, req *http.Request, taskID string, addr func() string) bool {
	defer func() {
		if req.Body != nil {
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
		}
	}()
	writeErr := func(code int, msg string) bool {
		resp := &http.Response{StatusCode: code, ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Close: true}
		resp.Header.Set("Content-Type", "application/json")
		resp.Header.Set("Connection", "close")
		body := msg
		resp.Body = io.NopCloser(stringReader(body))
		resp.ContentLength = int64(len(body))
		_ = resp.Write(c)
		return false
	}
	if addr == nil || addr() == "" {
		return writeErr(http.StatusForbidden, "{\"error\":\"refused\"}")
	}
	up, err := net.DialTimeout("tcp", addr(), 5*time.Second)
	if err != nil {
		return writeErr(http.StatusBadGateway, "{\"error\":\"lookup proxy unavailable\"}")
	}
	defer up.Close()
	out := req.Clone(req.Context())
	out.Header = req.Header.Clone()
	out.Header.Set(egressproxy.HeaderTask, taskID)
	out.Header.Del("Proxy-Connection")
	out.Close = true
	_ = up.SetDeadline(time.Now().Add(2 * time.Minute))
	if err := out.WriteProxy(up); err != nil {
		return writeErr(http.StatusBadGateway, "{\"error\":\"lookup proxy unavailable\"}")
	}
	resp, err := http.ReadResponse(bufio.NewReader(up), out)
	if err != nil {
		return writeErr(http.StatusBadGateway, "{\"error\":\"lookup proxy unavailable\"}")
	}
	defer resp.Body.Close()
	clientClose := req.Close
	resp.Close = clientClose
	if clientClose {
		resp.Header.Set("Connection", "close")
	} else {
		resp.Header.Del("Connection")
	}
	if err := resp.Write(c); err != nil {
		return false
	}
	return !clientClose
}

type sr struct {
	s string
	i int
}

func stringReader(s string) *sr { return &sr{s: s} }

func (r *sr) Read(p []byte) (int, error) {
	if r.i >= len(r.s) {
		return 0, io.EOF
	}
	n := copy(p, r.s[r.i:])
	r.i += n
	return n, nil
}
