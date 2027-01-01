package server

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
)

type supportTraceWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *supportTraceWriter) WriteHeader(code int) {
	if !w.wroteHeader && code >= 200 {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *supportTraceWriter) Write(p []byte) (int, error) {
	w.wroteHeader = true
	return w.ResponseWriter.Write(p)
}

func (w *supportTraceWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *supportTraceWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *supportTraceWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		w.status = http.StatusSwitchingProtocols
		return h.Hijack()
	}
	return nil, nil, errors.New("hijacking is not supported")
}

func (w *supportTraceWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

// diagnosticPath records the route, never query strings, message contents, or
// identifiers that may be secrets.
func diagnosticPath(r *http.Request) string {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) > 3 {
		parts = append(parts[:3], "…")
	}
	for i, p := range parts {
		if i >= 2 {
			parts[i] = "…"
			break
		}
		if len(p) > 40 {
			parts[i] = "…"
		}
	}
	return "/" + strings.Join(parts, "/")
}

func supportOwner(s *Server, me string) string {
	return fmt.Sprintf("%p/%s", s, me)
}
