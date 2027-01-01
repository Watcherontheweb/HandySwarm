package server

import (
	"bytes"
	"os"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func ctMkdirAll(p string) error               { return os.MkdirAll(p, 0o700) }
func ctWriteFile(p, s string) error           { return os.WriteFile(p, []byte(s), 0o600) }
func ctStatFile(p string) (os.FileInfo, error) { return os.Stat(p) }

func httptestServer(t *testing.T, h http.Handler) string {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s.URL
}

func ioReadAll(r *http.Request) ([]byte, error) { return io.ReadAll(r.Body) }

func ioNopCloser(b []byte) io.ReadCloser { return io.NopCloser(bytes.NewReader(b)) }
