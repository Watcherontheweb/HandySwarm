package modelname

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// ScrubBytes returns body with model file paths replaced by clean model names.
// A body that is not JSON is returned unchanged.
func ScrubBytes(body []byte) []byte {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return body
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return body
	}
	ScrubJSON(v)
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return body
	}
	return out.Bytes()
}

// Wrap cleans model names in every JSON response the handler writes, including
// responses sent to paired computers. Streams, downloads and upgraded
// connections pass through untouched.
func Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &scrubWriter{ResponseWriter: w}
		defer sw.finish()
		next.ServeHTTP(sw, r)
	})
}

type scrubWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	buffer      bool
	decided     bool
	buf         bytes.Buffer
}

func (s *scrubWriter) decide(status int) {
	s.decided = true
	ct := s.Header().Get("Content-Type")
	enc := s.Header().Get("Content-Encoding")
	s.buffer = status != http.StatusSwitchingProtocols && enc == "" && strings.HasPrefix(ct, "application/json")
}

func (s *scrubWriter) WriteHeader(status int) {
	if s.wroteHeader {
		return
	}
	s.wroteHeader = true
	s.status = status
	s.decide(status)
	if !s.buffer {
		s.ResponseWriter.WriteHeader(status)
	}
}

func (s *scrubWriter) Write(b []byte) (int, error) {
	if !s.wroteHeader {
		s.WriteHeader(http.StatusOK)
	}
	if s.buffer {
		return s.buf.Write(b)
	}
	return s.ResponseWriter.Write(b)
}

func (s *scrubWriter) finish() {
	if !s.buffer {
		return
	}
	s.buffer = false
	body := ScrubBytes(s.buf.Bytes())
	s.Header().Set("Content-Length", strconv.Itoa(len(body)))
	status := s.status
	if status == 0 {
		status = http.StatusOK
	}
	s.ResponseWriter.WriteHeader(status)
	_, _ = s.ResponseWriter.Write(body)
}

func (s *scrubWriter) Flush() {
	if !s.decided && !s.wroteHeader {
		s.WriteHeader(http.StatusOK)
	}
	if s.buffer {
		// A flushed JSON response is a stream; stop buffering so nothing is held back.
		s.buffer = false
		status := s.status
		if status == 0 {
			status = http.StatusOK
		}
		s.ResponseWriter.WriteHeader(status)
		_, _ = s.ResponseWriter.Write(s.buf.Bytes())
		s.buf.Reset()
	}
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *scrubWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := s.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (s *scrubWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
