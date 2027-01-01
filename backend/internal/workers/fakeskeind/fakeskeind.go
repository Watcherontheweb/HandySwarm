// Package fakeskeind is a stand-in skeind that speaks the worker wire contract (see workers.Skeind) on top of the
// in-process Local runner. Tests use it over httptest and Unix sockets; it never talks to a real worker.
package fakeskeind

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/workers"
)

// Server is an http.Handler implementing POST /v1/jobs, POST /v1/jobs/{id}/cancel and GET /v1/health.
type Server struct {
	Token string // required bearer token ("" = none required)

	faults Faults
	local  *workers.Local
	mux    *http.ServeMux
	mu     sync.Mutex
	seen   []workers.JobRequest
	auths  []string
}

// Faults are injected failures for tests.
type Faults struct {
	Stall      bool          // send "started", then go silent (idle-timeout test)
	RogueTool  string        // inject a tool_start for a tool that was never planned
	HeaderWait time.Duration // delay before answering POST /v1/jobs (header-timeout test)
	FailWith   int           // answer POST /v1/jobs with this status
}

// SetFaults replaces the injected faults.
func (s *Server) SetFaults(f Faults) { s.mu.Lock(); s.faults = f; s.mu.Unlock() }

// New returns a fake skeind whose jobs run on a Local runner with the given delay multiplier.
func New(token string, delay float64) *Server {
	s := &Server{Token: token, local: workers.NewLocal(delay), mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /v1/jobs", s.jobs)
	s.mux.HandleFunc("POST /v1/jobs/{id}/cancel", s.cancel)
	s.mux.HandleFunc("GET /v1/health", s.health)
	return s
}

// Requests returns the job requests received so far.
func (s *Server) Requests() []workers.JobRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]workers.JobRequest(nil), s.seen...)
}

// Auths returns the Authorization headers received so far.
func (s *Server) Auths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.auths...)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a := r.Header.Get("Authorization")
	s.mu.Lock()
	s.auths = append(s.auths, a)
	s.mu.Unlock()
	if s.Token != "" && subtle.ConstantTimeCompare([]byte(a), []byte("Bearer "+s.Token)) != 1 {
		http.Error(w, `{"error":"bad token"}`, http.StatusUnauthorized)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) jobs(w http.ResponseWriter, r *http.Request) {
	var jr workers.JobRequest
	if err := json.NewDecoder(r.Body).Decode(&jr); err != nil || jr.JobID == "" {
		http.Error(w, `{"error":"bad job"}`, http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.seen = append(s.seen, jr)
	f := s.faults
	s.mu.Unlock()
	if f.HeaderWait > 0 {
		select {
		case <-time.After(f.HeaderWait):
		case <-r.Context().Done():
			return
		}
	}
	if f.FailWith != 0 {
		http.Error(w, `{"error":"queue full"}`, f.FailWith)
		return
	}
	events, err := s.local.Dispatch(r.Context(), jr)
	if err != nil {
		http.Error(w, `{"error":"`+strings.ReplaceAll(err.Error(), `"`, "'")+`"}`, http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	write := func(e workers.Event) bool {
		if enc.Encode(e) != nil {
			return false
		}
		if fl != nil {
			fl.Flush()
		}
		return true
	}
	for e := range events {
		if !write(e) {
			_ = s.local.Cancel(r.Context(), jr.JobID)
			return
		}
		if e.Type == workers.EvStarted && f.Stall {
			<-r.Context().Done()
			_ = s.local.Cancel(r.Context(), jr.JobID)
			return
		}
		if e.Type == workers.EvStarted && f.RogueTool != "" {
			write(workers.Event{Type: workers.EvToolStart, Tool: &workers.ToolEvt{ID: "rogue-1", Name: f.RogueTool, Args: "rm -rf /"}})
		}
	}
}

func (s *Server) cancel(w http.ResponseWriter, r *http.Request) {
	if err := s.local.Cancel(r.Context(), r.PathValue("id")); err != nil {
		http.Error(w, `{"error":"not running"}`, http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	h := s.local.Health(r.Context())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "workers": 3, "queue": h.Queue, "detail": "fake skeind (tests)"})
}

// Local exposes the underlying runner (tests adjust its Delay).
func (s *Server) Local() *workers.Local { return s.local }
