package workers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/engines"
)

// MaxModelLines is the most equal lines a managed model server can run.
func MaxModelLines(total int) int {
	n := total / 512
	if n < 1 {
		return 1
	}
	return min(n, 8)
}

// ModelLine is one equal share of a model server's context.
type ModelLine struct {
	Assignment string `json:"assignment"` // "", "bot:<id>" or "person:<id>"
	Label      string `json:"label,omitempty"`
}

// ModelLinesServer describes one model server and its lines.
type ModelLinesServer struct {
	ID             string      `json:"id"`
	Name           string      `json:"name"`
	Computer       string      `json:"computer,omitempty"`
	Remote         bool        `json:"remote,omitempty"`
	Main           bool        `json:"main,omitempty"`
	Managed        bool        `json:"managed"`
	Status         string      `json:"status"`
	Lines          int         `json:"lines"`
	ContextPerLine int         `json:"context_per_line"`
	TotalContext   int         `json:"total_context"`
	Configured     bool        `json:"configured,omitempty"` // saved settings rather than a live report
	Revision       int         `json:"revision"`
	Pending        int         `json:"pending_lines,omitempty"`
	Restarting     bool        `json:"restarting,omitempty"`
	Error          string      `json:"error,omitempty"`
	Assignments    []ModelLine `json:"assignments"`
	Endpoint       string      `json:"-"`
}

type lineHooks struct {
	assignment func(EngineEndpoint) ([]string, bool)
	restarting func(EngineEndpoint) bool
}

// SetAssignedLines connects per-server assignments and restart gating.
func (l *Lines) SetAssignedLines(assignment func(EngineEndpoint) ([]string, bool), restarting func(EngineEndpoint) bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.hooks = lineHooks{assignment: assignment, restarting: restarting}
	l.mu.Unlock()
}

// Forget drops cached line counts and context sizes after a model server restarts.
func (l *Lines) Forget() {
	if l != nil {
		l.mu.Lock()
		l.cache = map[string]probeEntry{}
		l.mu.Unlock()
	}
	ctxProbeMu.Lock()
	ctxProbeCache = map[string]ctxProbeEntry{}
	ctxProbeMu.Unlock()
}

// CanonicalEndpoint makes localhost and 127.0.0.1 the same server.
func CanonicalEndpoint(ep EngineEndpoint) string {
	base := rootOf(ep.Endpoint, ep.Prefix)
	if base == "" {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return base
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || host == "::1" {
		host = "127.0.0.1"
	}
	if p := u.Port(); p != "" {
		host += ":" + p
	}
	return u.Scheme + "://" + host + strings.TrimRight(u.Path, "/")
}

func (l *Lines) pickAssigned(ctx context.Context, ep EngineEndpoint, req JobRequest, assignments []string) (int, func()) {
	noop := func() {}
	total := l.total(ctx, ep)
	if total <= 0 {
		return -1, noop
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	m := l.inflight[ep.Endpoint]
	if m == nil {
		m = map[int]int{}
		l.inflight[ep.Endpoint] = m
	}
	at := func(i int) string {
		if i < len(assignments) {
			return assignments[i]
		}
		return ""
	}
	choose := func(want string) int {
		best := -1
		for i := 0; i < total; i++ {
			if at(i) == want && (best < 0 || m[i] < m[best]) {
				best = i
			}
		}
		return best
	}
	slot := -1
	if req.AgentID != "" {
		slot = choose("bot:" + req.AgentID)
	}
	if slot < 0 && req.RequestedBy != "" {
		slot = choose("person:" + req.RequestedBy)
	}
	if slot < 0 {
		slot = choose("")
	}
	if slot < 0 {
		// Every line is reserved. Others still get an answer on the least busy one.
		for i := 0; i < total; i++ {
			if slot < 0 || m[i] < m[slot] {
				slot = i
			}
		}
	}
	m[slot]++
	var once sync.Once
	return slot, func() {
		once.Do(func() {
			l.mu.Lock()
			if m[slot] > 0 {
				m[slot]--
			}
			l.mu.Unlock()
		})
	}
}

// ActiveFor counts requests HandySwarm is sending to this server.
func (l *Lines) ActiveFor(ep EngineEndpoint) int {
	if modelLinesActive(ep) {
		return 1
	}
	if l == nil {
		return 0
	}
	want := CanonicalEndpoint(ep)
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for key, slots := range l.inflight {
		if CanonicalEndpoint(EngineEndpoint{Endpoint: key, Prefix: "/v1"}) == want {
			for _, c := range slots {
				n += c
			}
		}
	}
	return n
}

// ModelServerIdle reports whether every slot is idle. known is false when the
// server does not say, in which case a restart must wait.
func ModelServerIdle(ctx context.Context, ep EngineEndpoint) (idle, known bool) {
	base := rootOf(ep.Endpoint, ep.Prefix)
	if base == "" || engines.ValidateLoopbackEndpoint(base) != nil {
		return false, false
	}
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, base+"/slots", nil)
	if err != nil {
		return false, false
	}
	if ep.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+ep.APIKey)
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	c := &http.Client{Timeout: 1500 * time.Millisecond, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, false
	}
	var slots []struct {
		IsProcessing *bool `json:"is_processing"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&slots) != nil || len(slots) == 0 {
		return false, false
	}
	for _, s := range slots {
		if s.IsProcessing == nil {
			return false, false
		}
		if *s.IsProcessing {
			return false, true
		}
	}
	return true, true
}

// AssignedLegacyLines converts the older per-bot "own line" setting to line assignments.
func AssignedLegacyLines(total int, ownBots []string) []string {
	out := make([]string, max(total, 0))
	ids := append([]string(nil), ownBots...)
	sort.Strings(ids)
	g := granted(total, len(ids))
	for i := 0; i < g; i++ {
		out[i] = "bot:" + ids[i]
	}
	return out
}
