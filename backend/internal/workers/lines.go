package workers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/engines"
)

// A model server such as llama.cpp splits its memory into a fixed number of
// "lines" (the server calls them slots). Each line answers one request at a
// time, so a server started with one line makes every bot take turns, and a
// server started with two or more lets that many bots talk at the same moment.
//
// By default HandySwarm leaves line choice to the server (shared). A bot set to
// "own line" is given a reserved line number that only its requests use, and
// the remaining requests that HandySwarm sends are kept on the other lines, so
// a busy bot elsewhere cannot make the own-line bot wait. This only works when
// the server reports its line count; otherwise everything stays shared.

// LineProbeTTL is how long a server's line count is remembered.
const LineProbeTTL = 15 * time.Second

type probeEntry struct {
	total int
	at    time.Time
}

// Lines tracks the model server's line count and which lines this process has
// in use. It is safe for concurrent use.
type Lines struct {
	mu       sync.Mutex
	cache    map[string]probeEntry
	inflight map[string]map[int]int
	now      func() time.Time
	hooks    lineHooks
}

// NewLines returns an empty line tracker.
func NewLines() *Lines {
	return &Lines{cache: map[string]probeEntry{}, inflight: map[string]map[int]int{}, now: time.Now}
}

// LineBot is one own-line bot in a line plan.
type LineBot struct {
	BotID string `json:"bot_id"`
	Slot  int    `json:"line"`  // -1 when no line could be reserved
	State string `json:"state"` // "own" or "waiting"
}

// LineStatus describes the model server's lines and how bots use them.
type LineStatus struct {
	Supported   bool      `json:"supported"` // the server reported its line count
	TotalLines  int       `json:"total_lines"`
	OwnLineBots []LineBot `json:"own_line_bots"`
	SharedLines []int     `json:"shared_lines"`
	Note        string    `json:"note"`
}

// ProbeLines asks a llama.cpp-style server how many lines it has. It returns 0
// when the server does not report it.
func ProbeLines(ctx context.Context, ep EngineEndpoint) int {
	n, _ := ProbeProps(ctx, ep)
	return n
}

// ProbeProps reads the line count and the per-line context window (in tokens)
// from a llama.cpp-style server. Zero means the server did not say.
func ProbeProps(ctx context.Context, ep EngineEndpoint) (lines, ctxTokens int) {
	base := rootOf(ep.Endpoint, ep.Prefix)
	if base == "" || engines.ValidateLoopbackEndpoint(base) != nil {
		return 0, 0
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, base+"/props", nil)
	if err != nil {
		return 0, 0
	}
	if k := strings.TrimSpace(ep.APIKey); k != "" {
		req.Header.Set("Authorization", "Bearer "+k)
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		return 0, 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0
	}
	var p struct {
		TotalSlots int `json:"total_slots"`
		Default    struct {
			NCtx int `json:"n_ctx"`
		} `json:"default_generation_settings"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&p); err != nil {
		return 0, 0
	}
	if p.TotalSlots < 0 {
		p.TotalSlots = 0
	}
	return p.TotalSlots, p.Default.NCtx
}

// rootOf strips a trailing API prefix (for example /v1) from an endpoint.
func rootOf(endpoint, prefix string) string {
	b := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	p := strings.TrimRight(strings.TrimSpace(prefix), "/")
	if p == "" {
		p = engines.DefaultAPIPathPrefix
	}
	b = strings.TrimSuffix(b, p)
	return strings.TrimRight(b, "/")
}

func (l *Lines) total(ctx context.Context, ep EngineEndpoint) int {
	key := ep.Endpoint
	now := l.now()
	l.mu.Lock()
	if e, ok := l.cache[key]; ok && now.Sub(e.at) < LineProbeTTL {
		l.mu.Unlock()
		return e.total
	}
	l.mu.Unlock()
	n := ProbeLines(ctx, ep)
	l.mu.Lock()
	l.cache[key] = probeEntry{total: n, at: now}
	l.mu.Unlock()
	return n
}

// granted is how many own lines can really be reserved: at most one fewer than
// the server has, so at least one line stays for everything else.
func granted(total, ownBots int) int {
	if total < 2 || ownBots <= 0 {
		return 0
	}
	if ownBots > total-1 {
		return total - 1
	}
	return ownBots
}

// Pick chooses the line for one request. It returns -1 when the server should
// decide, and a release function to call when the request ends.
func (l *Lines) Pick(ctx context.Context, ep EngineEndpoint, req JobRequest) (int, func()) {
	noop := func() {}
	if l == nil || strings.TrimSpace(ep.Endpoint) == "" {
		return -1, noop
	}
	l.mu.Lock()
	tracked := l.hooks.assignment != nil
	l.mu.Unlock()
	if tracked {
		done, err := EnterModelLine(ctx, ep)
		if err != nil {
			return -1, noop
		}
		slot, release := l.pick(ctx, ep, req)
		return slot, func() {
			release()
			done()
		}
	}
	return l.pick(ctx, ep, req)
}

func (l *Lines) pick(ctx context.Context, ep EngineEndpoint, req JobRequest) (int, func()) {
	noop := func() {}
	l.mu.Lock()
	hooks := l.hooks
	l.mu.Unlock()
	if hooks.restarting != nil {
		for hooks.restarting(ep) {
			select {
			case <-ctx.Done():
				return -1, noop
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	if hooks.assignment != nil {
		if assignments, ok := hooks.assignment(ep); ok {
			custom := false
			for _, a := range assignments {
				custom = custom || a != ""
			}
			if !custom {
				return -1, noop
			}
			return l.pickAssigned(ctx, ep, req, assignments)
		}
	}
	if !req.OwnLine && req.LineBots == 0 {
		return -1, noop // nobody uses own lines: leave everything to the server
	}
	total := l.total(ctx, ep)
	g := granted(total, req.LineBots)
	if g == 0 {
		return -1, noop
	}
	slot := -1
	l.mu.Lock()
	defer l.mu.Unlock()
	m := l.inflight[ep.Endpoint]
	if m == nil {
		m = map[int]int{}
		l.inflight[ep.Endpoint] = m
	}
	if req.OwnLine && req.LineRank >= 0 && req.LineRank < g {
		slot = req.LineRank
	} else {
		// everything else shares the lines that nobody reserved: least busy first
		best := -1
		for s := g; s < total; s++ {
			if best < 0 || m[s] < m[best] {
				best = s
			}
		}
		slot = best
	}
	if slot < 0 {
		return -1, noop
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

// Status reports how the given own-line bots map onto the server's lines.
// ownBots must be the same ordered list the server uses for LineRank.
func (l *Lines) Status(ctx context.Context, ep EngineEndpoint, ownBots []string) LineStatus {
	st := LineStatus{OwnLineBots: []LineBot{}, SharedLines: []int{}}
	if l == nil || strings.TrimSpace(ep.Endpoint) == "" {
		st.Note = "No local model server is connected."
		return st
	}
	total := l.total(ctx, ep)
	st.TotalLines = total
	st.Supported = total > 0
	if !st.Supported {
		st.Note = "This model server does not say how many lines it has, so every bot shares it and takes turns."
		for _, id := range ownBots {
			st.OwnLineBots = append(st.OwnLineBots, LineBot{BotID: id, Slot: -1, State: "waiting"})
		}
		return st
	}
	ids := append([]string(nil), ownBots...)
	sort.Strings(ids)
	g := granted(total, len(ids))
	for i, id := range ids {
		b := LineBot{BotID: id, Slot: -1, State: "waiting"}
		if i < g {
			b.Slot, b.State = i, "own"
		}
		st.OwnLineBots = append(st.OwnLineBots, b)
	}
	for s := g; s < total; s++ {
		st.SharedLines = append(st.SharedLines, s)
	}
	switch {
	case total == 1:
		st.Note = "The model server has one line, so bots take turns. Start it with two or more lines to let bots run at the same time."
	case len(ids) > g:
		st.Note = "Not every own-line bot can have its own line: the server keeps one line for everyone else. Add more lines on the model server."
	case len(ids) == 0:
		st.Note = "No bot is set to its own line. Bots share the server's lines and the server decides who goes first."
	default:
		st.Note = "Each own-line bot has a reserved line. Other bots share the rest."
	}
	return st
}
