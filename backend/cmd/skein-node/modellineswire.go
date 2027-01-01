package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/server"
	"skeinworks/shim/internal/workers"
)

type pendingModelLines struct {
	original localModelProfile
	lines    int
	applying bool
	canceled bool
}

type modelLinesNode struct {
	p       *nodeProc
	srv     *server.Server
	llm     *workers.LLM
	mu      sync.Mutex
	pending map[string]*pendingModelLines
	errors  map[string]string

	// Tests replace these to simulate a running server without starting a process.
	mockRunning *atomic.Bool
	mockRestart func(context.Context, localModelProfile, localModelProfile) error

	peerMu sync.Mutex
	peerAt time.Time
	peers  []workers.ModelLinesServer
}

var modelLinesNodes sync.Map // *modelWiring -> *modelLinesNode

func wireModelLines(p *nodeProc, srv *server.Server, llm *workers.LLM) {
	if p.models == nil {
		return
	}
	n := &modelLinesNode{p: p, srv: srv, llm: llm, pending: map[string]*pendingModelLines{}, errors: map[string]string{}}
	modelLinesNodes.Store(p.models, n)
	llm.Lines().SetAssignedLines(n.assignments, workers.ModelLineRestarting)
	server.AttachModelLines(srv, server.ModelLinesNode{List: n.list, Split: n.split})
	server.AttachModelLinesBridge(srv, p.guiNodeBridge)
}

func lineEndpoint(p localModelProfile) workers.EngineEndpoint {
	return workers.EngineEndpoint{ID: p.ID, Endpoint: p.endpoint(), Prefix: "/v1"}
}

func (n *modelLinesNode) running(id string) bool {
	if n.mockRunning != nil {
		return n.mockRunning.Load()
	}
	return n.servers().active(id)
}

func (n *modelLinesNode) servers() *localModelServers {
	return n.p.models.flow().servers()
}

// assignments maps the endpoint a request uses to its saved per-server lines.
func (n *modelLinesNode) assignments(ep workers.EngineEndpoint) ([]string, bool) {
	key := workers.CanonicalEndpoint(ep)
	if key == "" {
		return nil, false
	}
	s := n.servers()
	s.mu.Lock()
	profiles := s.copiesLocked()
	s.mu.Unlock()
	for _, p := range profiles {
		if workers.CanonicalEndpoint(lineEndpoint(p)) == key {
			a, saved := n.srv.ModelLineAssignment("managed:"+p.ID, p.Settings.Parallel)
			return a, saved
		}
	}
	a, saved := n.srv.ModelLineAssignment("external:"+key, 0)
	if saved {
		// Read the full saved list; the count is not stored separately.
		a, saved = n.srv.SavedModelLineAssignment("external:" + key)
	}
	return a, saved
}

func (n *modelLinesNode) local(ctx context.Context) []workers.ModelLinesServer {
	type target struct {
		view workers.ModelLinesServer
		ep   workers.EngineEndpoint
	}
	m := n.p.models
	_, mainEP, _ := m.resolveEngine("")
	mainID, _, _ := m.resolveEngine("")
	mainKey := workers.CanonicalEndpoint(workers.EngineEndpoint{Endpoint: mainEP, Prefix: m.enginePrefix(mainID)})
	seen := map[string]bool{}
	var targets []target

	s := n.servers()
	for _, v := range s.view() {
		ep := lineEndpoint(v.localModelProfile)
		key := workers.CanonicalEndpoint(ep)
		seen[key] = true
		out := workers.ModelLinesServer{
			ID: "managed:" + v.ID, Name: v.Name, Managed: true, Status: v.Status,
			Main: key == mainKey, Revision: v.Revision, TotalContext: v.Settings.Context,
			Lines: v.Settings.Parallel, Endpoint: ep.Endpoint, Assignments: []workers.ModelLine{},
		}
		n.mu.Lock()
		if q := n.pending[v.ID]; q != nil {
			out.Pending = q.lines
			out.Restarting = q.applying
		}
		out.Error = n.errors[v.ID]
		n.mu.Unlock()
		targets = append(targets, target{out, ep})
	}
	_, list := m.engineStatuses()
	for _, e := range list {
		if m.enginePaid(e.ID) || strings.TrimSpace(e.Endpoint) == "" {
			continue
		}
		prefix := m.enginePrefix(e.ID)
		ep := workers.EngineEndpoint{ID: e.ID, Endpoint: e.Endpoint, Prefix: prefix, APIKey: m.engineAPIKey(e.ID)}
		key := workers.CanonicalEndpoint(ep)
		if key == "" || seen[key] || engines.ValidateLoopbackEndpoint(key) != nil {
			continue
		}
		seen[key] = true
		targets = append(targets, target{workers.ModelLinesServer{
			ID: "external:" + key, Name: e.Name, Main: key == mainKey, Status: "running",
			Endpoint: key, Assignments: []workers.ModelLine{},
		}, ep})
	}

	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	results := make([]*workers.ModelLinesServer, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t target) {
			defer wg.Done()
			v := t.view
			lines, per := 0, 0
			if !v.Managed || v.Status == "running" {
				lines, per = workers.ProbeProps(cctx, t.ep)
			}
			if lines > 0 {
				v.Lines = lines
				v.ContextPerLine = per
				if per > 0 {
					v.TotalContext = lines * per
				}
			} else if v.Managed {
				v.Configured = true
				if v.Lines > 0 {
					v.ContextPerLine = v.TotalContext / v.Lines
				}
			} else if !v.Main {
				return
			} else {
				v.Status = "unavailable"
			}
			if v.Managed {
				// Splits always use the total context the server was launched with.
				if p, ok := s.get(strings.TrimPrefix(v.ID, "managed:")); ok {
					v.TotalContext = p.Settings.Context
				}
			}
			results[i] = &v
		}(i, t)
	}
	wg.Wait()
	out := []workers.ModelLinesServer{}
	for _, r := range results {
		if r != nil {
			out = append(out, *r)
		}
	}
	return out
}

func (n *modelLinesNode) list(ctx context.Context, remote bool) []workers.ModelLinesServer {
	out := n.local(ctx)
	if remote {
		out = append(out, n.remote(ctx)...)
	}
	return out
}

func (n *modelLinesNode) remote(ctx context.Context) []workers.ModelLinesServer {
	lan := n.p.lanPeer
	if lan == nil {
		return nil
	}
	n.peerMu.Lock()
	if time.Since(n.peerAt) < 4*time.Second {
		cached := append([]workers.ModelLinesServer(nil), n.peers...)
		n.peerMu.Unlock()
		return cached
	}
	n.peerMu.Unlock()
	peers := lan.PairedPeers()
	results := make([][]workers.ModelLinesServer, len(peers))
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, peer := range peers {
		wg.Add(1)
		go func(i int, peer lanPeerRecord) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-cctx.Done():
				return
			}
			u := "http://" + strings.TrimPrefix(strings.TrimRight(peer.Addr, "/"), "http://") + "/lan/v1/status?lines=1"
			req, err := lan.newSignedRequest(cctx, http.MethodGet, u, nil)
			if err != nil {
				return
			}
			resp, err := lan.httpClient.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return
			}
			var st lanStatusPayload
			if json.NewDecoder(io.LimitReader(resp.Body, peerStatusMaxBody)).Decode(&st) != nil || !st.ModelsVisible || st.NodeID != peer.NodeID {
				return
			}
			for j, l := range st.ModelLines {
				if j >= 32 {
					break
				}
				if l.Lines < 0 || l.Lines > 256 || l.ContextPerLine < 0 {
					continue
				}
				v := workers.ModelLinesServer{
					ID: "peer:" + peer.NodeID + ":" + l.ID, Name: l.Name, Computer: peer.DisplayName,
					Remote: true, Status: l.Status, Lines: l.Lines, ContextPerLine: l.ContextPerLine,
					TotalContext: l.Lines * l.ContextPerLine, Configured: l.Configured,
					Assignments: make([]workers.ModelLine, l.Lines),
				}
				for k := range v.Assignments {
					if k < len(l.Reserved) && l.Reserved[k] {
						v.Assignments[k].Assignment = "reserved"
					}
				}
				results[i] = append(results[i], v)
			}
		}(i, peer)
	}
	wg.Wait()
	out := []workers.ModelLinesServer{}
	for _, r := range results {
		out = append(out, r...)
	}
	n.peerMu.Lock()
	n.peerAt, n.peers = time.Now(), out
	n.peerMu.Unlock()
	return append([]workers.ModelLinesServer(nil), out...)
}

// lanPeerModelLines is the read-only report sent to permitted paired computers.
type lanPeerModelLines struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Status         string `json:"status"`
	Lines          int    `json:"lines"`
	ContextPerLine int    `json:"context_per_line"`
	Configured     bool   `json:"configured,omitempty"`
	Reserved       []bool `json:"reserved,omitempty"`
}

func (p *nodeProc) peerModelLines(ctx context.Context) []lanPeerModelLines {
	if p == nil || p.models == nil {
		return nil
	}
	x, ok := modelLinesNodes.Load(p.models)
	if !ok {
		return nil
	}
	n := x.(*modelLinesNode)
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	out := []lanPeerModelLines{}
	for _, v := range n.local(cctx) {
		l := lanPeerModelLines{ID: fmt.Sprintf("%d", len(out)), Name: v.Name, Status: v.Status, Lines: v.Lines, ContextPerLine: v.ContextPerLine, Configured: v.Configured}
		a, _ := n.srv.ModelLineAssignment(v.ID, v.Lines)
		for _, assigned := range a {
			l.Reserved = append(l.Reserved, assigned != "")
		}
		out = append(out, l)
	}
	return out
}

func (s *localModelServers) serveModelLines(w http.ResponseWriter, r *http.Request, principal string, raw []byte) {
	var c server.ModelLinesChange
	if !decodeModelFlow(w, raw, &c) {
		return
	}
	x, ok := modelLinesNodes.Load(s.f.m)
	if !ok {
		modelFlowError(w, http.StatusServiceUnavailable, "Model server lines are not available here.")
		return
	}
	n := x.(*modelLinesNode)
	uid, via := guiBridgeUser(r)
	if !via {
		uid = principal
	}
	res, err := n.srv.ApplyNodeModelLinesChange(r.Context(), uid, c)
	if err != nil {
		modelFlowError(w, http.StatusConflict, err.Error())
		return
	}
	writeBenchJSON(w, http.StatusOK, res)
}

func (n *modelLinesNode) split(id string, c server.ModelLinesChange) error {
	pid, ok := strings.CutPrefix(id, "managed:")
	if !ok {
		return errors.New("HandySwarm did not start this model server, so it cannot change its number of lines.")
	}
	s := n.servers()
	if c.Action == "cancel" {
		n.mu.Lock()
		defer n.mu.Unlock()
		q := n.pending[pid]
		if q == nil {
			return nil
		}
		if q.applying {
			return errors.New("The model server is already restarting.")
		}
		q.canceled = true
		delete(n.pending, pid)
		return nil
	}
	p, ok := s.get(pid)
	if !ok {
		return errors.New("The model server profile was not found.")
	}
	if c.Revision != p.Revision {
		return errors.New("The model server setup changed. Refresh and try again.")
	}
	if c.Lines == p.Settings.Parallel {
		return errors.New("This number of lines is already in use.")
	}
	next := p.Settings
	next.Parallel = c.Lines
	if err := validateLocalSettings(next); err != nil {
		return err
	}
	if c.Lines < 1 || c.Lines > workers.MaxModelLines(p.Settings.Context) {
		return errors.New("That number of lines does not fit in this model server's context.")
	}
	s.mu.Lock()
	closed := s.closed
	rt := s.runtime[pid]
	starting := rt != nil && rt.starting
	s.mu.Unlock()
	if closed {
		return errors.New("HandySwarm is shutting down.")
	}
	if starting {
		return errors.New("The model server is starting. Try again when it is ready.")
	}
	q := &pendingModelLines{original: p, lines: c.Lines}
	n.mu.Lock()
	if n.pending[pid] != nil {
		n.mu.Unlock()
		return errors.New("Wait for the line change to finish or cancel it first.")
	}
	n.pending[pid] = q
	delete(n.errors, pid)
	n.mu.Unlock()

	wasRunning := n.running(pid)
	if done := n.tryApply(pid, q, wasRunning, false); done {
		n.mu.Lock()
		msg := n.errors[pid]
		n.mu.Unlock()
		if msg != "" {
			return errors.New(msg)
		}
		return nil
	}
	go func() {
		for {
			time.Sleep(time.Second)
			if n.tryApply(pid, q, wasRunning, true) {
				return
			}
		}
	}()
	return nil
}

func (n *modelLinesNode) finish(pid string, q *pendingModelLines, err error) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pending[pid] == q {
		delete(n.pending, pid)
	}
	if err != nil {
		n.errors[pid] = err.Error()
	}
	return true
}

// tryApply changes the split only when the server is idle. false means try again later.
func (n *modelLinesNode) tryApply(pid string, q *pendingModelLines, wasRunning, deferred bool) bool {
	s := n.servers()
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return n.finish(pid, q, nil)
	}
	if !s.op.TryLock() {
		return false
	}
	defer s.op.Unlock()

	n.mu.Lock()
	canceled := q.canceled || n.pending[pid] != q
	n.mu.Unlock()
	if canceled {
		return true
	}
	p, ok := s.get(pid)
	if !ok || p.Revision != q.original.Revision || n.running(pid) != wasRunning {
		return n.finish(pid, q, errors.New("The model server setup changed, so the line change was canceled."))
	}

	next := p
	prev := p.Settings
	next.Previous = &prev
	next.Settings.Parallel = q.lines
	next.Revision++

	ep := lineEndpoint(p)
	var endRestart func()
	if wasRunning {
		if n.srv.ModelLinesBusy() {
			return false
		}
		release, ok := workers.BeginModelLineRestart(ep)
		if !ok {
			return false
		}
		endRestart = release
		defer endRestart()
		idle, known := workers.ModelServerIdle(context.Background(), ep)
		if !idle || !known || n.srv.ModelLinesBusy() {
			return false
		}
	}

	n.mu.Lock()
	if q.canceled {
		n.mu.Unlock()
		return true
	}
	q.applying = true
	n.mu.Unlock()

	var err error
	if wasRunning {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		s.mu.Lock()
		rt := s.stateLocked(pid)
		rt.starting = true
		done := make(chan struct{})
		rt.done = done
		rt.cancel = cancel
		s.mu.Unlock()
		if n.mockRestart != nil {
			err = n.mockRestart(ctx, p, next)
		} else {
			err = s.changeSettings(ctx, p, next)
		}
		s.mu.Lock()
		rt.starting = false
		rt.cancel = nil
		close(done)
		s.mu.Unlock()
		cancel()
	} else {
		err = s.store(next)
		if err == nil {
			_ = s.register(next)
		}
	}
	if n.llm != nil {
		n.llm.Lines().Forget()
	}
	if err == nil {
		err = n.srv.TrimModelLines("managed:"+pid, p.Settings.Parallel, q.lines)
	}
	return n.finish(pid, q, err)
}
