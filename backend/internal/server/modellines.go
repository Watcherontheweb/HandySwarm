package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// ModelLinesChange is a person's change to one model server's lines.
type ModelLinesChange struct {
	ID         string `json:"id"`
	Action     string `json:"action"` // assign | split | cancel
	Line       int    `json:"line,omitempty"`
	Assignment string `json:"assignment,omitempty"`
	Lines      int    `json:"lines,omitempty"`
	Confirm    bool   `json:"confirm,omitempty"`
	Revision   int    `json:"revision,omitempty"`
}

type ModelLinesNode struct {
	List  func(ctx context.Context, remote bool) []workers.ModelLinesServer
	Split func(id string, c ModelLinesChange) error
}

type modelLineTarget struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Required int    `json:"required_context,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}

type modelLinesState struct {
	mu      sync.Mutex
	loaded  bool
	loadErr error
	data    map[string][]string
	node    *ModelLinesNode
}

var modelLinesStates sync.Map // *Server -> *modelLinesState

func (s *Server) modelLines() *modelLinesState {
	if v, ok := modelLinesStates.Load(s); ok {
		return v.(*modelLinesState)
	}
	v, _ := modelLinesStates.LoadOrStore(s, &modelLinesState{data: map[string][]string{}})
	return v.(*modelLinesState)
}

func (s *Server) modelLinesPath() string {
	if s.opt.BotProfilesPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(s.opt.BotProfilesPath), "model-lines.json")
}

func (s *Server) loadModelLinesLocked(m *modelLinesState) {
	if m.loaded {
		return
	}
	m.loaded = true
	if path := s.modelLinesPath(); path != "" {
		raw, err := os.ReadFile(path)
		if err == nil {
			if err = json.Unmarshal(raw, &m.data); err != nil {
				m.loadErr = errors.New("The saved line assignments could not be read.")
			}
		} else if !os.IsNotExist(err) {
			m.loadErr = errors.New("The saved line assignments could not be read.")
		}
	}
	if m.data == nil {
		m.data = map[string][]string{}
	}
}

func (s *Server) saveModelLinesLocked(m *modelLinesState, id string, lines []string) error {
	if m.loadErr != nil {
		return m.loadErr
	}
	next := make(map[string][]string, len(m.data)+1)
	for k, v := range m.data {
		next[k] = v
	}
	next[id] = append([]string{}, lines...)
	if path := s.modelLinesPath(); path != "" {
		raw, err := json.MarshalIndent(next, "", "  ")
		if err != nil {
			return err
		}
		if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		tmp, err := os.CreateTemp(filepath.Dir(path), ".model-lines-*")
		if err != nil {
			return err
		}
		name := tmp.Name()
		_, err = tmp.Write(append(raw, byte(10)))
		closeErr := tmp.Close()
		if err == nil {
			err = closeErr
		}
		if err == nil {
			err = os.Rename(name, path)
		}
		if err != nil {
			return err
		}
	}
	m.data = next
	return nil
}

func init() {
	prev := chatRoutes
	chatRoutes = func(s *Server) {
		if prev != nil {
			prev(s)
		}
		s.handle("GET /api/model-lines", s.api(s.getModelLines))
		s.handle("POST /api/model-lines", s.api(s.postModelLines))
	}
}

// AttachModelLines connects the app to this node's model servers.
func AttachModelLines(s *Server, node ModelLinesNode) {
	m := s.modelLines()
	m.mu.Lock()
	m.node = &node
	m.mu.Unlock()
}

func (s *Server) modelLinesNode() *ModelLinesNode {
	m := s.modelLines()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.node
}

func resizeLines(in []string, n int) []string {
	out := make([]string, max(n, 0))
	copy(out, in)
	return out
}

// ModelLineAssignment returns saved assignments and whether this server has its own.
func (s *Server) ModelLineAssignment(id string, count int) ([]string, bool) {
	m := s.modelLines()
	m.mu.Lock()
	s.loadModelLinesLocked(m)
	saved, ok := m.data[id]
	saved = append([]string(nil), saved...)
	loadErr := m.loadErr
	m.mu.Unlock()
	if ok {
		return resizeLines(saved, count), true
	}
	if loadErr != nil {
		return resizeLines(nil, count), true
	}
	return workers.AssignedLegacyLines(count, s.botProfiles.ownLineBots()), false
}

// TrimModelLines removes reservations for lines that no longer exist.
func (s *Server) TrimModelLines(id string, oldCount, newCount int) error {
	current, saved := s.ModelLineAssignment(id, max(oldCount, newCount))
	if newCount >= oldCount && !saved {
		return nil
	}
	m := s.modelLines()
	m.mu.Lock()
	defer m.mu.Unlock()
	if saved {
		current = append([]string(nil), m.data[id]...)
	}
	return s.saveModelLinesLocked(m, id, resizeLines(current, newCount))
}

// ModelLinesBusy is true while any app job is running, including the time
// between model calls, so an agent job is never interrupted by a line change.
func (s *Server) ModelLinesBusy() bool {
	s.jobsMu.Lock()
	defer s.jobsMu.Unlock()
	return len(s.live) > 0
}

func (s *Server) modelLineServers(ctx context.Context, remote bool) []workers.ModelLinesServer {
	var list []workers.ModelLinesServer
	if n := s.modelLinesNode(); n != nil {
		list = n.List(ctx, remote)
	} else if llm := s.localLLM(); llm != nil {
		ep := llm.Endpoint()
		if ep.Endpoint != "" {
			n, c := workers.ProbeProps(ctx, ep)
			list = append(list, workers.ModelLinesServer{ID: "current", Name: ep.ID, Main: true, Status: "running", Lines: n, ContextPerLine: c, TotalContext: n * c, Endpoint: ep.Endpoint, Assignments: []workers.ModelLine{}})
		}
	}
	if list == nil {
		list = []workers.ModelLinesServer{}
	}
	for i := range list {
		if list[i].Remote {
			continue
		}
		a, _ := s.ModelLineAssignment(list[i].ID, list[i].Lines)
		list[i].Assignments = make([]workers.ModelLine, len(a))
		for j, v := range a {
			list[i].Assignments[j] = workers.ModelLine{Assignment: v}
		}
	}
	return list
}

// LabeledModelLines adds local display names to the assignments.
func (s *Server) LabeledModelLines(list []workers.ModelLinesServer) []workers.ModelLinesServer {
	_ = s.view(func(db *store.DB) error {
		for i := range list {
			if list[i].Remote {
				continue
			}
			a, _ := s.ModelLineAssignment(list[i].ID, list[i].Lines)
			list[i].Assignments = make([]workers.ModelLine, len(a))
			for j, v := range a {
				_, id, _ := strings.Cut(v, ":")
				label := ""
				if u := db.User(id); u != nil {
					label = u.DisplayName
				}
				list[i].Assignments[j] = workers.ModelLine{Assignment: v, Label: label}
			}
		}
		return nil
	})
	return list
}

func (s *Server) modelLineTargets(me string) ([]modelLineTarget, bool) {
	out := []modelLineTarget{}
	admin := false
	flowAdult := s.ModelFlowAdult(me)
	_ = s.view(func(db *store.DB) error {
		u := db.User(me)
		if u == nil {
			return nil
		}
		admin = flowAdult || (u.AccountType == model.Human && !u.IsMinor && db.ServerOwner() == me)
		visible := map[string]bool{me: true}
		for _, g := range db.GuildsOf(me) {
			if w := db.World(g.ID); w != nil {
				for id := range w.Members {
					visible[id] = true
				}
			}
		}
		for id, other := range db.AllUsers() {
			if other == nil {
				continue
			}
			owned := other.OwnerID != nil && *other.OwnerID == me
			if !admin && !owned && !visible[id] {
				continue
			}
			name := other.DisplayName
			if name == "" {
				name = other.Username
			}
			if other.AccountType == model.Agent && other.Agent != nil {
				meta, _ := s.botProfiles.Get(id)
				if meta.Deleted || meta.Archived {
					continue
				}
				required := 0
				if other.Agent.ContextWindow > 0 && other.Agent.ContextWindow != legacyDefaultContextWindow {
					required = other.Agent.ContextWindow
				}
				if meta.AgentSoftware == workers.AgentOpenCode && required < 16384 {
					required = 16384
				}
				out = append(out, modelLineTarget{ID: "bot:" + id, Name: name, Kind: "bot", Required: required, Disabled: !ownLineAllowed(meta.AgentSoftware)})
			} else if other.AccountType == model.Human {
				out = append(out, modelLineTarget{ID: "person:" + id, Name: name, Kind: "person"})
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind == "bot"
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out, admin
}

func (s *Server) getModelLines(r *http.Request, me string) (any, error) {
	list := s.LabeledModelLines(s.modelLineServers(r.Context(), r.URL.Query().Get("local") != "1"))
	targets, admin := s.modelLineTargets(me)
	if !admin {
		allowed := map[string]string{}
		for _, t := range targets {
			allowed[t.ID] = t.Name
		}
		for i := range list {
			for j := range list[i].Assignments {
				a := &list[i].Assignments[j]
				if a.Assignment != "" {
					if _, ok := allowed[a.Assignment]; !ok {
						a.Assignment = "reserved"
						a.Label = ""
					}
				}
			}
		}
	}
	return map[string]any{"servers": list, "targets": targets, "can_manage": admin}, nil
}

func (s *Server) postModelLines(r *http.Request, me string) (any, error) {
	var c ModelLinesChange
	if err := decode(r, &c); err != nil {
		return nil, err
	}
	if n := s.modelLinesNode(); n != nil {
		_, sid, ok := s.sessionFrom(r)
		if !ok {
			return nil, fail(http.StatusUnauthorized, "Sign in first")
		}
		raw, _ := json.Marshal(c)
		nr, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "/api/node/v1/models/servers/lines", bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		nr.Header.Set("Content-Type", "application/json")
		// Use the node bridge's own checks for managing model servers.
		bridge := modelLinesBridge(s)
		if bridge == nil {
			return nil, fail(http.StatusForbidden, "Only an adult owner or co-owner can change model server lines.")
		}
		rec := httptest.NewRecorder()
		bridge(rec, nr, me, sid, "/v1/models/servers/lines")
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code < 200 || rec.Code >= 300 {
			msg := "Could not change the model server lines."
			for _, k := range []string{"message", "error"} {
				if v, ok := body[k].(string); ok && v != "" {
					msg = v
				}
			}
			status := rec.Code
			if status == http.StatusUnauthorized {
				status = http.StatusForbidden
			}
			return nil, fail(status, msg)
		}
		if body == nil {
			body = map[string]any{"ok": true}
		}
		return body, nil
	}
	_, admin := s.modelLineTargets(me)
	if !admin {
		return nil, fail(http.StatusForbidden, "Only an adult owner or co-owner can change model server lines.")
	}
	res, err := s.ApplyModelLinesChange(r.Context(), me, c)
	if err != nil {
		return nil, err
	}
	return res, nil
}

var modelLinesBridges sync.Map

func modelLinesBridge(s *Server) NodeBridgeHandler {
	if v, ok := modelLinesBridges.Load(s); ok {
		return v.(NodeBridgeHandler)
	}
	return nil
}

// AttachModelLinesBridge lets line changes use the same authorization as other model settings.
func AttachModelLinesBridge(s *Server, h NodeBridgeHandler) {
	modelLinesBridges.Store(s, h)
}

// ApplyModelLinesChange applies a change after the caller has checked permission.
func (s *Server) ApplyModelLinesChange(ctx context.Context, me string, c ModelLinesChange) (any, error) {
	var found *workers.ModelLinesServer
	list := s.modelLineServers(ctx, false)
	for i := range list {
		if list[i].ID == c.ID {
			found = &list[i]
			break
		}
	}
	if found == nil {
		return nil, fail(http.StatusNotFound, "The model server was not found on this computer.")
	}
	v := *found
	switch c.Action {
	case "assign":
		if v.Pending > 0 || v.Restarting {
			return nil, fail(http.StatusConflict, "Wait for the line change to finish or cancel it first.")
		}
		if c.Line < 0 || c.Line >= v.Lines {
			return nil, fail(http.StatusBadRequest, "Choose one of this server's lines.")
		}
		if c.Assignment != "" {
			targets, _ := s.modelLineTargets(me)
			valid := false
			for _, t := range targets {
				if t.ID == c.Assignment && !t.Disabled {
					valid = true
				}
			}
			if !valid {
				return nil, fail(http.StatusBadRequest, "Choose a bot or person that can use a reserved line.")
			}
		}
		current, _ := s.ModelLineAssignment(v.ID, v.Lines)
		m := s.modelLines()
		m.mu.Lock()
		defer m.mu.Unlock()
		if saved, ok := m.data[v.ID]; ok {
			current = resizeLines(saved, v.Lines)
		}
		current[c.Line] = c.Assignment
		if err := s.saveModelLinesLocked(m, v.ID, current); err != nil {
			return nil, fail(http.StatusInternalServerError, "Could not save the line assignment.")
		}
		return map[string]any{"ok": true}, nil
	case "split", "cancel":
		n := s.modelLinesNode()
		if !v.Managed || n == nil || n.Split == nil {
			return nil, fail(http.StatusConflict, "HandySwarm did not start this model server, so it cannot change its number of lines.")
		}
		if c.Action == "split" {
			if !c.Confirm {
				return nil, fail(http.StatusBadRequest, "Confirm the change to the number of lines.")
			}
			if c.Lines < 1 || c.Lines > workers.MaxModelLines(v.TotalContext) {
				return nil, fail(http.StatusBadRequest, "That number of lines does not fit in this model server's context.")
			}
		}
		if err := n.Split(v.ID, c); err != nil {
			return nil, fail(http.StatusConflict, err.Error())
		}
		return map[string]any{"ok": true}, nil
	default:
		return nil, fail(http.StatusBadRequest, "Choose a change to make.")
	}
}

// SavedModelLineAssignment returns the complete saved assignment list.
func (s *Server) SavedModelLineAssignment(id string) ([]string, bool) {
	m := s.modelLines()
	m.mu.Lock()
	defer m.mu.Unlock()
	s.loadModelLinesLocked(m)
	v, ok := m.data[id]
	return append([]string(nil), v...), ok
}

// ApplyNodeModelLinesChange is used by the authorized node model-settings route.
func (s *Server) ApplyNodeModelLinesChange(ctx context.Context, me string, c ModelLinesChange) (any, error) {
	return s.ApplyModelLinesChange(ctx, me, c)
}
