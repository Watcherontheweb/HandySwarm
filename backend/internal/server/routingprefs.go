package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"skeinworks/shim/pkg/bugreport"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

var routingPrefsPath string
var routingPrefsMu sync.Mutex

func SetRoutingPrefsPath(path string) {
	routingPrefsMu.Lock()
	defer routingPrefsMu.Unlock()
	routingPrefsPath = path
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var p workers.RoutingPrefs
	if json.Unmarshal(b, &p) == nil {
		old := p.Version
		p = workers.MigrateRoutingPrefs(p)
		workers.SetRoutingPrefs(p)
		if old < 2 {
			_ = writeRoutingPrefs(p)
		}
	}
}

func writeRoutingPrefs(p workers.RoutingPrefs) error {
	if routingPrefsPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(routingPrefsPath), 0700); err != nil {
		return err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return os.WriteFile(routingPrefsPath, b, 0600)
}

func routingPrefsJSON(p workers.RoutingPrefs) map[string]any {
	p = workers.MigrateRoutingPrefs(p)
	tasks := p.Tasks
	if tasks == nil {
		tasks = map[string]string{}
	}
	quick, code, write := "", "", ""
	get := func(k string) string { return strings.TrimPrefix(tasks[k], "model:") }
	if strings.HasPrefix(tasks["chat"], "model:") {
		quick = get("chat")
	}
	if strings.HasPrefix(tasks["code"], "model:") {
		code = get("code")
	}
	if strings.HasPrefix(tasks["writing"], "model:") {
		write = get("writing")
	}
	saved := false
	if routingPrefsPath != "" {
		_, err := os.Stat(routingPrefsPath)
		saved = err == nil
	}
	return map[string]any{"default": defaultRoutingChoice(p), "mode": p.Mode, "tasks": tasks, "version": 2, "saved": saved, "quickChatModel": quick, "codingModel": code, "writingModel": write}
}

func (s *Server) getRoutingPrefs(r *http.Request, me string) (any, error) {
	routingPrefsMu.Lock()
	defer routingPrefsMu.Unlock()
	return routingPrefsJSON(workers.RoutingPrefsNow()), nil
}

func (s *Server) putRoutingPrefs(r *http.Request, me string) (any, error) {
	var body struct {
		Default        *string           `json:"default,omitempty"`
		Mode           string            `json:"mode"`
		QuickChatModel string            `json:"quickChatModel"`
		CodingModel    string            `json:"codingModel"`
		WritingModel   string            `json:"writingModel"`
		Tasks          map[string]string `json:"tasks"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	routingPrefsMu.Lock()
	defer routingPrefsMu.Unlock()
	var p workers.RoutingPrefs
	if body.Tasks != nil {
		switch body.Mode {
		case "", "auto":
			body.Mode = "auto"
		case "fast", "quality", "quiet":
		default:
			return nil, fail(http.StatusBadRequest, "Unknown routing choice")
		}
		p = workers.RoutingPrefs{Mode: body.Mode, Version: 2, Tasks: map[string]string{}}
		known := map[string]bool{}
		for _, k := range answerClasses() {
			known[k] = true
		}
		var admin, adult bool
		_ = s.view(func(db *store.DB) error { admin = isAppAdmin(db, me); adult = adultAnswerEditor(db, me); return nil })
		if !adult {
			return nil, fail(http.StatusForbidden, "Only adult members can change Task Routing")
		}
		previous := workers.MigrateRoutingPrefs(workers.RoutingPrefsNow())
		if body.Default != nil && *body.Default != "" {
			d := *body.Default
			if routingModeName(d) != "" {
				p.Mode = routingModeName(d)
			} else if validAnswerChoice(d) || (strings.HasPrefix(d, "model:") && len(d) > 6 && len(d) < 600) {
				prev := workers.RoutingPrefsNow()
				if externalAnswerChoice(d) && !admin && prev.Default != d {
					return nil, fail(http.StatusForbidden, "Only an administrator can choose a web bot or a custom agent")
				}
				p.Default = d
				p.Mode = "auto"
			} else {
				return nil, fail(http.StatusBadRequest, "Unknown routing choice")
			}
		}
		for k, v := range body.Tasks {
			if !known[k] || (!validAnswerChoice(v) && !(strings.HasPrefix(v, "model:") && len(v) > 6 && len(v) < 600)) {
				return nil, fail(http.StatusBadRequest, "Unknown routing choice")
			}
			if externalAnswerChoice(v) && !admin && previous.Tasks[k] != v {
				return nil, fail(http.StatusForbidden, "Only an administrator can choose a web bot or a custom agent")
			}
			if v != "" {
				p.Tasks[k] = v
			}
		}
	} else {
		p = workers.MigrateRoutingPrefs(workers.RoutingPrefs{Mode: body.Mode, QuickChatModel: body.QuickChatModel, CodingModel: body.CodingModel, WritingModel: body.WritingModel})
	}
	if err := writeRoutingPrefs(p); err != nil {
		return nil, fail(http.StatusInternalServerError, "Could not save Task Routing")
	}
	workers.SetRoutingPrefs(p)
	return routingPrefsJSON(p), nil
}

func routingModeName(v string) string {
	switch v {
	case "mode:auto":
		return "auto"
	case "mode:fast":
		return "fast"
	case "mode:quality":
		return "quality"
	case "mode:quiet":
		return "quiet"
	}
	return ""
}

func routingClass(req workers.JobRequest, original string) string {
	if req.IntakeClass == "" && imageRequestRe.MatchString(original) {
		return "image"
	}
	return answerClass(req.IntakeClass, original)
}

func localRoutingEndpoint(endpoint string) bool {
	e := strings.ToLower(endpoint)
	return strings.HasPrefix(e, "http://127.0.0.1:") || strings.HasPrefix(e, "http://localhost:") || strings.HasPrefix(e, "http://[::1]:")
}

// routingCandidate chooses a non-paid model for a routing preference.
func (s *Server) routingCandidate(req workers.JobRequest, choice string, opts *[]AnswerOption) (workers.JobRequest, bool) {
	if _, ok := s.botProfiles.Get(req.AgentID); !ok && req.SupportPrompt == "" {
		allowed := false
		_ = s.view(func(db *store.DB) error {
			u := db.User(req.AgentID)
			allowed = u != nil && u.AccountType == model.Agent
			return nil
		})
		if !allowed {
			return req, false
		}
	}
	ctx, cancel := routingContext(s)
	defer cancel()
	if *opts == nil {
		*opts = append([]AnswerOption{}, s.answerOptions(ctx)...)
	}
	candidates := append([]AnswerOption{}, (*opts)...)
	models := s.intakeModels(ctx)

	// Imported local servers can be registered through the custom-server API.
	for i := range candidates {
		o := &candidates[i]
		if o.Execution != nil && o.Execution.Model == "" {
			for _, m := range models {
				if m.Peer == "" && strings.TrimRight(m.Endpoint, "/") == strings.TrimRight(o.Execution.Endpoint.Endpoint, "/") {
					ex := *o.Execution
					ex.Model = m.Model
					ex.Label = m.Model
					o.Execution = &ex
					break
				}
			}
		}
	}
	if strings.HasPrefix(choice, "model:") {
		want := strings.TrimPrefix(choice, "model:")
		for _, o := range candidates {
			if o.Execution != nil && o.Execution.Model == want {
				return s.resolvedAnswer(req, o.ID, &candidates, false)
			}
		}
		for _, m := range models {
			if m.Peer == "" && m.Model == want {
				out := req
				out.Answer = &workers.AnswerExecution{Label: m.Model, Model: m.Model, Endpoint: workers.EngineEndpoint{ID: m.Model, Endpoint: m.Endpoint, Prefix: m.Prefix, APIKey: m.APIKey}}
				return out, true
			}
		}
		return req, false
	}
	mode := routingModeName(choice)
	type scored struct {
		o    AnswerOption
		size float64
	}
	var list []scored
	for _, o := range candidates {
		ex := o.Execution
		if ex == nil || o.Unavailable || o.Paid || ex.Model == "" {
			continue
		}
		local := o.Group == "local" || localRoutingEndpoint(ex.Endpoint.Endpoint)
		if !local && o.Group != "paired" {
			continue
		}
		size := frontmanModelSize(ex.Model)
		if size == 0 {
			size = frontmanModelSize(o.Label)
		}
		if size == 0 {
			size = 20
		}
		list = append(list, scored{o, size})
	}
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.o.Busy != b.o.Busy {
			return !a.o.Busy
		}
		switch mode {
		case "quality":
			return a.size > b.size
		case "quiet":
			al := a.o.Group == "local" || (a.o.Execution != nil && localRoutingEndpoint(a.o.Execution.Endpoint.Endpoint))
			bl := b.o.Group == "local" || (b.o.Execution != nil && localRoutingEndpoint(b.o.Execution.Endpoint.Endpoint))
			if al != bl {
				return al
			}
			return a.size < b.size
		default:
			return a.size < b.size
		}
	})
	for _, c := range list {
		if out, ok := s.resolvedAnswer(req, c.o.ID, &candidates, false); ok {
			return out, true
		}
	}
	return req, false
}

func defaultRoutingChoice(p workers.RoutingPrefs) string {
	if p.Default != "" {
		return p.Default
	}
	if p.Mode != "" && p.Mode != "auto" {
		return "mode:" + p.Mode
	}
	return "mode:auto"
}

func householdRoutingChoice(p workers.RoutingPrefs, class string) string {
	if v := p.Tasks[class]; v != "" {
		return v
	}
	d := defaultRoutingChoice(p)
	if d == "mode:auto" {
		return ""
	}
	return d
}

func (s *Server) routeHouseholdAnswer(req workers.JobRequest, original string) (routed workers.JobRequest, changed bool) {
	defer func() {
		if bugreport.RecordingEnabled() {
			model := routed.PinnedModel
			if routed.Answer != nil {
				model = routed.Answer.Model
			}
			bugreport.Debug("routing", "household choice: changed=%t category=%s model=%s mode=%s", changed, routingClass(req, original), model, workers.RoutingPrefsNow().Mode)
		}
	}()

	p := workers.RoutingPrefsNow()
	class := routingClass(req, original)
	choice := householdRoutingChoice(p, class)
	if choice == "" || choice == "mode:auto" {
		return req, false
	}
	var opts []AnswerOption
	var out workers.JobRequest
	var ok bool
	if routingModeName(choice) != "" || strings.HasPrefix(choice, "model:") {
		out, ok = s.routingCandidate(req, choice, &opts)
	} else {
		out, ok = s.resolvedAnswer(req, choice, &opts, true)
	}
	if ok && out.Answer != nil && out.Answer.Call == nil && out.Answer.Endpoint.Endpoint != "" {
		ex := *out.Answer
		ex.HouseholdRouting = true
		out.Answer = &ex
	}
	return out, ok
}

func routingContext(s *Server) (context.Context, context.CancelFunc) {
	return context.WithTimeout(s.ctx, 4*time.Second)
}

// frontmanRouted returns the task-specific routing choice for a quick turn.
func (s *Server) frontmanRouted(req workers.JobRequest) (workers.JobRequest, bool) {
	meta, _ := s.botProfiles.Get(req.AgentID)
	class := routingClass(req, req.Prompt)
	if c := meta.TaskAnswers[class]; c != "" {
		var opts []AnswerOption
		return s.resolvedAnswer(req, c, &opts, true)
	}
	if meta.AnswerWith != "" {
		return req, false
	}
	return s.routeHouseholdAnswer(req, req.Prompt)
}
