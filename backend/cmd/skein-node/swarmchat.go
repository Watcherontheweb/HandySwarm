package main

// Dedicated Swarm chat: no workspace or bot is created. In Auto mode the chosen
// Lead model checks capabilities and routes work through the task splitter; the
// user can also pick a specific swarm model, manage multiple conversations,
// attach files/images, link a chat to a workspace, or run a private chat that
// is never written to disk.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/frontman"
	"skeinworks/shim/internal/node/swarmdecomp"
	"skeinworks/shim/internal/server"
)

const (
	swarmChatPrefix         = swarmDecompPrefix + "/chat"
	swarmChatMaxBody        = 8 << 20 // 8 MiB for file/image attachments
	swarmChatMaxAttachments = 4
	swarmChatMaxTextBytes   = 128 << 10
	swarmChatMaxImageBytes  = 5 << 20
	swarmChatMaxConvs       = 100
)

type swarmChatAttachment struct {
	Name    string `json:"name"`
	Mime    string `json:"mime"`
	Size    int    `json:"size"`
	Kind    string `json:"kind"` // "image" or "text"
	Text    string `json:"text,omitempty"`
	DataURL string `json:"data_url,omitempty"`
}

type swarmChatTurn struct {
	ID          string                `json:"id"`
	Prompt      string                `json:"prompt"`
	Answer      string                `json:"answer,omitempty"`
	Thinking    string                `json:"thinking,omitempty"`
	Status      string                `json:"status"`
	Phase       string                `json:"phase,omitempty"`
	Error       string                `json:"error,omitempty"`
	Category    string                `json:"category,omitempty"`
	Needs       []string              `json:"needs,omitempty"`
	Capability  string                `json:"capability,omitempty"`
	JobID       string                `json:"job_id,omitempty"`
	Models      []string              `json:"models,omitempty"`
	Mode        string                `json:"mode,omitempty"`   // ""/"auto" or specific model id
	Effort      string                `json:"effort,omitempty"` // ""/"auto", "fast", "deep"
	Attachments []swarmChatAttachment `json:"attachments,omitempty"`
	Private     bool                  `json:"private,omitempty"`
	CreatedAt   string                `json:"created_at"`
}

type swarmChatConv struct {
	ID          string          `json:"id"`
	Title       string          `json:"title"`
	WorkspaceID string          `json:"workspace_id,omitempty"`
	CreatedAt   string          `json:"created_at"`
	UpdatedAt   string          `json:"updated_at"`
	Turns       []swarmChatTurn `json:"turns"`
}

type swarmChatConvSummary struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	WorkspaceID string `json:"workspace_id,omitempty"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
	TurnCount   int    `json:"turn_count"`
	Preview     string `json:"preview,omitempty"`
	SearchText  string `json:"search_text,omitempty"`
}

type swarmChatUserStore struct {
	Version       int             `json:"version"`
	ActiveID      string          `json:"active_id"`
	Conversations []swarmChatConv `json:"conversations"`
}

type swarmChatState struct {
	mu           sync.Mutex
	runner       *swarmdecomp.JobRunner
	stores       map[string]*swarmChatUserStore
	privateTurns map[string][]swarmChatTurn
	keys         map[string]string
	active       map[string]bool
}

var swarmChatStates sync.Map // *swarmWiring -> *swarmChatState

func (s *swarmWiring) chatState() *swarmChatState {
	v, _ := swarmChatStates.LoadOrStore(s, &swarmChatState{
		stores:       map[string]*swarmChatUserStore{},
		privateTurns: map[string][]swarmChatTurn{},
		keys:         map[string]string{},
		active:       map[string]bool{},
	})
	return v.(*swarmChatState)
}

func swarmChatHash(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:8])
}

func (s *swarmWiring) chatDir() string {
	if s.boardDir == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(s.boardDir), "swarm-chat")
}

func (s *swarmWiring) chatFile(user string) string {
	if d := s.chatDir(); d != "" {
		return filepath.Join(d, "chat-"+swarmChatHash(user)+".json")
	}
	return ""
}

func newSwarmConvID() string {
	return fmt.Sprintf("conv-%d", time.Now().UnixNano())
}

func autoTitleForPrompt(prompt string) string {
	s := strings.TrimSpace(prompt)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if s == "" {
		return "New chat"
	}
	r := []rune(s)
	if len(r) > 48 {
		return string(r[:48]) + "…"
	}
	return s
}

// Must hold st.mu.
func (s *swarmWiring) chatStore(st *swarmChatState, user string) *swarmChatUserStore {
	if us, ok := st.stores[user]; ok {
		return us
	}
	us := &swarmChatUserStore{Version: 2, Conversations: []swarmChatConv{}}
	if f := s.chatFile(user); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			trimmed := bytes.TrimSpace(b)
			if len(trimmed) > 0 && trimmed[0] == '[' {
				var legacy []swarmChatTurn
				if json.Unmarshal(trimmed, &legacy) == nil && len(legacy) > 0 {
					now := time.Now().UTC().Format(time.RFC3339)
					id := newSwarmConvID()
					us.ActiveID = id
					us.Conversations = []swarmChatConv{{
						ID:        id,
						Title:     autoTitleForPrompt(legacy[0].Prompt),
						CreatedAt: legacy[0].CreatedAt,
						UpdatedAt: now,
						Turns:     legacy,
					}}
				}
			} else if len(trimmed) > 0 {
				_ = json.Unmarshal(trimmed, us)
			}
		}
	}
	for ci := range us.Conversations {
		for ti := range us.Conversations[ci].Turns {
			if us.Conversations[ci].Turns[ti].Status == "working" {
				us.Conversations[ci].Turns[ti].Status = "failed"
				us.Conversations[ci].Turns[ti].Error = "The task was interrupted. Send it again to retry."
			}
		}
	}
	st.stores[user] = us
	return us
}

func (us *swarmChatUserStore) findConv(id string) *swarmChatConv {
	for i := range us.Conversations {
		if us.Conversations[i].ID == id {
			return &us.Conversations[i]
		}
	}
	return nil
}

func (us *swarmChatUserStore) summaries() []swarmChatConvSummary {
	out := make([]swarmChatConvSummary, 0, len(us.Conversations))
	for _, c := range us.Conversations {
		preview := ""
		var search strings.Builder
		search.WriteString(c.Title)
		for _, t := range c.Turns {
			if preview == "" && strings.TrimSpace(t.Prompt) != "" {
				preview = swarmClip(strings.TrimSpace(t.Prompt), 80)
			}
			if search.Len() < 1800 {
				search.WriteByte(' ')
				search.WriteString(swarmClip(t.Prompt, 300))
				if t.Answer != "" {
					search.WriteByte(' ')
					search.WriteString(swarmClip(t.Answer, 300))
				}
			}
		}
		out = append(out, swarmChatConvSummary{
			ID:          c.ID,
			Title:       c.Title,
			WorkspaceID: c.WorkspaceID,
			CreatedAt:   c.CreatedAt,
			UpdatedAt:   c.UpdatedAt,
			TurnCount:   len(c.Turns),
			Preview:     preview,
			SearchText:  strings.ToLower(search.String()),
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].UpdatedAt > out[j].UpdatedAt
	})
	return out
}

func sanitizeAttachmentsForDisk(atts []swarmChatAttachment) []swarmChatAttachment {
	if len(atts) == 0 {
		return nil
	}
	out := make([]swarmChatAttachment, len(atts))
	for i, a := range atts {
		cp := a
		if len(cp.Text) > 16384 {
			cp.Text = cp.Text[:16384] + "\n…(truncated)"
		}
		if len(cp.DataURL) > 256<<10 {
			cp.DataURL = ""
		}
		out[i] = cp
	}
	return out
}

// Must hold st.mu.
func (s *swarmWiring) saveChatStore(st *swarmChatState, user string) error {
	f := s.chatFile(user)
	if f == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return err
	}
	us := st.stores[user]
	disk := &swarmChatUserStore{
		Version:       2,
		ActiveID:      us.ActiveID,
		Conversations: make([]swarmChatConv, len(us.Conversations)),
	}
	for i, c := range us.Conversations {
		cp := c
		cp.Turns = make([]swarmChatTurn, len(c.Turns))
		for j, t := range c.Turns {
			tp := t
			tp.Attachments = sanitizeAttachmentsForDisk(t.Attachments)
			cp.Turns[j] = tp
		}
		disk.Conversations[i] = cp
	}
	b, err := json.Marshal(disk)
	if err != nil {
		return err
	}
	tmp := f + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f)
}

func (s *swarmWiring) updateChatTurn(user, convID string, isPrivate bool, id string, fn func(*swarmChatTurn)) {
	st := s.chatState()
	st.mu.Lock()
	defer st.mu.Unlock()
	if isPrivate {
		turns := st.privateTurns[user]
		for i := range turns {
			if turns[i].ID == id {
				fn(&turns[i])
			}
		}
		st.privateTurns[user] = turns
		return
	}
	us := s.chatStore(st, user)
	c := us.findConv(convID)
	if c == nil {
		return
	}
	for i := range c.Turns {
		if c.Turns[i].ID == id {
			fn(&c.Turns[i])
		}
	}
	c.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	_ = s.saveChatStore(st, user)
}

type swarmChatDispatcher struct {
	st     *swarmChatState
	http   swarmdecomp.UnitDispatcher
	remote swarmdecomp.UnitDispatcher
}

func (d *swarmChatDispatcher) Submit(ctx context.Context, req swarmdecomp.UnitDispatchRequest) (swarmdecomp.UnitDispatchResult, error) {
	if req.Worker.Endpoint != "" {
		return d.http.Submit(ctx, req)
	}
	return d.remote.Submit(ctx, req)
}

func (d *swarmChatDispatcher) Cancel(ctx context.Context, id string) error {
	_ = d.http.Cancel(ctx, id)
	return d.remote.Cancel(ctx, id)
}

// Must hold st.mu.
func (s *swarmWiring) chatRunner(st *swarmChatState) (*swarmdecomp.JobRunner, error) {
	if st.runner != nil {
		return st.runner, nil
	}
	httpDisp := swarmdecomp.NewHTTPUnitDispatcher(swarmdecomp.HTTPUnitDispatcherConfig{
		KeyResolver: func(id string) string {
			st.mu.Lock()
			defer st.mu.Unlock()
			return st.keys[id]
		},
	})
	disp := &swarmChatDispatcher{st: st, http: httpDisp, remote: &liveRemoteDispatcher{sw: s, fallback: httpDisp}}
	dir := ""
	if d := s.chatDir(); d != "" {
		dir = filepath.Join(d, "jobs")
	}
	r, err := swarmdecomp.NewJobRunner(swarmdecomp.JobRunnerConfig{
		StateDir:   dir,
		Planner:    swarmdecomp.NewDispatcherPlannerClient(disp, s.planner),
		Refiner:    s.refiner,
		Dispatcher: disp,
	})
	if err != nil {
		return nil, err
	}
	st.runner = r
	return r, nil
}

func (s *swarmWiring) chatFrontman() *frontman.Store {
	if s.proc != nil && s.proc.models != nil {
		return s.proc.models.frontmanStore
	}
	return nil
}

type swarmChatModel struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Machine string `json:"machine"`
	src     server.IntakeModel
}

func (s *swarmWiring) chatModels(ctx context.Context) []swarmChatModel {
	out := []swarmChatModel{}
	if s.proc == nil || s.proc.models == nil {
		return out
	}
	for _, m := range intakeModelsFor(s.proc)(ctx) {
		if strings.TrimSpace(m.Model) == "" {
			continue
		}
		id := m.ID
		if m.Endpoint != "" {
			id = swarmChatHash(m.Endpoint + "|" + m.Model)
		}
		out = append(out, swarmChatModel{ID: id, Model: m.Model, Machine: m.Machine, src: m})
	}
	// Do not offer configured engines that are not running.
	keep := make([]bool, len(out))
	var wg sync.WaitGroup
	for i, m := range out {
		if m.src.Endpoint == "" {
			keep[i] = m.src.Peer != ""
			continue
		}
		u, err := url.Parse(m.src.Endpoint)
		if err != nil || u.Host == "" {
			continue
		}
		host := u.Host
		if !strings.Contains(host, ":") {
			if u.Scheme == "https" {
				host += ":443"
			} else {
				host += ":80"
			}
		}
		wg.Add(1)
		go func(i int, host string) {
			defer wg.Done()
			d := net.Dialer{Timeout: 600 * time.Millisecond}
			c, err := d.DialContext(ctx, "tcp", host)
			if err == nil {
				_ = c.Close()
				keep[i] = true
			}
		}(i, host)
	}
	wg.Wait()
	available := []swarmChatModel{}
	for i, m := range out {
		if keep[i] {
			available = append(available, m)
		}
	}
	if cloud, ok := s.proc.models.retainedCloudModel(); ok {
		available = append(available, cloud)
	}
	return available
}

func pickSwarmChatModel(cfg frontman.Config, models []swarmChatModel, s *swarmWiring) (swarmChatModel, bool) {
	want := strings.TrimSpace(cfg.Frontman.Model)
	wantEngine := strings.TrimSpace(cfg.Frontman.EngineID)
	// A cloud model saved during setup is used only when it is explicitly
	// selected, never as a fallback for a local lead model.
	local := make([]swarmChatModel, 0, len(models))
	for _, m := range models {
		if m.ID == cloudSetupChatID {
			if wantEngine == cloudSetupEngine && m.Model == want {
				return m, true
			}
			continue
		}
		local = append(local, m)
	}
	if wantEngine == cloudSetupEngine {
		return swarmChatModel{}, false
	}
	models = local
	if want == "" && wantEngine == "" {
		return swarmChatModel{}, false
	}
	wantEndpoint := ""
	if wantEngine != "" && s.proc != nil && s.proc.models != nil && s.proc.models.engineStore != nil {
		wantEndpoint = strings.TrimRight(s.proc.models.engineStore.EffectiveEndpoint(wantEngine), "/")
	}
	for _, m := range models {
		if want != "" && !strings.EqualFold(m.Model, want) {
			continue
		}
		if wantEndpoint != "" && strings.TrimRight(m.src.Endpoint, "/") != wantEndpoint {
			continue
		}
		return m, true
	}
	if want != "" {
		for _, m := range models {
			if strings.EqualFold(m.Model, want) {
				return m, true
			}
		}
	}
	return swarmChatModel{}, false
}

func decodeLargeSwarmChatBody(r *http.Request) (*gate89Request, error) {
	principal, ok := guiBridgePrincipal(r)
	if !ok {
		return nil, refuse(http.StatusUnauthorized, "unauthorized")
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, swarmChatMaxBody+1))
	if err != nil || len(raw) > swarmChatMaxBody {
		return nil, refuse(http.StatusRequestEntityTooLarge, "body_too_large")
	}
	fields := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, refuse(http.StatusBadRequest, "bad_request")
		}
	}
	return &gate89Request{principal: principal, fields: fields}, nil
}

func validateSwarmAttachments(raw []swarmChatAttachment) ([]swarmChatAttachment, error) {
	if len(raw) > swarmChatMaxAttachments {
		return nil, fmt.Errorf("Attach up to %d files per message.", swarmChatMaxAttachments)
	}
	out := make([]swarmChatAttachment, 0, len(raw))
	for _, a := range raw {
		name := strings.TrimSpace(a.Name)
		if name == "" {
			name = "attachment"
		}
		kind := strings.ToLower(strings.TrimSpace(a.Kind))
		if kind == "" {
			if strings.HasPrefix(strings.ToLower(a.Mime), "image/") || a.DataURL != "" {
				kind = "image"
			} else {
				kind = "text"
			}
		}
		switch kind {
		case "image":
			if !strings.HasPrefix(a.DataURL, "data:image/") {
				return nil, fmt.Errorf("Invalid image attachment: %s", name)
			}
			if len(a.DataURL) > swarmChatMaxImageBytes {
				return nil, fmt.Errorf("Image %s is too large (max 3.5 MB).", name)
			}
			out = append(out, swarmChatAttachment{
				Name: name, Mime: a.Mime, Size: a.Size, Kind: "image", DataURL: a.DataURL,
			})
		case "text":
			if len(a.Text) > swarmChatMaxTextBytes {
				return nil, fmt.Errorf("File %s is too large (max 128 KB of text).", name)
			}
			out = append(out, swarmChatAttachment{
				Name: name, Mime: a.Mime, Size: a.Size, Kind: "text", Text: a.Text,
			})
		default:
			return nil, fmt.Errorf("Unsupported attachment type for %s.", name)
		}
	}
	return out, nil
}

func (s *swarmWiring) handleSwarmChat(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != swarmChatPrefix && !strings.HasPrefix(r.URL.Path, swarmChatPrefix+"/") {
		return false
	}
	var principal string
	var q *gate89Request
	if r.Method == http.MethodGet {
		principal, _ = guiBridgePrincipal(r)
	} else if r.Method == http.MethodPost {
		if _, ok := guiBridgePrincipal(r); !ok {
			writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return true
		}
		var err error
		if r.URL.Path == swarmChatPrefix+"/send" {
			q, err = decodeLargeSwarmChatBody(r)
		} else {
			q, err = s.authenticate(r)
		}
		if err != nil {
			writeSwarmErr(w, err)
			return true
		}
		principal = q.principal
	} else {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return true
	}
	if principal == "" {
		writeGate89(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return true
	}
	if s.proc == nil || s.proc.models == nil || !s.proc.models.isAdmin(principal) {
		writeGate89(w, http.StatusForbidden, map[string]string{"error": "not_admin", "detail": "Only an administrator can use this chat."})
		return true
	}
	user := principal
	if u, ok := guiBridgeUser(r); ok && u != "" {
		user = u
	}
	st := s.chatState()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == swarmChatPrefix:
		cfg := frontman.DefaultConfig()
		if fs := s.chatFrontman(); fs != nil {
			cfg = fs.Get()
		}
		models := []swarmChatModel{}
		if r.URL.Query().Get("history") != "1" {
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			models = s.chatModels(ctx)
			cancel()
		}
		configured := strings.TrimSpace(cfg.Frontman.Model) != "" || strings.TrimSpace(cfg.Frontman.EngineID) != ""
		wantPrivate := r.URL.Query().Get("private") == "1"
		wantConv := strings.TrimSpace(r.URL.Query().Get("conv"))

		st.mu.Lock()
		us := s.chatStore(st, user)
		var turns []swarmChatTurn
		activeID := us.ActiveID
		workspaceID := ""
		if wantPrivate {
			turns = append([]swarmChatTurn{}, st.privateTurns[user]...)
		} else {
			if wantConv != "" {
				if c := us.findConv(wantConv); c != nil {
					us.ActiveID = c.ID
					activeID = c.ID
					workspaceID = c.WorkspaceID
					turns = append([]swarmChatTurn{}, c.Turns...)
				} else {
					turns = []swarmChatTurn{}
				}
			} else if c := us.findConv(us.ActiveID); c != nil {
				workspaceID = c.WorkspaceID
				turns = append([]swarmChatTurn{}, c.Turns...)
			} else if len(us.Conversations) > 0 {
				us.ActiveID = us.Conversations[0].ID
				activeID = us.ActiveID
				workspaceID = us.Conversations[0].WorkspaceID
				turns = append([]swarmChatTurn{}, us.Conversations[0].Turns...)
			} else {
				activeID = ""
				turns = []swarmChatTurn{}
			}
		}
		convs := us.summaries()
		runner := st.runner
		busy := st.active[user]
		st.mu.Unlock()

		for i := range turns {
			if turns[i].Status == "working" && turns[i].JobID != "" && runner != nil {
				if job, err := runner.GetJob(turns[i].JobID); err == nil {
					turns[i].Phase = job.Phase
				}
			}
		}
		writeGate89(w, http.StatusOK, map[string]any{
			"configured":    configured,
			"model":         cfg.Frontman.Model,
			"models":        models,
			"conversations": convs,
			"active_id":     activeID,
			"workspace_id":  workspaceID,
			"turns":         turns,
			"busy":          busy,
		})

	case r.Method == http.MethodPost && r.URL.Path == swarmChatPrefix+"/conversations":
		title := strings.TrimSpace(q.str("title"))
		if title == "" {
			title = "New chat"
		}
		workspaceID := strings.TrimSpace(q.str("workspace_id"))
		now := time.Now().UTC().Format(time.RFC3339)
		conv := swarmChatConv{
			ID:          newSwarmConvID(),
			Title:       swarmClip(title, 80),
			WorkspaceID: workspaceID,
			CreatedAt:   now,
			UpdatedAt:   now,
			Turns:       []swarmChatTurn{},
		}
		st.mu.Lock()
		us := s.chatStore(st, user)
		us.Conversations = append([]swarmChatConv{conv}, us.Conversations...)
		if len(us.Conversations) > swarmChatMaxConvs {
			us.Conversations = us.Conversations[:swarmChatMaxConvs]
		}
		us.ActiveID = conv.ID
		if err := s.saveChatStore(st, user); err != nil {
			st.mu.Unlock()
			writeGate89(w, http.StatusInternalServerError, map[string]string{"error": "save_failed", "detail": err.Error()})
			return true
		}
		convs := us.summaries()
		st.mu.Unlock()
		writeGate89(w, http.StatusOK, map[string]any{
			"conversation":  conv,
			"conversations": convs,
			"active_id":     conv.ID,
		})

	case r.Method == http.MethodPost && r.URL.Path == swarmChatPrefix+"/conversations/rename":
		id := strings.TrimSpace(q.str("id"))
		title := strings.TrimSpace(q.str("title"))
		if id == "" || title == "" {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request", "detail": "Provide a chat name."})
			return true
		}
		st.mu.Lock()
		us := s.chatStore(st, user)
		c := us.findConv(id)
		if c == nil {
			st.mu.Unlock()
			writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found", "detail": "Chat not found."})
			return true
		}
		c.Title = swarmClip(title, 80)
		c.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		_ = s.saveChatStore(st, user)
		convs := us.summaries()
		st.mu.Unlock()
		writeGate89(w, http.StatusOK, map[string]any{"ok": true, "conversations": convs})

	case r.Method == http.MethodPost && r.URL.Path == swarmChatPrefix+"/conversations/delete":
		id := strings.TrimSpace(q.str("id"))
		st.mu.Lock()
		us := s.chatStore(st, user)
		next := make([]swarmChatConv, 0, len(us.Conversations))
		for _, c := range us.Conversations {
			if c.ID != id {
				next = append(next, c)
			}
		}
		us.Conversations = next
		if us.ActiveID == id {
			if len(us.Conversations) > 0 {
				us.ActiveID = us.Conversations[0].ID
			} else {
				us.ActiveID = ""
			}
		}
		_ = s.saveChatStore(st, user)
		activeID := us.ActiveID
		convs := us.summaries()
		st.mu.Unlock()
		writeGate89(w, http.StatusOK, map[string]any{"ok": true, "active_id": activeID, "conversations": convs})

	case r.Method == http.MethodPost && r.URL.Path == swarmChatPrefix+"/conversations/workspace":
		id := strings.TrimSpace(q.str("id"))
		wsID := strings.TrimSpace(q.str("workspace_id"))
		st.mu.Lock()
		us := s.chatStore(st, user)
		c := us.findConv(id)
		if c == nil {
			st.mu.Unlock()
			writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found", "detail": "Chat not found."})
			return true
		}
		c.WorkspaceID = wsID
		c.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		_ = s.saveChatStore(st, user)
		convs := us.summaries()
		st.mu.Unlock()
		writeGate89(w, http.StatusOK, map[string]any{"ok": true, "conversations": convs})

	case r.Method == http.MethodPost && r.URL.Path == swarmChatPrefix+"/private/clear":
		st.mu.Lock()
		delete(st.privateTurns, user)
		st.mu.Unlock()
		writeGate89(w, http.StatusOK, map[string]any{"ok": true})

	case r.Method == http.MethodPost && r.URL.Path == swarmChatPrefix+"/model":
		id := q.str("id")
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		for _, m := range s.chatModels(ctx) {
			if m.ID != id {
				continue
			}
			fs := s.chatFrontman()
			if fs == nil {
				writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "frontman_unavailable"})
				return true
			}
			engine := ""
			if es := s.proc.models.engineStore; es != nil && m.src.Endpoint != "" {
				for _, e := range es.Engines() {
					if strings.TrimRight(es.EffectiveEndpoint(e.ID), "/") == strings.TrimRight(m.src.Endpoint, "/") {
						engine = e.ID
						break
					}
				}
			}
			if m.ID == cloudSetupChatID {
				engine = cloudSetupEngine
			}
			modelName := m.Model
			if _, err := fs.Update(frontman.Patch{Frontman: &frontman.FrontmanBindingPatch{EngineID: &engine, Model: &modelName}}); err != nil {
				writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_config", "detail": err.Error()})
				return true
			}
			writeGate89(w, http.StatusOK, map[string]any{"saved": true, "model": modelName})
			return true
		}
		writeGate89(w, http.StatusBadRequest, map[string]string{"error": "unknown_model", "detail": "That model is not available now."})

	case r.Method == http.MethodPost && r.URL.Path == swarmChatPrefix+"/send":
		prompt := strings.TrimSpace(q.str("prompt"))
		var rawAtts []swarmChatAttachment
		if _, ok := q.fields["attachments"]; ok {
			if err := q.decode("attachments", &rawAtts); err != nil {
				writeSwarmErr(w, err)
				return true
			}
		}
		atts, err := validateSwarmAttachments(rawAtts)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_attachments", "detail": err.Error()})
			return true
		}
		if (prompt == "" && len(atts) == 0) || len(prompt) > 30000 {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_prompt", "detail": "Write a message of up to 30,000 characters."})
			return true
		}
		mode := strings.TrimSpace(q.str("model_id"))
		if mode == "" {
			mode = "auto"
		}
		effort := strings.ToLower(strings.TrimSpace(q.str("effort")))
		if effort != "fast" && effort != "deep" {
			effort = "auto"
		}
		var isPrivate bool
		if _, ok := q.fields["private"]; ok {
			_ = q.decode("private", &isPrivate)
		}
		convID := strings.TrimSpace(q.str("conv_id"))
		workspaceID := strings.TrimSpace(q.str("workspace_id"))
		replaceTurnID := strings.TrimSpace(q.str("replace_turn_id"))

		fs := s.chatFrontman()
		if fs == nil {
			writeGate89(w, http.StatusServiceUnavailable, map[string]string{"error": "frontman_unavailable"})
			return true
		}
		cfg := fs.Get()
		if mode == "auto" && strings.TrimSpace(cfg.Frontman.Model) == "" && strings.TrimSpace(cfg.Frontman.EngineID) == "" {
			writeGate89(w, http.StatusConflict, map[string]string{"error": "model_required", "detail": "Choose your lead model first."})
			return true
		}
		now := time.Now().UTC().Format(time.RFC3339)
		turn := swarmChatTurn{
			ID:          fmt.Sprintf("chat-%d", time.Now().UnixNano()),
			Prompt:      prompt,
			Status:      "working",
			Phase:       "checking",
			Mode:        mode,
			Effort:      effort,
			Attachments: atts,
			Private:     isPrivate,
			CreatedAt:   now,
		}

		st.mu.Lock()
		if st.active[user] {
			st.mu.Unlock()
			writeGate89(w, http.StatusConflict, map[string]string{"error": "busy", "detail": "Wait for the current task to finish, or stop it."})
			return true
		}
		var history []swarmChatTurn
		if isPrivate {
			turns := append([]swarmChatTurn{}, st.privateTurns[user]...)
			if replaceTurnID != "" {
				for i, t := range turns {
					if t.ID == replaceTurnID {
						turns = turns[:i]
						break
					}
				}
			}
			history = append([]swarmChatTurn{}, turns...)
			turns = append(turns, turn)
			if len(turns) > 200 {
				turns = append([]swarmChatTurn{}, turns[len(turns)-200:]...)
			}
			st.privateTurns[user] = turns
			convID = ""
		} else {
			us := s.chatStore(st, user)
			var conv *swarmChatConv
			if convID != "" {
				conv = us.findConv(convID)
			}
			if conv == nil && us.ActiveID != "" && convID == "" {
				conv = us.findConv(us.ActiveID)
			}
			if conv == nil {
				c := swarmChatConv{
					ID:          newSwarmConvID(),
					Title:       autoTitleForPrompt(prompt),
					WorkspaceID: workspaceID,
					CreatedAt:   now,
					UpdatedAt:   now,
					Turns:       []swarmChatTurn{},
				}
				us.Conversations = append([]swarmChatConv{c}, us.Conversations...)
				if len(us.Conversations) > swarmChatMaxConvs {
					us.Conversations = us.Conversations[:swarmChatMaxConvs]
				}
				conv = &us.Conversations[0]
			}
			us.ActiveID = conv.ID
			convID = conv.ID
			if workspaceID != "" && conv.WorkspaceID == "" {
				conv.WorkspaceID = workspaceID
			}
			turns := append([]swarmChatTurn{}, conv.Turns...)
			if replaceTurnID != "" {
				for i, t := range turns {
					if t.ID == replaceTurnID {
						turns = turns[:i]
						break
					}
				}
			}
			if len(turns) == 0 && (conv.Title == "" || conv.Title == "New chat") {
				conv.Title = autoTitleForPrompt(prompt)
			}
			history = append([]swarmChatTurn{}, turns...)
			turns = append(turns, turn)
			if len(turns) > 200 {
				turns = append([]swarmChatTurn{}, turns[len(turns)-200:]...)
			}
			prevTurns := conv.Turns
			conv.Turns = turns
			conv.UpdatedAt = now
			if err := s.saveChatStore(st, user); err != nil {
				conv.Turns = prevTurns
				st.mu.Unlock()
				writeGate89(w, http.StatusInternalServerError, map[string]string{"error": "save_failed", "detail": err.Error()})
				return true
			}
		}
		st.active[user] = true
		st.mu.Unlock()

		go func() {
			defer func() {
				st.mu.Lock()
				delete(st.active, user)
				delete(st.active, "cancel:"+turn.ID)
				st.mu.Unlock()
			}()
			s.runSwarmChat(user, convID, isPrivate, turn, cfg, history)
		}()
		writeGate89(w, http.StatusAccepted, map[string]any{"turn": turn, "conv_id": convID})

	case r.Method == http.MethodPost && r.URL.Path == swarmChatPrefix+"/cancel":
		id := q.str("id")
		st.mu.Lock()
		jobID := ""
		for _, t := range st.privateTurns[user] {
			if t.ID == id && t.Status == "working" {
				jobID = t.JobID
				st.active["cancel:"+id] = true
			}
		}
		us := s.chatStore(st, user)
		for _, c := range us.Conversations {
			for _, t := range c.Turns {
				if t.ID == id && t.Status == "working" {
					jobID = t.JobID
					st.active["cancel:"+id] = true
				}
			}
		}
		runner := st.runner
		st.mu.Unlock()
		if jobID != "" && runner != nil {
			_, _ = runner.CancelJob(r.Context(), jobID)
		}
		if jobID == "" {
			if c, ok := swarmChatCancels.Load(id); ok && s.swarmChatCanceled(id) {
				c.(context.CancelFunc)()
			}
		}
		writeGate89(w, http.StatusOK, map[string]any{"ok": true})

	default:
		writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	}
	return true
}

func (s *swarmWiring) swarmChatCanceled(id string) bool {
	st := s.chatState()
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.active["cancel:"+id]
}
