package server

// "Bring your AI setup with you": find the AI apps already on this computer
// and copy the chosen parts into HandySwarm. Detection is read-only and local
// (internal/setupclone). Nothing is scanned until the person asks for a scan.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/setupclone"
	"skeinworks/shim/internal/store"
)

type setupCloneScan struct {
	id      string
	owner   string
	created time.Time
	res     *setupclone.Result
}

type setupCloneImportRecord struct {
	ID        string    `json:"id"`
	Owner     string    `json:"owner"`
	CreatedAt time.Time `json:"created_at"`
	Undone    bool      `json:"undone"`

	BotIDs          []string           `json:"bot_ids,omitempty"`
	BotNames        []string           `json:"bot_names,omitempty"`
	WorkspaceID     string             `json:"workspace_id,omitempty"`
	WorkspaceReused bool               `json:"workspace_reused,omitempty"`
	EngineIDs       []string           `json:"engine_ids,omitempty"`
	EngineNames     []string           `json:"engine_names,omitempty"`
	AgentIDs        []string           `json:"agent_ids,omitempty"`
	AgentNames      []string           `json:"agent_names,omitempty"`
	MCPNames        []string           `json:"mcp_names,omitempty"`
	KeyNames        []string           `json:"key_names,omitempty"`
	RoutingBefore   *map[string]string `json:"routing_before,omitempty"`
	Summary         []string           `json:"summary,omitempty"`
}

type setupCloneState struct {
	mu      sync.Mutex
	scans   map[string]*setupCloneScan
	chatApp map[string]string // user -> app filter from a chat request
}

var setupCloneStates sync.Map // *Server -> *setupCloneState

func (s *Server) setupClone() *setupCloneState {
	v, _ := setupCloneStates.LoadOrStore(s, &setupCloneState{scans: map[string]*setupCloneScan{}, chatApp: map[string]string{}})
	return v.(*setupCloneState)
}

func init() {
	prev := chatRoutes
	chatRoutes = func(s *Server) {
		if prev != nil {
			prev(s)
		}
		s.handle("GET /api/setup-clone/status", s.api(s.getSetupCloneStatus))
		s.handle("POST /api/setup-clone/answer", s.api(s.postSetupCloneAnswer))
		s.handle("POST /api/setup-clone/scan", s.api(s.postSetupCloneScan))
		s.handle("POST /api/setup-clone/import", s.api(s.postSetupCloneImport))
		s.handle("POST /api/setup-clone/undo", s.api(s.postSetupCloneUndo))
		s.handle("GET /api/setup-clone/imports", s.api(s.getSetupCloneImports))
		s.handle("GET /api/setup-clone/tools", s.api(s.getSetupCloneTools))
		s.handle("POST /api/setup-clone/tools/enable", s.api(s.postSetupCloneToolEnable))
		s.handle("GET /api/setup-clone/pending-review", s.api(s.getSetupClonePendingReview))
	}
}

// setupCloneDir is <state>/gui/setup-clone, next to the bot profiles.
func (s *Server) setupCloneDir() string {
	if s.opt.BotProfilesPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(s.opt.BotProfilesPath), "setup-clone")
}

func (s *Server) setupCloneAdult(me string) error {
	var err error
	_ = s.view(func(db *store.DB) error {
		u := db.User(me)
		if u == nil || u.AccountType != model.Human || u.IsMinor {
			err = fail(http.StatusForbidden, "Only an adult owner or co-owner can bring in an AI setup.")
		}
		return nil
	})
	return err
}

// ---------- first-run answer (per computer) ----------

type setupCloneAnswer struct {
	Answer   string    `json:"answer"` // "", "no", "skip", "cloned"
	Answered time.Time `json:"answered_at,omitempty"`
}

func (s *Server) readSetupCloneAnswer() setupCloneAnswer {
	var a setupCloneAnswer
	if d := s.setupCloneDir(); d != "" {
		if b, err := os.ReadFile(filepath.Join(d, "first-run.json")); err == nil {
			_ = json.Unmarshal(b, &a)
		}
	}
	return a
}

func (s *Server) getSetupCloneStatus(r *http.Request, me string) (any, error) {
	a := s.readSetupCloneAnswer()
	return map[string]any{"answered": a.Answer != "", "answer": a.Answer}, nil
}

func (s *Server) postSetupCloneAnswer(r *http.Request, me string) (any, error) {
	if err := s.setupCloneAdult(me); err != nil {
		return nil, err
	}
	var body struct {
		Answer string `json:"answer"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	switch body.Answer {
	case "no", "skip", "cloned":
	default:
		return nil, fail(http.StatusBadRequest, "Unknown answer")
	}
	d := s.setupCloneDir()
	if d == "" {
		return nil, fail(http.StatusServiceUnavailable, "Setup storage isn't available here.")
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return nil, fail(http.StatusInternalServerError, "Could not save the answer.")
	}
	b, _ := json.Marshal(setupCloneAnswer{Answer: body.Answer, Answered: time.Now()})
	if err := os.WriteFile(filepath.Join(d, "first-run.json"), b, 0o600); err != nil {
		return nil, fail(http.StatusInternalServerError, "Could not save the answer.")
	}
	return s.getSetupCloneStatus(r, me)
}

// ---------- scan ----------

func (s *Server) postSetupCloneScan(r *http.Request, me string) (any, error) {
	if err := s.setupCloneAdult(me); err != nil {
		return nil, err
	}
	var body struct {
		Consent bool   `json:"consent"`
		App     string `json:"app"`
	}
	if r.ContentLength != 0 {
		if err := decode(r, &body); err != nil {
			return nil, err
		}
	}
	if !body.Consent {
		return nil, fail(http.StatusBadRequest, "HandySwarm only looks through this computer after you choose to scan.")
	}
	res := setupclone.Scan(setupclone.DefaultRoots())
	st := s.setupClone()
	st.mu.Lock()
	id := "scan-" + randID()
	st.scans[id] = &setupCloneScan{id: id, owner: me, created: time.Now(), res: res}
	for k, sc := range st.scans {
		if time.Since(sc.created) > time.Hour {
			delete(st.scans, k)
		}
	}
	st.mu.Unlock()
	return setupCloneScanView(id, res, body.App), nil
}

func randID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func setupCloneScanView(id string, res *setupclone.Result, app string) map[string]any {
	apps := []setupclone.AppGroup{}
	files := map[string]bool{}
	count := 0
	for _, g := range res.Apps {
		if app != "" && !strings.EqualFold(g.App, app) {
			continue
		}
		apps = append(apps, g)
		for _, it := range g.Items {
			count++
			for _, f := range it.Files {
				files[f] = true
			}
		}
	}
	fl := []string{}
	for f := range files {
		fl = append(fl, f)
	}
	sort.Strings(fl)
	return map[string]any{"scan_id": id, "apps": apps, "files_read": fl, "count": count, "notes": res.Notes, "filter_app": app}
}

func (s *Server) setupCloneScanFor(me, id string) *setupCloneScan {
	st := s.setupClone()
	st.mu.Lock()
	defer st.mu.Unlock()
	sc := st.scans[id]
	if sc == nil || sc.owner != me {
		return nil
	}
	return sc
}

// ---------- encrypted key store ----------

func (s *Server) setupCloneSeal(values map[string]string) error {
	d := s.setupCloneDir()
	if d == "" {
		return fmt.Errorf("no dir")
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	keyPath := filepath.Join(d, "keys.key")
	key, err := os.ReadFile(keyPath)
	if err != nil || len(key) != 32 {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		if err := os.WriteFile(keyPath, key, 0o600); err != nil {
			return err
		}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	plain, _ := json.Marshal(values)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	sealed := gcm.Seal(nonce, nonce, plain, []byte("handyswarm-setup-clone-keys"))
	return os.WriteFile(filepath.Join(d, "keys.enc"), sealed, 0o600)
}

func (s *Server) setupCloneOpen() map[string]string {
	out := map[string]string{}
	d := s.setupCloneDir()
	if d == "" {
		return out
	}
	key, err1 := os.ReadFile(filepath.Join(d, "keys.key"))
	sealed, err2 := os.ReadFile(filepath.Join(d, "keys.enc"))
	if err1 != nil || err2 != nil || len(key) != 32 {
		return out
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return out
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(sealed) < gcm.NonceSize() {
		return out
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], []byte("handyswarm-setup-clone-keys"))
	if err != nil {
		return out
	}
	_ = json.Unmarshal(plain, &out)
	return out
}

// ---------- imported tools ----------

type setupCloneTool struct {
	setupclone.MCPServer
	ImportID string `json:"import_id"`
}

func (s *Server) readSetupCloneTools() []setupCloneTool {
	out := []setupCloneTool{}
	if d := s.setupCloneDir(); d != "" {
		if b, err := os.ReadFile(filepath.Join(d, "tools.json")); err == nil {
			_ = json.Unmarshal(b, &out)
		}
	}
	return out
}

func (s *Server) writeSetupCloneTools(t []setupCloneTool) error {
	d := s.setupCloneDir()
	if d == "" {
		return fmt.Errorf("no dir")
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(t, "", "  ")
	return os.WriteFile(filepath.Join(d, "tools.json"), b, 0o600)
}

func (s *Server) getSetupCloneTools(r *http.Request, me string) (any, error) {
	return map[string]any{"tools": s.readSetupCloneTools()}, nil
}

func (s *Server) postSetupCloneToolEnable(r *http.Request, me string) (any, error) {
	if err := s.setupCloneAdult(me); err != nil {
		return nil, err
	}
	var body struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	tools := s.readSetupCloneTools()
	for i := range tools {
		if tools[i].Name == body.Name {
			tools[i].Enabled = body.Enabled
		}
	}
	if err := s.writeSetupCloneTools(tools); err != nil {
		return nil, fail(http.StatusInternalServerError, "Could not save the tools list.")
	}
	return map[string]any{"tools": tools}, nil
}

// ---------- import records ----------

func (s *Server) readSetupCloneImports() []setupCloneImportRecord {
	out := []setupCloneImportRecord{}
	if d := s.setupCloneDir(); d != "" {
		if b, err := os.ReadFile(filepath.Join(d, "imports.json")); err == nil {
			_ = json.Unmarshal(b, &out)
		}
	}
	return out
}

func (s *Server) writeSetupCloneImports(recs []setupCloneImportRecord) error {
	d := s.setupCloneDir()
	if d == "" {
		return fmt.Errorf("no dir")
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(recs, "", "  ")
	return os.WriteFile(filepath.Join(d, "imports.json"), b, 0o600)
}

func (s *Server) getSetupCloneImports(r *http.Request, me string) (any, error) {
	recs := s.readSetupCloneImports()
	return map[string]any{"imports": recs, "tools": s.readSetupCloneTools()}, nil
}
