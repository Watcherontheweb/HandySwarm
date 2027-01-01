package server

// Read-only swarm hint from the Kids' Parental Control Companion (handyswarm-guardian).
//
// When skein-node serve is started with -swarm-hint-socket <path>, the GUI server reads the companion's read-only
// Unix socket every second. A missing or unreachable socket simply means "no hint" (resume), so HandySwarm behaves
// exactly as before when the companion is not installed. While the hint says swarm_run == "pause" (the child is
// playing), queued background agent jobs wait and start automatically once the hint returns to resume or
// low_priority. Interactive chat replies (DMs and @mentions) are never held back.

import (
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

// SwarmHint is the live swarm hint state.
type SwarmHint struct {
	State     string `json:"state"`
	SwarmRun  string `json:"swarm_run"` // resume | pause | low_priority
	KeepAwake bool   `json:"keep_awake"`
	Since     string `json:"since"`
	Connected bool   `json:"connected"`
	Enabled   bool   `json:"enabled"`
}

type swarmHintState struct {
	mu       sync.Mutex
	path     string
	cur      SwarmHint
	deferred map[string]bool
	once     sync.Once
}

var hintRegistry sync.Map // *Server -> *swarmHintState

// RegisterSwarmHintServer lets background schedulers in the same process ask whether the child's companion
// currently asks the swarm to pause.
func RegisterSwarmHintServer(s *Server) {
	if s != nil {
		liveHintServers.Store(s, true)
	}
}

var liveHintServers sync.Map

// BackgroundSwarmPaused reports whether any GUI server in this process sees swarm_run == "pause".
func BackgroundSwarmPaused() bool {
	paused := false
	liveHintServers.Range(func(k, _ any) bool {
		if k.(*Server).SwarmPaused() {
			paused = true
			return false
		}
		return true
	})
	return paused
}

func (s *Server) hints() *swarmHintState {
	v, _ := hintRegistry.LoadOrStore(s, &swarmHintState{deferred: map[string]bool{}})
	return v.(*swarmHintState)
}

// SetSwarmHintSocket turns on reading the companion's swarm hint socket (empty path = off).
func (s *Server) SetSwarmHintSocket(path string) {
	h := s.hints()
	h.mu.Lock()
	h.path = path
	h.cur = SwarmHint{SwarmRun: "resume", Enabled: path != ""}
	h.mu.Unlock()
	if path == "" {
		return
	}
	h.once.Do(func() {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.pollSwarmHint()
			t := time.NewTicker(time.Second)
			defer t.Stop()
			for {
				select {
				case <-s.ctx.Done():
					return
				case <-t.C:
					s.pollSwarmHint()
				}
			}
		}()
	})
}

// ReadSwarmHint reads one snapshot from the companion's read-only hint socket. Any error (missing socket,
// refused connection, bad JSON) returns a disconnected "resume" hint.
func ReadSwarmHint(path string) SwarmHint {
	off := SwarmHint{SwarmRun: "resume", Enabled: path != ""}
	if path == "" {
		return off
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return off
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var snap SwarmHint
	if err := json.NewDecoder(c).Decode(&snap); err != nil {
		return off
	}
	switch snap.SwarmRun {
	case "pause", "resume", "low_priority":
	default:
		snap.SwarmRun = "resume"
	}
	snap.Connected = true
	snap.Enabled = true
	return snap
}

func (s *Server) pollSwarmHint() {
	h := s.hints()
	h.mu.Lock()
	path := h.path
	h.mu.Unlock()
	next := ReadSwarmHint(path)
	h.mu.Lock()
	wasPaused := h.cur.Connected && h.cur.SwarmRun == "pause"
	h.cur = next
	nowPaused := next.Connected && next.SwarmRun == "pause"
	var start []string
	if wasPaused && !nowPaused {
		for id := range h.deferred {
			start = append(start, id)
		}
		h.deferred = map[string]bool{}
	}
	h.mu.Unlock()
	for _, id := range start {
		s.startJob(id)
	}
}

// SwarmHintNow returns the latest hint.
func (s *Server) SwarmHintNow() SwarmHint {
	h := s.hints()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cur.SwarmRun == "" {
		return SwarmHint{SwarmRun: "resume"}
	}
	return h.cur
}

// SwarmPaused reports whether background swarm work should wait because the child is playing.
func (s *Server) SwarmPaused() bool {
	h := s.SwarmHintNow()
	return h.Connected && h.SwarmRun == "pause"
}

// deferBackgroundJob holds a queued background job (kind "job") while the swarm hint says pause.
func (s *Server) deferBackgroundJob(jobID string) bool {
	if !s.SwarmPaused() {
		return false
	}
	background := false
	_ = s.view(func(db *store.DB) error {
		if j := db.Job(jobID); j != nil && j.Kind == "job" && j.Status == model.JobQueued {
			background = true
		}
		return nil
	})
	if !background || !s.SwarmPaused() {
		return false
	}
	h := s.hints()
	h.mu.Lock()
	h.deferred[jobID] = true
	h.mu.Unlock()
	return true
}

// companionSwarmHint is GET /api/companion/swarm-hint: the server owner, a workspace owner or an Administrator.
func (s *Server) companionSwarmHint(r *http.Request, me string) (any, error) {
	allowed := false
	_ = s.view(func(db *store.DB) error {
		u := db.User(me)
		if u == nil || u.AccountType != model.Human || companionIsKid(db, me) {
			return nil
		}
		if db.ServerOwner() == me {
			allowed = true
			return nil
		}
		for _, g := range db.GuildsOf(me) {
			if g.OwnerID == me {
				allowed = true
				return nil
			}
			if w := db.World(g.ID); w != nil && perms.Has(effective(w, me), perms.Administrator) {
				allowed = true
				return nil
			}
		}
		return nil
	})
	if !allowed {
		return nil, fail(http.StatusForbidden, "Only the owner or an administrator can see the swarm hint")
	}
	out := s.SwarmHintNow()
	h := s.hints()
	h.mu.Lock()
	n := len(h.deferred)
	h.mu.Unlock()
	return map[string]any{"state": out.State, "swarm_run": out.SwarmRun, "keep_awake": out.KeepAwake, "since": out.Since,
		"connected": out.Connected, "enabled": out.Enabled, "background_deferred": n, "background_paused": s.SwarmPaused()}, nil
}
