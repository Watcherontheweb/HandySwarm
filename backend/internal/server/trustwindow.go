package server

// Trust window: after one successful passkey approval or a passkey sign-in,
// approval cards for that person in that session need only a click for a few
// hours. The window is held on the server, bound to the session id and the
// person, and checked before any click-approval is forwarded.

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"sync"
	"time"

	"skeinworks/shim/internal/store"
)

const (
	trustDefaultHours = 4
	trustMinHours     = 1
	trustMaxHours     = 8
)

type trustWindow struct {
	SessionID string
	UserID    string
	OpenedAt  time.Time
	ExpiresAt time.Time
	Proof     string
}

type trustState struct {
	mu      sync.Mutex
	windows map[string]*trustWindow // session id -> window
	hours   int
}

func (s *Server) trust() *trustState {
	s.trustOnce.Do(func() {
		s.trustState = &trustState{windows: map[string]*trustWindow{}, hours: trustDefaultHours}
	})
	return s.trustState
}

func (s *Server) trustNow() time.Time {
	if s.opt.Now != nil {
		return s.opt.Now()
	}
	return time.Now()
}

func newTrustProof() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *Server) openTrustWindow(sid, uid, why string) {
	if sid == "" || uid == "" || s.passkeySession(sid) == nil {
		return
	}
	st := s.trust()
	st.mu.Lock()
	hours := st.hours
	now := s.trustNow()
	w := &trustWindow{SessionID: sid, UserID: uid, OpenedAt: now, ExpiresAt: now.Add(time.Duration(hours) * time.Hour), Proof: newTrustProof()}
	st.windows[sid] = w
	st.mu.Unlock()
	s.auditTrust(uid, "trust.open", why, "Approvals unlocked until "+w.ExpiresAt.UTC().Format(time.RFC3339))
}

func (s *Server) closeTrustWindow(sid, why string) {
	if sid == "" {
		return
	}
	st := s.trust()
	st.mu.Lock()
	w := st.windows[sid]
	delete(st.windows, sid)
	st.mu.Unlock()
	if w != nil {
		s.auditTrust(w.UserID, "trust.close", why, "Trust window closed: "+why)
	}
}

func (s *Server) auditTrust(uid, action, target, detail string) {
	_ = s.update(uid, func(t *tx) error {
		gid := ""
		if u := t.db.User(uid); u != nil {
			_ = u
		}
		t.audit(gid, action, target, detail, "allowed")
		return nil
	})
}

// trustOpen returns the open window for this session and person, closing it when it expired, the session is locked, or another person holds the session.
func (s *Server) trustOpen(r *http.Request, sid, uid string) (*trustWindow, string) {
	if s.passkeySession(sid) == nil {
		return nil, "password"
	}
	if n := s.idleNode(); n != nil {
		locked, err := n.LockState(r.Context(), sid)
		if err != nil || locked {
			s.closeTrustWindow(sid, "lock")
			return nil, "locked"
		}
	}
	st := s.trust()
	st.mu.Lock()
	w := st.windows[sid]
	if w == nil {
		st.mu.Unlock()
		return nil, "none"
	}
	if w.UserID != uid {
		delete(st.windows, sid)
		st.mu.Unlock()
		s.auditTrust(w.UserID, "trust.close", "different person", "Trust window closed: different person")
		return nil, "different"
	}
	if !s.trustNow().Before(w.ExpiresAt) {
		delete(st.windows, sid)
		st.mu.Unlock()
		s.auditTrust(w.UserID, "trust.close", "expired", "Trust window closed: expired")
		return nil, "expired"
	}
	if w.Proof == "" || w.SessionID != sid {
		st.mu.Unlock()
		return nil, "none"
	}
	cp := *w
	st.mu.Unlock()
	return &cp, ""
}

func trustLabel(left time.Duration) string {
	if left < 0 {
		left = 0
	}
	m := int(left.Minutes())
	h := m / 60
	m = m % 60
	return "Approvals unlocked for " + itoa(h) + " h " + itoa(m) + " m"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func (s *Server) trustStatus(r *http.Request, me string) (any, error) {
	_, sid, ok := s.sessionFrom(r)
	if !ok {
		return nil, fail(http.StatusUnauthorized, "Sign in first")
	}
	st := s.trust()
	st.mu.Lock()
	hours := st.hours
	st.mu.Unlock()
	w, why := s.trustOpen(r, sid, me)
	out := map[string]any{"open": false, "hours": hours, "passkey_session": s.passkeySession(sid) != nil, "reason": why}
	if w != nil {
		left := w.ExpiresAt.Sub(s.trustNow())
		out["open"] = true
		out["opened_at"] = w.OpenedAt.UTC().Format(time.RFC3339)
		out["expires_at"] = w.ExpiresAt.UTC().Format(time.RFC3339)
		out["remaining_seconds"] = int(left.Seconds())
		out["label"] = trustLabel(left)
	}
	return out, nil
}

func (s *Server) trustLock(r *http.Request, me string) (any, error) {
	_, sid, ok := s.sessionFrom(r)
	if !ok {
		return nil, fail(http.StatusUnauthorized, "Sign in first")
	}
	s.closeTrustWindow(sid, "lock now")
	return map[string]any{"ok": true, "open": false}, nil
}

func (s *Server) trustSetting(r *http.Request, me string) (any, error) {
	owner := false
	_ = s.view(func(db *store.DB) error {
		owner = db.ServerOwner() == me
		return nil
	})
	if !owner {
		return nil, fail(http.StatusForbidden, "Only the owner can change the trust window")
	}
	_, sid, _ := s.sessionFrom(r)
	if s.passkeySession(sid) == nil {
		return nil, fail(http.StatusForbidden, "Changing the trust window needs a passkey sign-in")
	}
	var body struct {
		Hours int `json:"hours"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Hours < trustMinHours || body.Hours > trustMaxHours {
		return nil, fail(http.StatusBadRequest, "The trust window is between 1 and 8 hours")
	}
	st := s.trust()
	st.mu.Lock()
	st.hours = body.Hours
	st.mu.Unlock()
	s.auditTrust(me, "trust.setting", "hours", "Trust window length set to "+itoa(body.Hours)+" hours")
	return map[string]any{"hours": body.Hours}, nil
}
