package server

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// G2-39aR2 (M1, M3): what the client makes of the node's answers about a session the node no longer has, and of a
// refused proof.

func nodeSays(status int, body any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		cliWriteJSON(w, body)
	}
}

var (
	unknownSession = nodeSays(http.StatusNotFound, map[string]string{"error": "unknown_session"})
	sessionEnded   = nodeSays(http.StatusUnauthorized, map[string]string{"error": "session_ended"})
)

// A session the node does not know (it restarted) is an ended session: Touch and Heartbeat say so, End succeeds.
func TestG239aR2_UnknownSessionIsEndedForTouchHeartbeatAndEnd(t *testing.T) {
	c, _ := reloadClient(t, unknownSession)
	for name, f := range map[string]func() (SessionStatus, error){
		"touch":     func() (SessionStatus, error) { return c.Touch(context.Background(), "s") },
		"heartbeat": func() (SessionStatus, error) { return c.Heartbeat(context.Background(), "s") },
	} {
		if st, err := f(); err != nil || !st.Ended {
			t.Errorf("%s: %+v, %v; want ended", name, st, err)
		}
	}
	if err := c.End(context.Background(), "s"); err != nil {
		t.Errorf("end of an unknown session: %v", err)
	}
	c2, _ := reloadClient(t, sessionEnded)
	if err := c2.End(context.Background(), "s"); err != nil {
		t.Errorf("end of an ended session: %v", err)
	}
}

func TestG239aR2_UnknownOrEndedSessionIsGoneForNonceAndProof(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{"unknown": unknownSession, "ended": sessionEnded} {
		c, _ := reloadClient(t, h)
		if _, err := c.IssueNonce(context.Background(), "s"); !errors.Is(err, ErrSessionGone) {
			t.Errorf("%s nonce: %v", name, err)
		}
		err := c.VerifyPoP(context.Background(), "s", "n", "GET", "/x", make([]byte, 64))
		if !errors.Is(err, ErrSessionGone) || errors.Is(err, ErrPoPRefused) {
			t.Errorf("%s proof: %v", name, err)
		}
	}
}

// A refused proof is named by status and code. A node that answers it any other way is an error, never a pass.
func TestG239aR2_PopMappingIsExplicit(t *testing.T) {
	type tc struct {
		name    string
		h       http.HandlerFunc
		refused bool
		gone    bool
	}
	for _, c := range []tc{
		{"401 pop_refused", nodeSays(401, map[string]any{"ok": false, "error": "pop_refused"}), true, false},
		{"401 with no code", nodeSays(401, map[string]any{"ok": false}), false, false},
		{"200 ok:false (older node)", nodeSays(200, map[string]any{"ok": false, "error": "pop_refused"}), true, false},
		{"200 empty", nodeSays(200, map[string]any{}), true, false},
		{"400 bad_request", nodeSays(400, map[string]string{"error": "bad_request"}), false, false},
		{"503", nodeSays(503, map[string]string{"error": "unavailable"}), false, false},
		{"403 other code", nodeSays(403, map[string]string{"error": "locked"}), false, false},
	} {
		cl, _ := reloadClient(t, c.h)
		err := cl.VerifyPoP(context.Background(), "s", "n", "GET", "/x", make([]byte, 64))
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if errors.Is(err, ErrPoPRefused) != c.refused || errors.Is(err, ErrSessionGone) != c.gone {
			t.Errorf("%s: refused=%v gone=%v, err %v", c.name, errors.Is(err, ErrPoPRefused), errors.Is(err, ErrSessionGone), err)
		}
	}
	ok, _ := reloadClient(t, nodeSays(200, map[string]any{"ok": true}))
	if err := ok.VerifyPoP(context.Background(), "s", "n", "GET", "/x", make([]byte, 64)); err != nil {
		t.Errorf("a good proof: %v", err)
	}
}
