package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/coder/websocket"

	"skeinworks/shim/internal/store"
)

// Proof of possession (plan 3.6) for passkey sessions: every authenticated HTTP request carries a fresh session-key
// signature over a node-issued nonce, the websocket proves at connect and on every state-changing frame. The node
// checks the signatures (PasskeyNode.VerifyPoP); the backend only carries them. Password sessions (no session key)
// are unchanged, and with Options.Passkey nil nothing here applies.
const (
	popNonceHeader = "X-Skein-Pop-Nonce"
	popSigHeader   = "X-Skein-Pop-Sig"
	popFailed      = "Proof of possession failed"
	popWrongDevice = "Use the device you signed in on"
	popMaxNonce    = 256

	// G2-27's labels (session.ConnectPoP and session.FramePoP); TestG2FX9_ServerLabelsAreG227s and the fixture
	// shared with the front end (frontend/src/lib/pop-vectors.json) keep them from drifting.
	wsConnectMethod   = "GET"
	wsConnectTarget   = "ws/connect"
	wsFrameMethod     = "FRAME"
	wsFrameLabelStart = "frame/"
)

// wsFrameTarget is the proof target of a state-changing frame of type t.
func wsFrameTarget(t string) string { return wsFrameLabelStart + t }

// clientFrames is the table of client websocket frame types: true marks a read-only frame, which needs no proof.
// A type missing from the table is state-changing. "pop" is the connect proof and is only valid as the handshake.
var clientFrames = map[string]bool{
	"pop_nonce": true,
}

// frameReadOnly reports whether a client frame type needs no proof.
func frameReadOnly(t string) bool { return clientFrames[t] }

// passkeySession returns the session row when it is a passkey session the node must check, else nil.
func (s *Server) passkeySession(sid string) *store.Session {
	if s.opt.Passkey == nil || sid == "" {
		return nil
	}
	var se *store.Session
	_ = s.view(func(db *store.DB) error { se = db.Session(sid); return nil })
	if se == nil || se.SessionPubKey == "" {
		return nil
	}
	return se
}

// peerOwnsSession reports whether the request comes from the device the session signed in on. The node's proof endpoint has
// no client-node field, so the shim makes this check itself: the resolved peer (PeerIdentity) must be the session's
// client peer. No resolved peer is no match.
func peerOwnsSession(r *http.Request, se *store.Session) bool {
	peer, ok := peerFrom(r)
	return ok && peer.NodeID != "" && peer.NodeID == se.ClientPeerID
}

// sessionGone is the answer for a session the node no longer has: it is an ended session, so the row goes, the cookie
// is cleared and the browser is sent to sign in, as for any other ended session. w may be nil (a socket).
func (s *Server) sessionGone(w http.ResponseWriter, sid string) (int, string) {
	s.endSession(sid)
	if w != nil {
		s.clearSessionCookie(w)
	}
	return http.StatusUnauthorized, "Session ended"
}

func decodeSig(v string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(v)
	if err != nil || len(b) != ed25519.SignatureSize {
		return nil, false
	}
	return b, true
}

// checkPoP enforces proof of possession on one HTTP request of session sid. It returns 0 when the request may go on
// (no passkey session, or a good proof and a live session), else the status and message to answer with. A node
// failure answers 503 and keeps the session; a node-ended session is removed.
func (s *Server) checkPoP(w http.ResponseWriter, r *http.Request, sid string) (int, string) {
	se := s.passkeySession(sid)
	if se == nil {
		return 0, ""
	}
	if !peerOwnsSession(r, se) { // before the node is asked: no nonce is spent, and the owner's session is untouched
		return http.StatusForbidden, popWrongDevice
	}
	nonce := r.Header.Get(popNonceHeader)
	sig, ok := decodeSig(r.Header.Get(popSigHeader))
	if nonce == "" || len(nonce) > popMaxNonce || !ok {
		return http.StatusUnauthorized, popFailed
	}
	if err := s.opt.Passkey.VerifyPoP(r.Context(), sid, nonce, r.Method, r.URL.Path, sig); err != nil {
		if errors.Is(err, ErrPoPRefused) {
			return http.StatusUnauthorized, popFailed
		}
		if errors.Is(err, ErrSessionGone) {
			return s.sessionGone(w, sid)
		}
		s.opt.Logf("passkey: the node could not check a proof")
		return http.StatusServiceUnavailable, "Session check unavailable"
	}
	return s.touch(w, r.Context(), sid)
}

func (s *Server) touch(w http.ResponseWriter, ctx context.Context, sid string) (int, string) {
	st, err := s.opt.Passkey.Touch(ctx, sid)
	if err != nil {
		s.opt.Logf("passkey: the node could not check a session")
		return http.StatusServiceUnavailable, "Session check unavailable"
	}
	if st.Ended {
		s.endSession(sid)
		if w != nil {
			s.clearSessionCookie(w)
		}
		return http.StatusUnauthorized, "Session ended"
	}
	return 0, ""
}

// wsFrame is a client frame as far as the proof is concerned.
type wsFrame struct {
	T     string `json:"t"`
	Nonce string `json:"nonce"`
	Sig   string `json:"sig"`
	PoP   *struct {
		Nonce string `json:"nonce"`
		Sig   string `json:"sig"`
	} `json:"pop"`
}

// wsResult is what a frame check decided.
type wsResult int

const (
	wsOK wsResult = iota
	wsRefused
	wsUnavailable
	wsEnded
)

func (s *Server) wsClose(conn *websocket.Conn, res wsResult) {
	switch res {
	case wsUnavailable:
		_ = conn.Close(websocket.StatusTryAgainLater, "session check unavailable")
	case wsEnded:
		_ = conn.Close(websocket.StatusPolicyViolation, "session ended")
	default:
		_ = conn.Close(websocket.StatusPolicyViolation, "proof of possession failed")
	}
}

// wsProve checks one proof for a socket of session sid over (method, target), then touches the session.
func (s *Server) wsProve(ctx context.Context, sid, method, target, nonce, sigText string) wsResult {
	sig, ok := decodeSig(sigText)
	if nonce == "" || len(nonce) > popMaxNonce || !ok {
		return wsRefused
	}
	if err := s.opt.Passkey.VerifyPoP(ctx, sid, nonce, method, target, sig); err != nil {
		if errors.Is(err, ErrPoPRefused) {
			return wsRefused
		}
		if errors.Is(err, ErrSessionGone) {
			s.sessionGone(nil, sid)
			return wsEnded
		}
		return wsUnavailable
	}
	switch st, _ := s.touch(nil, ctx, sid); st {
	case 0:
		return wsOK
	case http.StatusUnauthorized:
		return wsEnded
	default:
		return wsUnavailable
	}
}

// wsSendNonce answers a {"t":"pop_nonce"} frame.
func (s *Server) wsSendNonce(ctx context.Context, conn *websocket.Conn, sid string) wsResult {
	n, err := s.opt.Passkey.IssueNonce(ctx, sid)
	if err != nil {
		if errors.Is(err, ErrSessionGone) {
			s.sessionGone(nil, sid)
			return wsEnded
		}
		return wsUnavailable
	}
	b, _ := json.Marshal(map[string]string{"t": "pop_nonce", "nonce": n})
	if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
		return wsRefused
	}
	return wsOK
}

// wsHandshake runs before the socket is registered, so no event reaches it before a valid connect proof. The client
// may ask for nonces; its first other frame must be {"t":"pop"} over ("GET", "ws/connect"). On false the socket is
// already closed.
func (s *Server) wsHandshake(ctx context.Context, conn *websocket.Conn, sid string) bool {
	for {
		_, b, err := conn.Read(ctx)
		if err != nil {
			return false
		}
		var f wsFrame
		if json.Unmarshal(b, &f) != nil {
			s.wsClose(conn, wsRefused)
			return false
		}
		res := wsRefused
		switch f.T {
		case "pop_nonce":
			if res = s.wsSendNonce(ctx, conn, sid); res == wsOK {
				continue
			}
		case "pop":
			if res = s.wsProve(ctx, sid, wsConnectMethod, wsConnectTarget, f.Nonce, f.Sig); res == wsOK {
				return true
			}
		}
		s.wsClose(conn, res)
		return false
	}
}

// wsClientFrame handles one client frame after the handshake: read-only frames need no proof, every other frame must
// carry {"pop":{nonce,sig}} over ("FRAME", "frame/<its type>"). On false the socket is already closed.
func (s *Server) wsClientFrame(ctx context.Context, conn *websocket.Conn, sid string, b []byte) bool {
	var f wsFrame
	if json.Unmarshal(b, &f) != nil || f.T == "" || f.T == "pop" {
		s.wsClose(conn, wsRefused)
		return false
	}
	res := wsOK
	switch {
	case f.T == "pop_nonce":
		res = s.wsSendNonce(ctx, conn, sid)
	case frameReadOnly(f.T):
	case f.PoP == nil:
		res = wsRefused
	default:
		res = s.wsProve(ctx, sid, wsFrameMethod, wsFrameTarget(f.T), f.PoP.Nonce, f.PoP.Sig)
	}
	if res != wsOK {
		s.wsClose(conn, res)
		return false
	}
	return true
}

// wsHeartbeat is the open socket's periodic re-check for a passkey session: Heartbeat, never Touch.
func (s *Server) wsHeartbeat(ctx context.Context, conn *websocket.Conn, sid string) bool {
	st, err := s.opt.Passkey.Heartbeat(ctx, sid)
	if err != nil {
		s.wsClose(conn, wsUnavailable)
		return false
	}
	if st.Ended {
		s.endSession(sid)
		s.wsClose(conn, wsEnded)
		return false
	}
	return true
}
