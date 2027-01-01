package server

import (
	"context"
	"errors"
)

// IdleLockNode is the node half of the per-window idle lock (G2-50). The node is authoritative: it decides, on each
// call, whether a session's idle period has run out, keeps the lock across restarts, and only a fresh user-verified
// passkey assertion on the signing page unlocks it. The GUI keeps no lock state of its own and asks again on every
// request, every client frame and every websocket recheck.
//
// A PasskeyNode that also implements IdleLockNode turns the lock on (*Client does, over /v1/lock/*). G2-47 wires the
// node side: api.RegisterIdleLock and api.NewLockingPasskey on the node socket.
type IdleLockNode interface {
	// LockState reports whether the session is locked, latching the lock when its idle limit has passed.
	LockState(ctx context.Context, sessionID string) (bool, error)
	// Activity notes user input for the session; ErrIdleLocked when it is already locked.
	Activity(ctx context.Context, sessionID string) error
	// OpenUnlock opens an unlock request for a locked session on clientNode, answered on the signing page.
	OpenUnlock(ctx context.Context, sessionID, clientNode, guiOrigin string) (SignInTicket, error)
	// UnlockResult reports the request's state: "pending", "done", "refused" or "expired".
	UnlockResult(ctx context.Context, sessionID, requestID, clientNode string) (string, error)
	// IdleLimit reports the principal's idle limit and whether "never" may be chosen (exactly one active user).
	IdleLimit(ctx context.Context, principal string) (IdleLimitInfo, error)
	// SetIdleLimit records a LOWER limit for the session principal (one node-signed session.idle_limit ledger entry).
	// A raise or never is ErrIdleNeedsPasskey: those take the passkey flow below (G2-50b).
	SetIdleLimit(ctx context.Context, sessionID string, limitMs int64, never bool) error
	// OpenLimitChange opens a passkey limit change (a raise or never) for an unlocked session on clientNode, answered
	// on the signing page with the person's own passkey, user verified (G2-50b).
	OpenLimitChange(ctx context.Context, sessionID, clientNode, guiOrigin string, limitMs int64, never bool) (SignInTicket, error)
	// LimitChangeResult reports the limit change's state: "pending", "done", "refused" or "expired".
	LimitChangeResult(ctx context.Context, sessionID, requestID, clientNode string) (string, error)
}

// IdleLimitInfo is a principal's idle-lock setting.
type IdleLimitInfo struct {
	LimitMs      int64 `json:"limit_ms"`
	Never        bool  `json:"never"`
	NeverAllowed bool  `json:"never_allowed"`
}

// Errors an IdleLockNode reports.
var (
	ErrIdleLocked        = errors.New("idle lock: session locked")
	ErrIdleNotLocked     = errors.New("idle lock: session not locked")
	ErrIdleUnknown       = errors.New("idle lock: unknown session")
	ErrIdleUnlockRefused = errors.New("idle lock: unlock refused")
	ErrIdleLimitRefused  = errors.New("idle lock: limit out of range")
	ErrIdleNeverRefused  = errors.New("idle lock: never is only for a household of one")
	ErrIdleNeedsPasskey  = errors.New("idle lock: raising the limit needs the passkey")
	ErrIdleSessionEnded  = errors.New("idle lock: session ended")
)

// idleErr maps the node socket's error codes (internal/node/api/lock.go) to the errors above.
func idleErr(err error) error {
	var ae *apiError
	if !errors.As(err, &ae) {
		return err
	}
	switch ae.Code {
	case "locked":
		return ErrIdleLocked
	case "not_locked":
		return ErrIdleNotLocked
	case "unknown_session":
		return ErrIdleUnknown
	case "unknown", "refused":
		return ErrIdleUnlockRefused
	case "bad_limit":
		return ErrIdleLimitRefused
	case "never_not_allowed":
		return ErrIdleNeverRefused
	case "needs_passkey":
		return ErrIdleNeedsPasskey
	case "session_ended":
		return ErrIdleSessionEnded
	}
	return err
}

func (c *Client) LockState(ctx context.Context, sessionID string) (bool, error) {
	var out struct {
		Locked bool `json:"locked"`
	}
	if err := c.do(ctx, "/v1/lock/state", map[string]string{"session_id": sessionID}, &out); err != nil {
		return false, idleErr(err)
	}
	return out.Locked, nil
}

func (c *Client) Activity(ctx context.Context, sessionID string) error {
	return idleErr(c.do(ctx, "/v1/lock/activity", map[string]string{"session_id": sessionID}, nil))
}

func (c *Client) OpenUnlock(ctx context.Context, sessionID, clientNode, guiOrigin string) (SignInTicket, error) {
	var out struct {
		SigningHost string `json:"signing_host"`
		RequestID   string `json:"request_id"`
		Nonce       string `json:"nonce"`
	}
	in := map[string]string{"session_id": sessionID, "client_node": clientNode, "gui_origin": guiOrigin}
	if err := c.do(ctx, "/v1/lock/open", in, &out); err != nil {
		return SignInTicket{}, idleErr(err)
	}
	return SignInTicket{SigningHost: out.SigningHost, RequestID: out.RequestID, Nonce: out.Nonce}, nil
}

func (c *Client) UnlockResult(ctx context.Context, sessionID, requestID, clientNode string) (string, error) {
	var out struct {
		State string `json:"state"`
	}
	in := map[string]string{"session_id": sessionID, "request_id": requestID, "client_node": clientNode}
	if err := c.do(ctx, "/v1/lock/result", in, &out); err != nil {
		return "", idleErr(err)
	}
	return out.State, nil
}

func (c *Client) IdleLimit(ctx context.Context, principal string) (IdleLimitInfo, error) {
	var out IdleLimitInfo
	if err := c.do(ctx, "/v1/lock/limit", map[string]string{"principal": principal}, &out); err != nil {
		return IdleLimitInfo{}, idleErr(err)
	}
	return out, nil
}

func (c *Client) SetIdleLimit(ctx context.Context, sessionID string, limitMs int64, never bool) error {
	in := map[string]any{"session_id": sessionID, "limit_ms": limitMs, "never": never}
	return idleErr(c.do(ctx, "/v1/lock/set_limit", in, nil))
}

func (c *Client) OpenLimitChange(ctx context.Context, sessionID, clientNode, guiOrigin string, limitMs int64, never bool) (SignInTicket, error) {
	var out struct {
		SigningHost string `json:"signing_host"`
		RequestID   string `json:"request_id"`
		Nonce       string `json:"nonce"`
	}
	in := map[string]any{"session_id": sessionID, "client_node": clientNode, "gui_origin": guiOrigin, "limit_ms": limitMs, "never": never}
	if err := c.do(ctx, "/v1/lock/limit_open", in, &out); err != nil {
		return SignInTicket{}, idleErr(err)
	}
	return SignInTicket{SigningHost: out.SigningHost, RequestID: out.RequestID, Nonce: out.Nonce}, nil
}

func (c *Client) LimitChangeResult(ctx context.Context, sessionID, requestID, clientNode string) (string, error) {
	var out struct {
		State string `json:"state"`
	}
	in := map[string]string{"session_id": sessionID, "request_id": requestID, "client_node": clientNode}
	if err := c.do(ctx, "/v1/lock/limit_result", in, &out); err != nil {
		return "", idleErr(err)
	}
	return out.State, nil
}
