package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Client is the GUI-side socket client for the node's passkey API. It implements PasskeyNode.
type Client struct {
	socketPath string
	httpClient *http.Client
}

// NewClient builds a Client over a Unix socket.
func NewClient(socketPath string) *Client {
	return &Client{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", socketPath)
				},
			},
			Timeout: 5 * time.Second,
		},
	}
}

type apiError struct {
	Code   string `json:"error"`
	Status int    `json:"-"` // the HTTP status the node answered with
}

func (e *apiError) Error() string { return e.Code }

func (c *Client) do(ctx context.Context, path string, reqBody, respBody any) error {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(reqBody); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix"+path, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("passkey: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("passkey: %w", err)
	}
	if resp.StatusCode >= 500 {
		return fmt.Errorf("passkey: server error %d", resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		var ae apiError
		if err := json.Unmarshal(body, &ae); err != nil || ae.Code == "" {
			return fmt.Errorf("passkey: http %d", resp.StatusCode)
		}
		ae.Status = resp.StatusCode
		return &ae
	}
	if respBody != nil {
		if err := json.Unmarshal(body, respBody); err != nil {
			return fmt.Errorf("passkey: %w", err)
		}
	}
	return nil
}

func (c *Client) OpenSignIn(ctx context.Context, o SignInOpen) (SignInTicket, error) {
	var resp struct {
		SigningHost string `json:"signing_host"`
		RequestID   string `json:"request_id"`
		Nonce       string `json:"nonce"`
	}
	body := map[string]any{
		"session_pub":      base64RawURL(o.SessionPub),
		"client_node":      o.ClientNode,
		"browser_instance": o.BrowserInstance,
		"tier":             o.Tier,
		"gui_origin":       o.GUIOrigin,
	}
	if err := c.do(ctx, "/v1/signin/open", body, &resp); err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Code == "tier_mismatch" {
			return SignInTicket{}, fmt.Errorf("%w: %s", ErrTierMismatch, ae.Code)
		}
		return SignInTicket{}, err
	}
	return SignInTicket{SigningHost: resp.SigningHost, RequestID: resp.RequestID, Nonce: resp.Nonce}, nil
}

func (c *Client) SignInResult(ctx context.Context, requestID, clientNode string) (SignInResult, error) {
	var resp struct {
		State string    `json:"state"`
		Cert  *certJSON `json:"cert"`
	}
	body := map[string]any{"request_id": requestID, "client_node": clientNode}
	if err := c.do(ctx, "/v1/signin/result", body, &resp); err != nil {
		return SignInResult{}, err
	}
	out := SignInResult{State: SignInState(resp.State)}
	if resp.Cert != nil {
		out.Cert = resp.Cert.toVerified()
	}
	return out, nil
}

func (c *Client) CompleteSignIn(ctx context.Context, requestID, clientNode string, cert []byte) (SignInResult, error) {
	var resp struct {
		State string    `json:"state"`
		Cert  *certJSON `json:"cert"`
	}
	body := map[string]any{"request_id": requestID, "client_node": clientNode, "cert": base64RawURL(cert)}
	if err := c.do(ctx, "/v1/signin/complete", body, &resp); err != nil {
		return SignInResult{}, err
	}
	out := SignInResult{State: SignInState(resp.State)}
	if resp.Cert != nil {
		out.Cert = resp.Cert.toVerified()
	}
	return out, nil
}

func (c *Client) BeginSession(ctx context.Context, requestID, sessionID, browserInstance string) (replaced []string, err error) {
	var resp struct {
		Replaced []string `json:"replaced"`
	}
	body := map[string]any{"request_id": requestID, "session_id": sessionID, "browser_instance": browserInstance}
	if err := c.do(ctx, "/v1/signin/begin", body, &resp); err != nil {
		return nil, err
	}
	return resp.Replaced, nil
}

func (c *Client) IssueNonce(ctx context.Context, sessionID string) (string, error) {
	var resp struct {
		Nonce string `json:"nonce"`
	}
	body := map[string]any{"session_id": sessionID}
	if err := c.do(ctx, "/v1/session/nonce", body, &resp); err != nil {
		return "", goneOr(err)
	}
	return resp.Nonce, nil
}

func (c *Client) VerifyPoP(ctx context.Context, sessionID string, nonce, method, target string, sig []byte) error {
	var resp struct {
		OK bool `json:"ok"`
	}
	body := map[string]any{
		"session_id": sessionID,
		"nonce":      nonce,
		"method":     method,
		"target":     target,
		"sig":        base64RawURL(sig),
	}
	if err := c.do(ctx, "/v1/session/pop", body, &resp); err != nil {
		// The node says why by status: 401 pop_refused is a refusal of the proof; 404 unknown_session and 401
		// session_ended mean the session is over. Anything else (a 5xx, a transport error, an answer we do not
		// know) is an error, never a pass and never a refusal.
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized && ae.Code == "pop_refused" {
			return fmt.Errorf("%w: %s", ErrPoPRefused, ae.Code)
		}
		return goneOr(err)
	}
	if !resp.OK {
		return fmt.Errorf("%w: not ok", ErrPoPRefused)
	}
	return nil
}

func (c *Client) Touch(ctx context.Context, sessionID string) (SessionStatus, error) {
	var resp struct {
		Ended  bool   `json:"ended"`
		Reason string `json:"reason"`
	}
	body := map[string]any{"session_id": sessionID}
	if err := c.do(ctx, "/v1/session/touch", body, &resp); err != nil {
		if isGone(err) {
			return SessionStatus{Ended: true, Reason: goneReason}, nil
		}
		return SessionStatus{}, err
	}
	return SessionStatus{Ended: resp.Ended, Reason: resp.Reason}, nil
}

func (c *Client) Heartbeat(ctx context.Context, sessionID string) (SessionStatus, error) {
	var resp struct {
		Ended  bool   `json:"ended"`
		Reason string `json:"reason"`
	}
	body := map[string]any{"session_id": sessionID}
	if err := c.do(ctx, "/v1/session/heartbeat", body, &resp); err != nil {
		if isGone(err) {
			return SessionStatus{Ended: true, Reason: goneReason}, nil
		}
		return SessionStatus{}, err
	}
	return SessionStatus{Ended: resp.Ended, Reason: resp.Reason}, nil
}

func (c *Client) End(ctx context.Context, sessionID string) error {
	body := map[string]any{"session_id": sessionID}
	if err := c.do(ctx, "/v1/session/end", body, nil); err != nil && !isGone(err) {
		return err // a session the node no longer has is already ended
	}
	return nil
}

const goneReason = "session_gone"

// isGone reports whether err is the node saying the session is over: 404 unknown_session (it has no such session, for
// instance after a restart) or 401 session_ended.
func isGone(err error) bool {
	var ae *apiError
	if !errors.As(err, &ae) {
		return false
	}
	return (ae.Status == http.StatusNotFound && ae.Code == "unknown_session") ||
		(ae.Status == http.StatusUnauthorized && ae.Code == "session_ended")
}

// goneOr turns a node "session is over" answer into ErrSessionGone and leaves any other error alone.
func goneOr(err error) error {
	if isGone(err) {
		return fmt.Errorf("%w: %s", ErrSessionGone, err.Error())
	}
	return err
}

// Reload reports a page load that lost the session key (G2-47a, POST /v1/session/reload): the node ends a shared-device
// session and leaves a personal one. A session the node says is already over is ended. Any other failure is an error,
// never an answer.
func (c *Client) Reload(ctx context.Context, sessionID string) (ended bool, err error) {
	var resp struct {
		Ended bool `json:"ended"`
	}
	if err := c.do(ctx, "/v1/session/reload", map[string]string{"session_id": sessionID}, &resp); err != nil {
		if isGone(err) {
			return true, nil
		}
		return false, err
	}
	return resp.Ended, nil
}

type certJSON struct {
	Principal    string   `json:"principal"`
	SessionPub   string   `json:"session_pub"`
	Node         string   `json:"node"`
	ClientNode   string   `json:"client_node"`
	DeviceID     string   `json:"device_id"`
	SharedDevice bool     `json:"shared_device"`
	IssuedAtMs   int64    `json:"issued_at_ms"`
	EndsAtMs     int64    `json:"ends_at_ms"`
	IdleLimitMs  int64    `json:"idle_limit_ms"`
	Scope        []string `json:"scope"`
}

func (j *certJSON) toVerified() VerifiedCert {
	pub, _ := base64RawURLDecode(j.SessionPub)
	return VerifiedCert{
		Principal:    j.Principal,
		SessionPub:   pub,
		Node:         j.Node,
		ClientNode:   j.ClientNode,
		DeviceID:     j.DeviceID,
		SharedDevice: j.SharedDevice,
		IssuedAtMs:   j.IssuedAtMs,
		EndsAtMs:     j.EndsAtMs,
		IdleLimitMs:  j.IdleLimitMs,
		Scope:        j.Scope,
	}
}

func base64RawURL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func base64RawURLDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(s)
}
