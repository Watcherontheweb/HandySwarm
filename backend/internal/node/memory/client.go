package memory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxBody = 4 << 20

// ProbeResult reports whether the external Honcho server answered.
type ProbeResult struct {
	Endpoint  string `json:"endpoint"`
	Reachable bool   `json:"reachable"`
	LatencyMs int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// ContextResult is memory context fetched for a peer/session.
type ContextResult struct {
	// Source is "honcho_external" or "builtin".
	Source   string `json:"source"`
	Fallback bool   `json:"fallback"`
	// Summary and PeerCard come from Honcho when available.
	Summary  string   `json:"summary,omitempty"`
	PeerCard []string `json:"peer_card,omitempty"`
	Messages []string `json:"messages,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// RecordResult reports whether an interaction was written to Honcho.
type RecordResult struct {
	Recorded bool   `json:"recorded"`
	Skipped  bool   `json:"skipped"`
	Error    string `json:"error,omitempty"`
}

// Client talks to one external Honcho server over HTTP.
type Client struct {
	endpoint  string
	workspace string
	apiKey    string
	timeout   time.Duration
}

// NewClient builds a client for cfg. The key is used only in the
// Authorization header of outbound calls.
func NewClient(cfg Config, apiKey string) *Client {
	t := time.Duration(cfg.Honcho.TimeoutMS) * time.Millisecond
	if t <= 0 {
		t = DefaultTimeoutMS * time.Millisecond
	}
	return &Client{endpoint: strings.TrimRight(cfg.Honcho.Endpoint, "/"), workspace: cfg.Honcho.WorkspaceID, apiKey: apiKey, timeout: t}
}

// Client returns a client for the stored settings.
func (s *Store) Client() *Client {
	return NewClient(s.Get(), s.apiKey())
}

func localClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if strings.EqualFold(host, "localhost") {
				host = "127.0.0.1"
			} else if !isLocalOrPrivate(host) {
				return nil, errors.New("memory: non-local dial refused")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("memory: redirects refused")
		},
	}
}

func (c *Client) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	if err := ValidateEndpoint(c.endpoint); err != nil {
		return 0, nil, err
	}
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	resp, err := localClient(c.timeout).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp.StatusCode, raw, err
}

func reason(err error, status int) string {
	switch {
	case err != nil && errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case err != nil && strings.Contains(err.Error(), "connection refused"):
		return "not running"
	case err != nil && errors.Is(err, ErrBadEndpoint):
		return "invalid endpoint"
	case err != nil && strings.Contains(err.Error(), "redirects"):
		return "redirect refused"
	case err != nil:
		return "unreachable"
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "API key refused"
	}
	return "unexpected status"
}

// Probe checks GET /health on the Honcho server, capped at the configured
// timeout. It never returns an error.
func (c *Client) Probe(ctx context.Context) ProbeResult {
	res := ProbeResult{Endpoint: c.endpoint}
	pctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	start := time.Now()
	status, _, err := c.do(pctx, http.MethodGet, "/health", nil)
	res.LatencyMs = time.Since(start).Milliseconds()
	if err != nil || status != http.StatusOK {
		res.Error = reason(err, status)
		return res
	}
	res.Reachable = true
	return res
}

func wsPath(ws string) string { return "/v3/workspaces/" + url.PathEscape(ws) }

// ensure makes sure the workspace (and peer/session when named) exist, using
// Honcho's get-or-create routes.
func (c *Client) ensure(ctx context.Context, ws, peer, sess string) error {
	if st, _, err := c.do(ctx, http.MethodPost, "/v3/workspaces", map[string]string{"id": ws}); err != nil {
		return err
	} else if st >= 300 {
		return errors.New("memory: workspace " + http.StatusText(st))
	}
	if peer != "" {
		if st, _, err := c.do(ctx, http.MethodPost, wsPath(ws)+"/peers", map[string]string{"id": peer}); err != nil {
			return err
		} else if st >= 300 {
			return errors.New("memory: peer " + http.StatusText(st))
		}
	}
	if sess != "" {
		if st, _, err := c.do(ctx, http.MethodPost, wsPath(ws)+"/sessions", map[string]string{"id": sess}); err != nil {
			return err
		} else if st >= 300 {
			return errors.New("memory: session " + http.StatusText(st))
		}
	}
	return nil
}

func pickWorkspace(cfg Config, ws string) string {
	if strings.TrimSpace(ws) == "" {
		return cfg.Honcho.WorkspaceID
	}
	return strings.TrimSpace(ws)
}

// FetchContext returns Honcho context for a session (when sessionID is set)
// or a peer. When the built-in backend is selected, or Honcho fails and
// fallback is on, it returns Source "builtin" without an error so chat can
// continue with built-in memory.
func (s *Store) FetchContext(ctx context.Context, workspace, peerID, sessionID string) (ContextResult, error) {
	cfg := s.Get()
	builtin := func(fallback bool, why string) (ContextResult, error) {
		return ContextResult{Source: BackendBuiltin, Fallback: fallback, Error: why}, nil
	}
	if cfg.Backend != BackendHoncho {
		return builtin(false, "")
	}
	fail := func(why string) (ContextResult, error) {
		if cfg.Honcho.FallbackToBuiltin {
			return builtin(true, why)
		}
		return ContextResult{Source: BackendHoncho, Error: why}, errors.New("memory: external Honcho unavailable: " + why)
	}
	ws := pickWorkspace(cfg, workspace)
	if ValidateID("workspace", ws) != nil || (peerID != "" && ValidateID("peer", peerID) != nil) || (sessionID != "" && ValidateID("session", sessionID) != nil) {
		return fail("invalid identifier")
	}
	if peerID == "" && sessionID == "" {
		return fail("peer or session required")
	}
	cctx, cancel := context.WithTimeout(ctx, time.Duration(cfg.Honcho.TimeoutMS)*time.Millisecond)
	defer cancel()
	c := s.Client()
	var path string
	if sessionID != "" {
		path = wsPath(ws) + "/sessions/" + url.PathEscape(sessionID) + "/context"
	} else {
		path = wsPath(ws) + "/peers/" + url.PathEscape(peerID) + "/context"
	}
	st, raw, err := c.do(cctx, http.MethodGet, path, nil)
	if err != nil || st != http.StatusOK {
		return fail(reason(err, st))
	}
	var body struct {
		Summary *struct {
			Content string `json:"content"`
		} `json:"summary"`
		Representation string   `json:"representation"`
		PeerCard       []string `json:"peer_card"`
		Messages       []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return fail("reply was not Honcho JSON")
	}
	out := ContextResult{Source: BackendHoncho, PeerCard: body.PeerCard, Summary: body.Representation}
	if body.Summary != nil {
		out.Summary = body.Summary.Content
	}
	for _, m := range body.Messages {
		out.Messages = append(out.Messages, m.Content)
	}
	return out, nil
}

// RecordMessage writes one interaction to the external Honcho server. When
// the built-in backend is selected it does nothing (Skipped). Failures are
// reported in the result, never as an error that could break chat.
func (s *Store) RecordMessage(ctx context.Context, workspace, peerID, sessionID, content string) RecordResult {
	cfg := s.Get()
	if cfg.Backend != BackendHoncho {
		return RecordResult{Skipped: true}
	}
	ws := pickWorkspace(cfg, workspace)
	if ValidateID("workspace", ws) != nil || ValidateID("peer", peerID) != nil || ValidateID("session", sessionID) != nil {
		return RecordResult{Error: "invalid identifier"}
	}
	if strings.TrimSpace(content) == "" {
		return RecordResult{Skipped: true}
	}
	cctx, cancel := context.WithTimeout(ctx, time.Duration(cfg.Honcho.TimeoutMS)*time.Millisecond)
	defer cancel()
	c := s.Client()
	if err := c.ensure(cctx, ws, peerID, sessionID); err != nil {
		return RecordResult{Error: reason(err, 0)}
	}
	body := map[string]any{"messages": []map[string]string{{"content": content, "peer_id": peerID}}}
	st, _, err := c.do(cctx, http.MethodPost, wsPath(ws)+"/sessions/"+url.PathEscape(sessionID)+"/messages", body)
	if err != nil || st >= 300 {
		return RecordResult{Error: reason(err, st)}
	}
	return RecordResult{Recorded: true}
}

// Status is the badge shown in the UI.
type Status struct {
	// State is one of "builtin", "connected", "fallback", "offline".
	State string      `json:"state"`
	Probe ProbeResult `json:"probe"`
}

// Status probes the external server only when it is selected.
func (s *Store) Status(ctx context.Context) Status {
	cfg := s.Get()
	if cfg.Backend != BackendHoncho {
		return Status{State: BackendBuiltin, Probe: ProbeResult{Endpoint: cfg.Honcho.Endpoint}}
	}
	p := s.Client().Probe(ctx)
	switch {
	case p.Reachable:
		return Status{State: "connected", Probe: p}
	case cfg.Honcho.FallbackToBuiltin:
		return Status{State: "fallback", Probe: p}
	}
	return Status{State: "offline", Probe: p}
}

// ClientFor builds a client for cfg using the stored key, unless overrideKey
// is a non-empty unsaved key being tested from the UI.
func (s *Store) ClientFor(cfg Config, overrideKey *string) *Client {
	key := s.apiKey()
	if overrideKey != nil && strings.TrimSpace(*overrideKey) != "" {
		key = strings.TrimSpace(*overrideKey)
	}
	return NewClient(cfg, key)
}
