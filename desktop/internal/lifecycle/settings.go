package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Node paths served by skein-node on its loopback GUI listener for the
// desktop shell (backend cmd/skein-node desktopwire.go).
const (
	NodePrefsPath     = "/desktop/prefs"
	NodeQuitCheckPath = "/desktop/quit-check"
	desktopHeader     = "X-Skein-Desktop"
)

// NodeSettings is what the node reports for the desktop shell.
type NodeSettings struct {
	CloseToTray    *bool  `json:"close_to_tray,omitempty"`
	StartOnLogin   *bool  `json:"start_on_login,omitempty"`
	BackgroundMode string `json:"background_mode,omitempty"`
	QuitPolicy     string `json:"quit_policy,omitempty"`
	Source         string `json:"source,omitempty"`
	SigningHost    string `json:"signing_host,omitempty"`
	SigningScheme  string `json:"signing_scheme,omitempty"`
}

// QuitCheck is the node's answer to a quit request.
type QuitCheck struct {
	Allow      bool                `json:"allow"`
	Reasons    []string            `json:"reasons"`
	Busy       []string            `json:"busy"`
	QuitPolicy string              `json:"quit_policy,omitempty"`
	Approval   *QuitApprovalRecord `json:"approval,omitempty"`
}

// QuitApproval is the node's guardian quit-request record.
type QuitApprovalRecord struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

const NodeQuitRequestPath = "/desktop/quit-request"

type quitReqAnswer struct {
	Request *QuitApprovalRecord `json:"request"`
}

// RequestQuitApproval asks the node to record a guardian approval request
// for quitting (or returns the outstanding one).
func (c *NodeClient) RequestQuitApproval(ctx context.Context) (*QuitApprovalRecord, error) {
	var a quitReqAnswer
	err := c.do(ctx, http.MethodPost, NodeQuitRequestPath, map[string]string{"action": "request"}, &a)
	return a.Request, err
}

// ConsumeQuitApproval uses up one guardian approval.
func (c *NodeClient) ConsumeQuitApproval(ctx context.Context, id string) error {
	var a quitReqAnswer
	return c.do(ctx, http.MethodPost, NodeQuitRequestPath, map[string]string{"action": "consume", "id": id}, &a)
}

// NodeClient talks to the local node's loopback GUI listener.
type NodeClient struct {
	base string
	hc   *http.Client
}

// NewNodeClient returns a client for the loopback base URL, or an error when
// the URL is not loopback http.
func NewNodeClient(base string) (*NodeClient, error) {
	u, err := LoopbackURL(base)
	if err != nil {
		return nil, err
	}
	return &NodeClient{
		base: strings.TrimRight(u.Scheme+"://"+u.Host, "/"),
		hc: &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("desktop node client: redirects are not followed")
			},
		},
	}, nil
}

func (c *NodeClient) do(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(desktopHeader, "1")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("node %s %s: status %d", method, path, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(out)
}

// GetSettings reads the desktop settings from the node.
func (c *NodeClient) GetSettings(ctx context.Context) (NodeSettings, error) {
	var s NodeSettings
	err := c.do(ctx, http.MethodGet, NodePrefsPath, nil, &s)
	return s, err
}

// PutSettings stores desktop preferences on the node.
func (c *NodeClient) PutSettings(ctx context.Context, closeToTray, startOnLogin *bool) (NodeSettings, error) {
	var s NodeSettings
	body := struct {
		CloseToTray  *bool `json:"close_to_tray,omitempty"`
		StartOnLogin *bool `json:"start_on_login,omitempty"`
	}{closeToTray, startOnLogin}
	err := c.do(ctx, http.MethodPut, NodePrefsPath, body, &s)
	return s, err
}

// CheckQuit asks the node whether the shell may quit now.
func (c *NodeClient) CheckQuit(ctx context.Context) (QuitCheck, error) {
	var q QuitCheck
	err := c.do(ctx, http.MethodGet, NodeQuitCheckPath, nil, &q)
	return q, err
}

// SettingsSource says where the effective settings came from.
type SettingsSource string

const (
	SourceAuthority SettingsSource = "authority_log"
	SourceNodePrefs SettingsSource = "node_prefs"
	SourceLocal     SettingsSource = "local_config"
)

// Effective is the resolved desktop policy.
type Effective struct {
	Policy       Policy
	StartOnLogin bool
	Source       SettingsSource
}

// ResolveSettings merges, in priority order: the authority-log device
// settings (background_mode, quit_policy), the node's stored desktop
// preferences (close_to_tray, start_on_login), and the local config file.
// node is nil when the node is offline or still starting; the local config
// is then used unchanged.
func ResolveSettings(cfg Config, node *NodeSettings) Effective {
	eff := Effective{Policy: cfg.Policy(), StartOnLogin: cfg.StartOnLogin, Source: SourceLocal}
	if node == nil {
		return eff
	}
	eff.Source = SourceNodePrefs
	if node.CloseToTray != nil {
		eff.Policy.Background = *node.CloseToTray
	}
	if node.StartOnLogin != nil {
		eff.StartOnLogin = *node.StartOnLogin
	}
	authority := false
	switch node.BackgroundMode {
	case "on":
		eff.Policy.Background = true
		authority = true
	case "off":
		eff.Policy.Background = false
		authority = true
	}
	switch node.QuitPolicy {
	case QuitHidden, QuitApproval:
		eff.Policy.Quit = node.QuitPolicy
		authority = true
	}
	if authority {
		eff.Source = SourceAuthority
	}
	return eff
}

// SyncSettings reads the node settings and resolves them, falling back to
// the local config when the node cannot be reached.
func SyncSettings(ctx context.Context, cfg Config, c *NodeClient) (Effective, error) {
	if c == nil {
		return ResolveSettings(cfg, nil), errors.New("no node")
	}
	s, err := c.GetSettings(ctx)
	if err != nil {
		return ResolveSettings(cfg, nil), err
	}
	return ResolveSettings(cfg, &s), nil
}
