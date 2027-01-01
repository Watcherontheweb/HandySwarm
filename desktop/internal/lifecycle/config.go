// Package lifecycle holds the desktop shell's pure-Go logic: starting and
// stopping the local skein-node child, the background/tray close policy, the
// loopback proxy that puts the node's web UI inside the native window, and
// start-at-login descriptors. It builds and tests on every OS without CGo.
package lifecycle

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Device tiers, matching the device registration tiers in the plan.
const (
	TierMinorUsed = "minor-used"
	TierPersonal  = "personal"
	TierShared    = "shared"
)

// Quit policies for a device with background mode ON (tray spec section 3).
const (
	QuitAllowed  = "allowed"  // Quit is shown and exits (adult devices)
	QuitHidden   = "hidden"   // Quit is not offered; quit requests become hide
	QuitApproval = "approval" // Quit is shown but needs a guardian approval
)

// NodeConfig describes how the shell reaches or starts the local node.
type NodeConfig struct {
	// URL attaches to a node GUI that is already running (loopback only).
	// When set, the shell never starts or stops a node.
	URL string `json:"url,omitempty"`
	// Binary is the skein-node executable. Empty means "skein-node" beside
	// the desktop executable, then on PATH. The node is started only when
	// State, Socket and SigningHost are all set.
	Binary      string   `json:"binary,omitempty"`
	State       string   `json:"state,omitempty"`
	Socket      string   `json:"socket,omitempty"`
	SigningHost string   `json:"signing_host,omitempty"`
	Dist        string   `json:"dist,omitempty"`
	ExtraArgs   []string `json:"extra_args,omitempty"`
	// Port is the loopback GUI port for the child. 0 picks a free port.
	Port int `json:"port,omitempty"`
}

// Config is the desktop shell's local settings file.
type Config struct {
	Node NodeConfig `json:"node"`
	// DeviceTier decides the defaults when BackgroundMode is unset.
	DeviceTier string `json:"device_tier,omitempty"`
	// BackgroundMode: when ON, closing the window hides it to the tray.
	BackgroundMode *bool `json:"background_mode,omitempty"`
	// QuitPolicy: allowed, hidden or approval. Empty picks the tier default.
	QuitPolicy string `json:"quit_policy,omitempty"`
	// StartHidden opens no window at start (used by start-at-login).
	StartHidden bool `json:"start_hidden,omitempty"`
	// StartOnLogin is the local fallback for the start-at-login preference
	// when the node has no stored value.
	StartOnLogin bool `json:"start_on_login,omitempty"`
}

// LoadConfig reads path. A missing file gives the zero Config and no error.
func LoadConfig(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("config %s: %w", filepath.Base(path), err)
	}
	return c, c.Validate()
}

// Validate checks tier, quit policy and loopback rules.
func (c Config) Validate() error {
	switch c.DeviceTier {
	case "", TierMinorUsed, TierPersonal, TierShared:
	default:
		return fmt.Errorf("unknown device_tier %q", c.DeviceTier)
	}
	switch c.QuitPolicy {
	case "", QuitAllowed, QuitHidden, QuitApproval:
	default:
		return fmt.Errorf("unknown quit_policy %q", c.QuitPolicy)
	}
	if c.Node.URL != "" {
		if _, err := LoopbackURL(c.Node.URL); err != nil {
			return err
		}
	}
	if c.Node.Port < 0 || c.Node.Port > 65535 {
		return fmt.Errorf("node.port %d out of range", c.Node.Port)
	}
	return nil
}

// Policy resolves background mode and quit policy, applying tier defaults:
// minor-used devices default to background ON with Quit hidden; personal and
// shared devices default to OFF.
func (c Config) Policy() Policy {
	minor := c.DeviceTier == TierMinorUsed
	bg := minor
	if c.BackgroundMode != nil {
		bg = *c.BackgroundMode
	}
	qp := c.QuitPolicy
	if qp == "" {
		if minor {
			qp = QuitHidden
		} else {
			qp = QuitAllowed
		}
	}
	return Policy{Background: bg, Quit: qp}
}

// LoopbackURL parses raw and requires http on a loopback host.
func LoopbackURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("bad node url: %w", err)
	}
	if u.Scheme != "http" {
		return nil, errors.New("node url must be http on loopback")
	}
	host := u.Hostname()
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, errors.New("node url must be loopback (127.0.0.1, ::1 or localhost)")
		}
	}
	if u.Port() == "" {
		return nil, errors.New("node url needs a port")
	}
	return u, nil
}

// DefaultConfigPath is <user config dir>/SkeinWorks/desktop.json.
func DefaultConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "SkeinWorks", "desktop.json"), nil
}
