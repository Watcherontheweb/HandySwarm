package dock

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
)

// Snapshot returns the hash of a dock agent config file. The hash is the only
// thing the dock compares before and after a native UI session: a change is
// detected by hash, and the config bytes are then parsed through the adapter's
// config reader before any grant is checked.
func Snapshot(cfgBytes []byte) string {
	sum := sha256.Sum256(cfgBytes)
	return hex.EncodeToString(sum[:])
}

// FindingKind names what a revalidation finding is about.
type FindingKind string

const (
	// FindingUnreadable means the new config could not be parsed. The dock is
	// held: an unreadable config is never allowed to run (default deny).
	FindingUnreadable FindingKind = "unreadable_config"
	// FindingGrants means the granted set could not be read. The dock is held.
	FindingGrants FindingKind = "grants_unreadable"
	// FindingProviderRepoint means the config points the provider away from the
	// swarm.
	FindingProviderRepoint FindingKind = "provider_repoint"
	// FindingNewTool means the config adds a tool beyond the grants.
	FindingNewTool FindingKind = "new_tool"
	// FindingNewChannel means the config adds a channel beyond the grants.
	FindingNewChannel FindingKind = "new_channel"
	// FindingNewCapability means the config adds a capability beyond the grants.
	FindingNewCapability FindingKind = "new_capability"
	// FindingNewPermission means the config adds a permission beyond the grants.
	FindingNewPermission FindingKind = "new_permission"
)

// Finding is one reason the dock was held. It names the kind and the item; it
// never carries config values, secrets or plaintext.
type Finding struct {
	Kind FindingKind
	Name string
}

// Result is the outcome of a revalidation. Held means the dock stays disabled
// until an admin reviews the findings; nothing else lifts a hold, and no timer
// or server does.
type Result struct {
	Changed    bool
	BeforeHash string
	AfterHash  string
	Approved   Manifest
	Findings   []Finding
	Held       bool
}

// Pass reports whether the config may keep running. Only an unchanged config or
// a changed config with no findings passes.
func (r Result) Pass() bool { return !r.Held }

// DockConfig is the parsed shape of an agent config file that the revalidator
// checks. It is the only part of a config the revalidator reads.
type DockConfig struct {
	Agent        string   `json:"agent"`
	Provider     string   `json:"provider"`
	Tools        []string `json:"tools"`
	Channels     []string `json:"channels"`
	Capabilities []string `json:"capabilities"`
	Permissions  []string `json:"permissions"`
}

// ConfigReader parses the bytes of an agent config file. The dock injects the
// adapter's reader so the revalidator never reads a real home directory.
type ConfigReader interface {
	ReadConfig(raw []byte) (DockConfig, error)
}

// JSONReader is the default ConfigReader: it parses the config bytes as JSON.
type JSONReader struct{}

// ReadConfig parses raw into a DockConfig.
func (JSONReader) ReadConfig(raw []byte) (DockConfig, error) {
	var c DockConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		return DockConfig{}, err
	}
	if strings.TrimSpace(c.Agent) == "" {
		return DockConfig{}, ErrUnreadableConfig
	}
	return c, nil
}

// ErrUnreadableConfig is returned by a config reader when the bytes are not a
// usable agent config. It carries no config content.
var ErrUnreadableConfig = &unreadableConfigError{}

type unreadableConfigError struct{}

func (*unreadableConfigError) Error() string { return "dock: config is unreadable" }

// DockGrants is what SkeinWorks has granted an adapter. Anything in a config
// that is not here is beyond the grants and holds the dock.
type DockGrants struct {
	Provider     string
	Tools        []string
	Channels     []string
	Capabilities []string
	Permissions  []string
}

// GrantSource returns the grants for an agent. The dock injects it so the
// revalidator never reaches into a store or a real home directory.
type GrantSource interface {
	GrantsFor(agent string) (DockGrants, error)
}

// DockGrantSourceFunc adapts a function to GrantSource.
type DockGrantSourceFunc func(agent string) (DockGrants, error)

// GrantsFor calls f.
func (f DockGrantSourceFunc) GrantsFor(agent string) (DockGrants, error) { return f(agent) }

// ErrNoDockGrants is returned by a grant source that cannot read the grants.
var ErrNoDockGrants = &dockGrantsError{}

type dockGrantsError struct{}

func (*dockGrantsError) Error() string { return "dock: grants are not readable" }

// Revalidate compares the dock agent config before and after a native UI
// session. The change is detected by hash; the new config is parsed through the
// adapter's config reader; any change that points the provider away from the
// swarm or adds a tool, channel, capability or permission beyond the SkeinWorks
// grants is flagged and the dock is held disabled until an admin reviews. An
// unchanged config passes. The approved manifest is carried into the result so
// the admin review shows what was approved; the grants parameter carries what
// was granted.
func Revalidate(before, after []byte, approved Manifest, grants GrantSource, reader ConfigReader) Result {
	res := Result{BeforeHash: Snapshot(before), AfterHash: Snapshot(after), Approved: approved}
	if res.BeforeHash == res.AfterHash {
		return res
	}
	res.Changed = true
	cfg, err := reader.ReadConfig(after)
	if err != nil {
		res.Held = true
		res.Findings = append(res.Findings, Finding{Kind: FindingUnreadable, Name: "config"})
		return res
	}
	gr, err := grants.GrantsFor(cfg.Agent)
	if err != nil {
		res.Held = true
		res.Findings = append(res.Findings, Finding{Kind: FindingGrants, Name: cfg.Agent})
		return res
	}
	res.Findings = append(res.Findings, diffDockConfig(gr, cfg)...)
	res.Held = len(res.Findings) > 0
	return res
}

func diffDockConfig(gr DockGrants, cfg DockConfig) []Finding {
	var out []Finding
	if cfg.Provider != gr.Provider {
		out = append(out, Finding{Kind: FindingProviderRepoint, Name: "provider"})
	}
	for _, t := range dockSortedUnique(cfg.Tools) {
		if !dockHasString(gr.Tools, t) {
			out = append(out, Finding{Kind: FindingNewTool, Name: t})
		}
	}
	for _, c := range dockSortedUnique(cfg.Channels) {
		if !dockHasString(gr.Channels, c) {
			out = append(out, Finding{Kind: FindingNewChannel, Name: c})
		}
	}
	caps := Capabilities(gr.Capabilities, cfg.Capabilities)
	for _, c := range dockSortedUnique(cfg.Capabilities) {
		if !caps.Allows(c) {
			out = append(out, Finding{Kind: FindingNewCapability, Name: c})
		}
	}
	for _, p := range dockSortedUnique(cfg.Permissions) {
		if !dockHasString(gr.Permissions, p) {
			out = append(out, Finding{Kind: FindingNewPermission, Name: p})
		}
	}
	return out
}

func dockHasString(list []string, name string) bool {
	for _, v := range list {
		if v == name {
			return true
		}
	}
	return false
}

func dockSortedUnique(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
