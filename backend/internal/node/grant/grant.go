// Package grant holds the pure policy rules for agent capability grants: the
// scope shape every node canonicalises the same way, and the power-reducing
// verifier of plan 6.4a. It does no I/O, reads no clock, and imports neither
// fold nor authlog, so the fold may call it.
package grant

import (
	"skeinworks/shim/internal/node/canon"
)

// Scope is the capability scope of an agent grant. Every field takes part in
// the canonical JSON of the scope, so two nodes that hold the same scope hold
// the same bytes.
type Scope struct {
	// ExpiresAtMs is the millisecond the grant dies at. The verifier only
	// compares it as a number; it never reads a clock.
	ExpiresAtMs int64 `json:"expires_at_ms"`
	// MaxCalls is how many calls the grant still allows.
	MaxCalls int64 `json:"max_calls"`
	// Network switches the network capability on.
	Network bool `json:"network"`
	// Sending switches the sending capability on.
	Sending bool `json:"sending"`
	// PathPrefix is the canonical relative directory the grant may touch.
	// Empty means the grant holds no path capability at all.
	PathPrefix string `json:"path_prefix"`

	// The six capability sets. A reduce may only delete elements from them.
	Tools        []string `json:"tools"`
	Patterns     []string `json:"patterns"`
	Fqdns        []string `json:"fqdns"`
	URLs         []string `json:"urls"`
	Repositories []string `json:"repositories"`
	Recipients   []string `json:"recipients"`

	// ToolCall, when set, limits the grant to exactly one tool call shape
	// (G5-30): the tool, its canonical argv, the agent member (empty for a
	// person's own turn), the workspace root and the approval option. A
	// reduce may keep it unchanged or drop it, never edit it.
	ToolCall *ToolScope `json:"tool_call,omitempty"`
}

// Normalized returns a copy of the scope with every set sorted, de-duplicated
// and never nil, so two scopes that grant the same power compare equal.
func (s Scope) Normalized() Scope {
	out := s
	out.Tools = normalizeSet(s.Tools)
	out.Patterns = normalizeSet(s.Patterns)
	out.Fqdns = normalizeSet(s.Fqdns)
	out.URLs = normalizeSet(s.URLs)
	out.Repositories = normalizeSet(s.Repositories)
	out.Recipients = normalizeSet(s.Recipients)
	return out
}

// Canonical returns the canonical JSON bytes of the scope through canon, so
// every node hashes a scope the same way.
func (s Scope) Canonical() ([]byte, error) {
	return canon.Marshal(s.Normalized())
}

// setPair is one capability set of the old scope and of the new one.
type setPair struct {
	name string
	old  []string
	next []string
}

// setPairs lists the six capability sets in a fixed order.
func setPairs(old, next Scope) []setPair {
	return []setPair{
		{name: "tools", old: old.Tools, next: next.Tools},
		{name: "patterns", old: old.Patterns, next: next.Patterns},
		{name: "fqdns", old: old.Fqdns, next: next.Fqdns},
		{name: "urls", old: old.URLs, next: next.URLs},
		{name: "repositories", old: old.Repositories, next: next.Repositories},
		{name: "recipients", old: old.Recipients, next: next.Recipients},
	}
}

// normalizeSet returns a sorted, de-duplicated copy of in, never nil.
func normalizeSet(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sortStrings(out)
	return out
}

// sortStrings sorts in place. It is a thin wrapper so the sorting rule lives in
// one place.
func sortStrings(in []string) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && in[j] < in[j-1]; j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

// addedElements returns the sorted elements of next that old does not hold.
// An edited element shows up here as an added element, which is what lets the
// verifier refuse an edit and allow only a deletion.
func addedElements(old, next []string) []string {
	known := make(map[string]struct{}, len(old))
	for _, v := range old {
		known[v] = struct{}{}
	}
	out := []string{}
	for _, v := range next {
		if _, ok := known[v]; ok {
			continue
		}
		known[v] = struct{}{}
		out = append(out, v)
	}
	sortStrings(out)
	return out
}

// anySetSet reports whether at least one capability set of s holds an element.
func anySetSet(s Scope) bool {
	for _, p := range setPairs(s, s) {
		if len(p.old) > 0 {
			return true
		}
	}
	return false
}

// allSetsEmpty reports whether every capability set of s is empty.
func allSetsEmpty(s Scope) bool {
	for _, p := range setPairs(s, s) {
		if len(p.old) > 0 {
			return false
		}
	}
	return true
}

// capabilityEmptied reports whether the new scope empties a set that bounds a
// capability the new scope still switches on. Network is bounded by the fqdns
// and urls sets; sending by the recipients set. Emptying such a set would leave
// the capability on with nothing to bound it, which is not a reduction.
func capabilityEmptied(old, next Scope) bool {
	if next.Network && len(next.Fqdns) == 0 && len(next.URLs) == 0 {
		if len(old.Fqdns) > 0 || len(old.URLs) > 0 {
			return true
		}
	}
	if next.Sending && len(next.Recipients) == 0 && len(old.Recipients) > 0 {
		return true
	}
	return false
}

// ToolScope is the one call shape a tool grant covers.
type ToolScope struct {
	Tool   string   `json:"tool"`
	Argv   []string `json:"argv"`
	Agent  string   `json:"agent"`
	Root   string   `json:"root"`
	Option string   `json:"option"`
}

// Equal reports whether two tool scopes cover the same call shape.
func (t *ToolScope) Equal(o *ToolScope) bool {
	if t == nil || o == nil {
		return t == o
	}
	if t.Tool != o.Tool || t.Agent != o.Agent || t.Root != o.Root || t.Option != o.Option || len(t.Argv) != len(o.Argv) {
		return false
	}
	for i := range t.Argv {
		if t.Argv[i] != o.Argv[i] {
			return false
		}
	}
	return true
}
