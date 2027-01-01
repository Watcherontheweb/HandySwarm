// G5-25: the node's live tool grants. A grant the owner signed through the
// tool-grant routes folds as grant.issue with a tool scope; this file turns the
// folded scopes into the toolpolicy.Grant list Decide matches against.
//
// A grant is live when it carries a tool scope, is not revoked, has not expired
// at the node's clock, and has been used fewer times than its call cap. Use is
// counted on this node in memory: a restart forgets the count, which can only
// shorten nothing and is bounded by the grant's own expiry.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/grant"
	"skeinworks/shim/internal/node/toolpolicy"
)

// toolScopeOf reads a folded scope as a tool grant: a grant.Scope carrying a
// tool call shape (G5-30). Any other scope is not a tool grant.
func toolScopeOf(canonical []byte) (grant.ToolScope, int, bool) {
	var sc grant.Scope
	if err := json.Unmarshal(canonical, &sc); err != nil || sc.ToolCall == nil || sc.ToolCall.Tool == "" || sc.MaxCalls < 1 {
		return grant.ToolScope{}, 0, false
	}
	return *sc.ToolCall, int(sc.MaxCalls), true
}

// liveGrant is one live tool grant and the fold id it came from.
type liveGrant struct {
	id    string
	grant toolpolicy.Grant
}

// liveToolGrantsWithIDs lists the live tool grants of st at nowMs, in grant id
// order. used maps a grant id to the calls already spent on this node.
func liveToolGrantsWithIDs(st *fold.State, nowMs int64, used map[string]int) []liveGrant {
	if st == nil {
		return []liveGrant{}
	}
	revoked := func(id string) bool {
		rec := st.Grants[id]
		return rec != nil && rec.RevokedIn != ""
	}
	scope := func(id string) (fold.GrantScope, bool) { return fold.GrantScopeOf(st, id) }
	return liveToolGrantsFrom(fold.GrantScopeList(st), scope, revoked, nowMs, used)
}

// liveToolGrantsFrom is the rule itself over plain inputs: the grant ids, each
// id's folded scope, each id's revocation, the clock and the use counts.
func liveToolGrantsFrom(ids []string, scope func(string) (fold.GrantScope, bool), revoked func(string) bool, nowMs int64, used map[string]int) []liveGrant {
	out := []liveGrant{}
	ids = append([]string(nil), ids...)
	sort.Strings(ids)
	for _, id := range ids {
		sc, ok := scope(id)
		if !ok {
			continue
		}
		ts, calls, ok := toolScopeOf(sc.Canonical)
		if !ok {
			continue
		}
		if ts.Option == toolpolicy.OptionDeny || revoked(id) {
			continue
		}
		if sc.ExpiresAtMs <= 0 || nowMs >= sc.ExpiresAtMs {
			continue
		}
		if used[id] >= calls {
			continue
		}
		out = append(out, liveGrant{id: id, grant: toolpolicy.Grant{
			Tool:  ts.Tool,
			Argv:  append([]string(nil), ts.Argv...),
			Agent: ts.Agent,
			Root:  ts.Root,
			Live:  true,
		}})
	}
	return out
}

// liveToolGrants is liveToolGrantsWithIDs without the ids.
func liveToolGrants(st *fold.State, nowMs int64, used map[string]int) []toolpolicy.Grant {
	lg := liveToolGrantsWithIDs(st, nowMs, used)
	out := make([]toolpolicy.Grant, 0, len(lg))
	for _, g := range lg {
		out = append(out, g.grant)
	}
	return out
}

// grantUse is the node's per-grant call counter.
type grantUse struct {
	mu   sync.Mutex
	path string
	used map[string]int
}

// snapshot copies the counts.
func (u *grantUse) snapshot() map[string]int {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make(map[string]int, len(u.used))
	for k, v := range u.used {
		out[k] = v
	}
	return out
}

// bump counts one call against id.
func (u *grantUse) bump(id string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.used == nil {
		u.used = map[string]int{}
	}
	u.used[id]++
	u.saveLocked()
}

// openGrantUse builds a grantUse counter backed by an atomic 0600 JSON file.
func openGrantUse(path string) *grantUse {
	u := &grantUse{}
	u.AttachFile(path)
	return u
}

// AttachFile binds the counter to path and reloads any persisted use counts.
func (u *grantUse) AttachFile(path string) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.path = path
	u.used = map[string]int{}
	if path == "" {
		return
	}
	var m map[string]int
	if benchReadJSON(path, &m) && m != nil {
		u.used = m
	}
}

// DetachFile stops persisting mutations to disk.
func (u *grantUse) DetachFile() {
	if u == nil {
		return
	}
	u.mu.Lock()
	u.path = ""
	u.mu.Unlock()
}

func (u *grantUse) saveLocked() {
	if u.path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(u.path), 0o700)
	raw, err := json.Marshal(u.used)
	if err != nil {
		return
	}
	_ = benchWriteAtomic(u.path, append(raw, '\n'))
}

// spend finds the one live grant that allowed req and counts it. Decide does
// not say which grant matched, so each live grant is tried alone; Decide is
// pure, so this is the same decision again.
func (u *grantUse) spend(lg []liveGrant, req toolpolicy.Request, set toolpolicy.ToolSet) {
	for _, g := range lg {
		out := toolpolicy.Decide(req, set, []toolpolicy.Grant{g.grant})
		if out.Verdict == toolpolicy.VerdictAllow && hasReason(out.Reasons, toolpolicy.ReasonLiveGrant) {
			u.bump(g.id)
			return
		}
	}
}

func hasReason(rs []string, r string) bool {
	for _, x := range rs {
		if x == r {
			return true
		}
	}
	return false
}

// nodeGrantUse is the node's one counter.
var nodeGrantUse = &grantUse{}

// nodeGrantSource is the node's grant list and its spending Decide, built over
// the node's fold state and clock.
type nodeGrantSource struct {
	state func() *fold.State
	clock func() int64
	use   *grantUse
}

func (g nodeGrantSource) st() *fold.State {
	if g.state == nil {
		return nil
	}
	return g.state()
}

// Grants is the live grant list Decide matches against.
func (g nodeGrantSource) Grants() []toolpolicy.Grant {
	return append(liveToolGrants(g.st(), g.clock(), g.use.snapshot()), liveClickGrants()...)
}

// Decide is toolpolicy.Decide that counts the grant an allow spent.
func (g nodeGrantSource) Decide(req toolpolicy.Request, set toolpolicy.ToolSet, grants []toolpolicy.Grant) toolpolicy.Outcome {
	out := toolpolicy.Decide(req, set, grants)
	if out.Verdict == toolpolicy.VerdictAllow && hasReason(out.Reasons, toolpolicy.ReasonLiveGrant) {
		g.use.spend(liveToolGrantsWithIDs(g.st(), g.clock(), g.use.snapshot()), req, set)
	}
	return out
}
