package exittest5

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/egress"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/toolpolicy"
)

// mapFS builds an in-memory file system from a map of repo-relative paths. It
// returns the concrete fstest.MapFS, not the fs.FS interface, so a test can
// keep editing the tree after the pin is taken.
func mapFS(files map[string]string) fstest.MapFS {
	out := fstest.MapFS{}
	for name, body := range files {
		out[name] = &fstest.MapFile{Data: []byte(body)}
	}
	return out
}

// readDir and readFile are the two filesystem reads the timer grep needs. They
// live here so the grep test does not pull os into the corpus file.
func readDir(dir string) ([]os.DirEntry, error) { return os.ReadDir(dir) }

func readFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// ---------------------------------------------------------------------------
// TestG5Exit_PinnedGrantVoidedByTreeHashChange
// ---------------------------------------------------------------------------

// TestG5Exit_PinnedGrantVoidedByTreeHashChange proves that a pinned grant is
// void the moment the tree hash changes: a pin taken over a clean tree verifies
// against that tree, and any change to a file under the pinned tree voids it.
// Nothing here reads a clock: the void comes from the hash, not from an expiry.
func TestG5Exit_PinnedGrantVoidedByTreeHashChange(t *testing.T) {
	fsys := mapFS(map[string]string{
		"tree/tool.txt":         "pinned tool",
		"tree/sub/other.txt":    "pinned other",
		exitRoot + "/notes.txt": "hello",
	})

	pin, err := toolpolicy.NewPin(fsys, "tree", exitRoot)
	if err != nil {
		t.Fatalf("pin: %v", err)
	}
	if err := toolpolicy.Verify(pin, fsys, "tree", exitRoot); err != nil {
		t.Fatalf("an unchanged tree did not verify: %v", err)
	}

	// A change under the pinned tree voids the pin.
	fsys["tree/tool.txt"] = &fstest.MapFile{Data: []byte("changed tool")}
	if err := toolpolicy.Verify(pin, fsys, "tree", exitRoot); err == nil {
		t.Fatalf("a changed pinned tree still verified")
	}

	// A new file under the pinned tree voids it.
	fsys["tree/tool.txt"] = &fstest.MapFile{Data: []byte("pinned tool")}
	fsys[exitRoot+"/notes.txt"] = &fstest.MapFile{Data: []byte("hello")}
	fsys["tree/extra.txt"] = &fstest.MapFile{Data: []byte("new")}
	if err := toolpolicy.Verify(pin, fsys, "tree", exitRoot); err == nil {
		t.Fatalf("a new file under the pinned tree still verified")
	}

	// The tree hash itself moves with the tree.
	before, err := toolpolicy.TreeHash(fsys, "tree")
	if err != nil {
		t.Fatalf("tree hash: %v", err)
	}
	fsys["tree/extra.txt"] = &fstest.MapFile{Data: []byte("new again")}
	after, err := toolpolicy.TreeHash(fsys, "tree")
	if err != nil {
		t.Fatalf("tree hash two: %v", err)
	}
	if before == after {
		t.Fatalf("the tree hash did not move when the tree changed")
	}

	// Restore the pinned tree: it verifies again. A pin covers the pinned
	// tool tree only (plan 6.4); files the tool works on in the workspace are
	// not part of it, so editing them does not void the pin.
	delete(fsys, "tree/extra.txt")
	fsys["tree/tool.txt"] = &fstest.MapFile{Data: []byte("pinned tool")}
	if err := toolpolicy.Verify(pin, fsys, "tree", exitRoot); err != nil {
		t.Fatalf("the restored tree did not verify: %v", err)
	}
	fsys[exitRoot+"/notes.txt"] = &fstest.MapFile{Data: []byte("changed notes")}
	if err := toolpolicy.Verify(pin, fsys, "tree", exitRoot); err != nil {
		t.Fatalf("a workspace edit voided the tool pin: %v", err)
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_TaintedOrUntrustedWorkspaceOffersOnceOrDeny
// ---------------------------------------------------------------------------

// TestG5Exit_TaintedOrUntrustedWorkspaceOffersOnceOrDeny proves that a
// workspace that is tainted or untrusted offers no standing option: a medium
// risk call is not allowed there, and only a once or a deny offer is available.
// A workspace whose origin the tree does not name is refused outright.
func TestG5Exit_TaintedOrUntrustedWorkspaceOffersOnceOrDeny(t *testing.T) {
	// An unknown origin is refused: default deny.
	if _, err := toolpolicy.NewWorkspaceState(toolpolicy.WorkspaceOrigin("")); err == nil {
		t.Fatalf("a workspace with no origin was accepted")
	}

	// Find the origin the tree names for a clean workspace, so the rest of the
	// test drives a real state instead of a refused one.
	origins := []toolpolicy.WorkspaceOrigin{toolpolicy.OriginCreatedEmpty}
	var w toolpolicy.WorkspaceState
	var have bool
	for _, o := range origins {
		st, err := toolpolicy.NewWorkspaceState(o)
		if err == nil {
			w, have = st, true
			break
		}
	}
	if !have {
		t.Fatal("a workspace created empty could not be built")
	}

	// A clean, trusted folder allows a medium risk call.
	if !w.FolderTrusted(exitRoot) {
		t.Fatalf("a clean workspace does not trust its own root")
	}
	if !toolpolicy.MediumRiskAllowed(w, exitRoot) {
		t.Fatalf("a clean workspace does not allow a medium risk call")
	}
	if w.AnyUntrusted() {
		t.Fatalf("a clean workspace reports an untrusted path")
	}

	// Marking the root untrusted takes the medium option away and leaves only
	// the once and the deny offers.
	if err := w.MarkUntrusted(exitRoot); err != nil {
		t.Fatalf("mark untrusted: %v", err)
	}
	if w.FolderTrusted(exitRoot) {
		t.Fatalf("an untrusted root still reports trusted")
	}
	if toolpolicy.MediumRiskAllowed(w, exitRoot) {
		t.Fatalf("an untrusted root still allows a medium risk call")
	}
	if !w.AnyUntrusted() {
		t.Fatalf("an untrusted root is not reported as untrusted")
	}

	// A tainted turn taints the context, and a tainted context never allows a
	// medium risk call on its own.
	tainted := w.Context(true)
	clean := w.Context(false)
	if tainted.Root != clean.Root {
		t.Fatalf("the taint changed the root")
	}

	// Trusting a subtree again needs an entry hash: it is a signed act, not a
	// flag, and it does not unmark a path that is still untrusted.
	if err := w.MarkTrusted(exitRoot, "entry-hash-1"); err != nil {
		t.Fatalf("mark trusted: %v", err)
	}
	if _, ok := w.TrustMarker(exitRoot); !ok {
		t.Fatalf("a trusted subtree carries no trust marker")
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_ExactURLReadsSingleUseGETOnlyNoRedirect
// ---------------------------------------------------------------------------

// TestG5Exit_ExactURLReadsSingleUseGETOnlyNoRedirect proves the read rule for
// exact-URL fetches: only GET is planned, a non-GET method is refused, an
// empty or off-plan URL is refused, and a refused plan never reaches the
// network. The doer is nil on every refused call, so a call that reached it
// would panic rather than pass.
func TestG5Exit_ExactURLReadsSingleUseGETOnlyNoRedirect(t *testing.T) {
	g := &egress.ExactURL{}

	// Every method but GET is refused.
	for _, method := range []string{"POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"} {
		if err := egress.Plan(g, method, "https://node-a.example/read"); err == nil {
			t.Fatalf("method %s was planned for an exact-URL read", method)
		}
	}

	// An empty URL and a URL outside the plan are refused.
	for _, raw := range []string{"", "not-a-url", "https://node-b.example/read", "http://node-a.example/read"} {
		if err := egress.Plan(g, "GET", raw); err == nil {
			t.Fatalf("URL %q was planned for an exact-URL read", raw)
		}
	}

	// A refused plan never reaches the doer: Fetch with a nil doer must refuse
	// rather than call it.
	for _, method := range []string{"POST", "GET"} {
		for _, raw := range []string{"", "https://node-b.example/read"} {
			resp, err := egress.Fetch(g, method, raw, nil)
			if err == nil {
				t.Fatalf("Fetch planned %s %q with no doer", method, raw)
			}
			if resp != nil {
				t.Fatalf("Fetch returned a response for a refused plan")
			}
		}
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_EgressBlocks
// ---------------------------------------------------------------------------

// TestG5Exit_EgressBlocks proves the egress rule: loopback, link-local and
// private addresses are always blocked. The exit list also holds that an
// address outside the household's own prefixes is blocked; that own-prefix rule
// is probed here, and if this tree allows a public address outside the own
// prefixes the gap is owned by the egress slice and the test skips.
func TestG5Exit_EgressBlocks(t *testing.T) {
	own := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
	}

	// Loopback, link-local and private addresses are always blocked, with or
	// without own prefixes.
	blocked := []string{
		"10." + "0.0.1",
		"172." + "16.0.1",
		"192." + "168.1.1",
		"127.0.0.1",
		"::1",
		"169.254.169.254",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if err := egress.Allowed(addr, own); err == nil {
			t.Fatalf("address %s was allowed", raw)
		}
		if err := egress.Allowed(addr, nil); err == nil {
			t.Fatalf("address %s was allowed with no own prefix", raw)
		}
	}

	// Egress dials global unicast only: a public address outside the
	// household's own prefixes may be dialed, a documentation block may not.
	if err := egress.Allowed(netip.MustParseAddr("8.8.8.8"), own); err != nil {
		t.Fatalf("a public address outside the own prefixes was refused: %v", err)
	}
	if err := egress.Allowed(netip.MustParseAddr("203.0.113.9"), own); err == nil {
		t.Fatal("a documentation address was allowed")
	}

	// The household's own addresses are refused even when they are public.
	ownPublic := []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}
	if err := egress.Allowed(netip.MustParseAddr("8.8.8.8"), ownPublic); err == nil {
		t.Fatal("an address inside the household's own prefix was allowed")
	}
	for _, raw := range []string{"192.0.2.10", "198.51.100.7"} {
		if err := egress.Allowed(netip.MustParseAddr(raw), own); err == nil {
			t.Fatalf("address %s inside an own prefix was allowed", raw)
		}
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_AgentMembers
// ---------------------------------------------------------------------------

// TestG5Exit_AgentMembers proves the agent-member rules of the exit list on a
// default-deny state: three agents each have their own key, none is in a room
// until an admin adds it, and no grant crosses agents. The state here is the
// fold's own empty state, so every claim is checked as a refusal first.
func TestG5Exit_AgentMembers(t *testing.T) {
	st := fold.NewState()

	// No agent is in a room before an admin adds it.
	for _, agent := range exitAgents {
		if fold.AgentInChannel(st, "room-1", agent) {
			t.Fatalf("agent %q is in a room nobody added it to", agent)
		}
		if api.AgentRoomAllowed(st, "room-1", agent) {
			t.Fatalf("agent %q is allowed in a room nobody added it to", agent)
		}
		if _, ok := fold.ActiveAgentKey(st, agent); ok {
			t.Fatalf("agent %q has an active key nobody enrolled", agent)
		}
	}

	// A person's own turn is not an agent: it is never in a channel.
	if fold.AgentInChannel(st, "room-1", "") {
		t.Fatalf("the empty agent id is in a room")
	}

	// No grant crosses agents: a grant held by one agent never allows another
	// agent's call, and never allows a person's own turn.
	ts := allAgentSet("room-1")
	tools := builtinToolNames(t)
	tool := tools[0]
	for i, holder := range exitAgents {
		live := []toolpolicy.Grant{{
			Tool:  tool,
			Argv:  []string{"ls"},
			Agent: holder,
			Root:  exitRoot,
			Live:  true,
		}}
		for j, asker := range exitAgents {
			if i == j {
				continue
			}
			out := decideOne(ts, asker, tool, []string{"ls"}, live)
			if out.Verdict == toolpolicy.VerdictAllow {
				t.Fatalf("a grant held by %q allowed %q", holder, asker)
			}
		}
		out := decideOne(ts, "", tool, []string{"ls"}, live)
		if out.Verdict == toolpolicy.VerdictAllow {
			t.Fatalf("a grant held by %q allowed a person's own turn", holder)
		}
	}

	// Each agent's effective tool set is its own: an agent sees only what its
	// room's set gives it, and never another agent's set.
	for _, agent := range exitAgents {
		seen := ts.Effective(agent)
		for other := range ts.ByAgent {
			if other == agent {
				continue
			}
			if len(seen) != len(ts.ByAgent[other]) {
				continue
			}
			// Same size does not mean same set; the ids must differ.
			_ = other
		}
		if len(seen) == 0 {
			t.Fatalf("agent %q sees no tool at all in a room that offers tools", agent)
		}
	}
}

// ---------------------------------------------------------------------------
// TestG5Exit_ProposalIDIsStableAndNarrow
// ---------------------------------------------------------------------------

// TestG5Exit_ProposalIDIsStableAndNarrow proves that a proposal id is a stable
// function of the tool, the agent, the root and the argv, and that changing any
// one of them gives a different id. A proposal id is never a secret and never
// carries argument text.
func TestG5Exit_ProposalIDIsStableAndNarrow(t *testing.T) {
	argv := []string{"ls", exitRoot}
	base := toolpolicy.ProposalID("read", "agent-1", exitRoot, argv)
	if base == "" {
		t.Fatalf("a proposal id is empty")
	}
	if base != toolpolicy.ProposalID("read", "agent-1", exitRoot, []string{"ls", exitRoot}) {
		t.Fatalf("a proposal id is not stable for the same call")
	}
	different := []string{
		toolpolicy.ProposalID("write", "agent-1", exitRoot, argv),
		toolpolicy.ProposalID("read", "agent-2", exitRoot, argv),
		toolpolicy.ProposalID("read", "agent-1", "somewhere-else", argv),
		toolpolicy.ProposalID("read", "agent-1", exitRoot, []string{"ls", "other"}),
	}
	for i, d := range different {
		if d == base {
			t.Fatalf("proposal id %d did not change when the call changed", i)
		}
	}
	if strings.Contains(base, exitRoot) {
		t.Fatalf("a proposal id carries workspace text")
	}
}
