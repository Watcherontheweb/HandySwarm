package dock

import (
	"strings"
	"testing"
)

func revalidateGrants() DockGrants {
	return DockGrants{
		Provider:     "swarm",
		Tools:        []string{"read_file"},
		Channels:     []string{"household"},
		Capabilities: []string{AdapterPermission},
		Permissions:  []string{"chat.send"},
	}
}

func revalidateStaticGrants(g DockGrants, err error) GrantSource {
	return DockGrantSourceFunc(func(string) (DockGrants, error) { return g, err })
}

func revalidateCfgJSON(agent, provider string, tools, channels, caps, perms []string) []byte {
	var b strings.Builder
	b.WriteString(`{"agent":"`)
	b.WriteString(agent)
	b.WriteString(`","provider":"`)
	b.WriteString(provider)
	b.WriteString(`"`)
	revalidateWriteList(&b, "tools", tools)
	revalidateWriteList(&b, "channels", channels)
	revalidateWriteList(&b, "capabilities", caps)
	revalidateWriteList(&b, "permissions", perms)
	b.WriteString("}")
	return []byte(b.String())
}

func revalidateWriteList(b *strings.Builder, key string, vals []string) {
	if len(vals) == 0 {
		return
	}
	b.WriteString(`,"`)
	b.WriteString(key)
	b.WriteString(`":[`)
	for i, v := range vals {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"`)
		b.WriteString(v)
		b.WriteString(`"`)
	}
	b.WriteString("]")
}

func revalidateHasKind(fs []Finding, k FindingKind) bool {
	for _, f := range fs {
		if f.Kind == k {
			return true
		}
	}
	return false
}

func revalidateBase() []byte {
	return revalidateCfgJSON("agent-1", "swarm",
		[]string{"read_file"}, []string{"household"},
		[]string{AdapterPermission}, []string{"chat.send"})
}

func TestG3Dock_UnchangedPasses(t *testing.T) {
	before := revalidateBase()
	after := revalidateBase()
	res := Revalidate(before, after, Manifest{}, revalidateStaticGrants(revalidateGrants(), nil), JSONReader{})
	if res.Changed {
		t.Fatalf("unchanged config reported as changed")
	}
	if res.Held || !res.Pass() {
		t.Fatalf("unchanged config must pass, held=%v", res.Held)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("unchanged config must have no findings, got %v", res.Findings)
	}
	if res.BeforeHash != res.AfterHash {
		t.Fatalf("unchanged config must hash the same")
	}
}

func TestG3Dock_ProviderRepointFlagged(t *testing.T) {
	before := revalidateBase()
	after := revalidateCfgJSON("agent-1", "elsewhere.example",
		[]string{"read_file"}, []string{"household"},
		[]string{AdapterPermission}, []string{"chat.send"})
	res := Revalidate(before, after, Manifest{}, revalidateStaticGrants(revalidateGrants(), nil), JSONReader{})
	if !res.Changed {
		t.Fatalf("provider repoint must be detected as a change")
	}
	if !revalidateHasKind(res.Findings, FindingProviderRepoint) {
		t.Fatalf("provider repoint must be flagged, got %v", res.Findings)
	}
	if !res.Held {
		t.Fatalf("provider repoint must hold the dock")
	}
}

func TestG3Dock_NewToolFlagged(t *testing.T) {
	before := revalidateBase()
	after := revalidateCfgJSON("agent-1", "swarm",
		[]string{"read_file", "write_file"}, []string{"household"},
		[]string{AdapterPermission}, []string{"chat.send"})
	res := Revalidate(before, after, Manifest{}, revalidateStaticGrants(revalidateGrants(), nil), JSONReader{})
	if !revalidateHasKind(res.Findings, FindingNewTool) {
		t.Fatalf("new tool must be flagged, got %v", res.Findings)
	}
	if !res.Held {
		t.Fatalf("new tool must hold the dock")
	}
}

func TestG3Dock_HarmlessChangePasses(t *testing.T) {
	before := revalidateBase()
	// A whitespace-only difference changes the hash but not the parsed config.
	after := append([]byte(" "), before...)
	res := Revalidate(before, after, Manifest{}, revalidateStaticGrants(revalidateGrants(), nil), JSONReader{})
	if !res.Changed {
		t.Fatalf("whitespace change must be detected as a change")
	}
	if res.Held || !res.Pass() {
		t.Fatalf("harmless change must pass, held=%v findings=%v", res.Held, res.Findings)
	}
}

func TestG3Dock_DroppedToolPasses(t *testing.T) {
	before := revalidateCfgJSON("agent-1", "swarm",
		[]string{"read_file", "list_dir"}, []string{"household"},
		[]string{AdapterPermission}, []string{"chat.send"})
	after := revalidateCfgJSON("agent-1", "swarm",
		[]string{"read_file"}, []string{"household"},
		[]string{AdapterPermission}, []string{"chat.send"})
	res := Revalidate(before, after, Manifest{},
		revalidateStaticGrants(DockGrants{
			Provider:     "swarm",
			Tools:        []string{"read_file", "list_dir"},
			Channels:     []string{"household"},
			Capabilities: []string{AdapterPermission},
			Permissions:  []string{"chat.send"},
		}, nil), JSONReader{})
	if !res.Changed {
		t.Fatalf("dropped tool must be detected as a change")
	}
	if res.Held || !res.Pass() {
		t.Fatalf("dropping a granted tool must pass, held=%v findings=%v", res.Held, res.Findings)
	}
}

func TestG3Dock_NewChannelFlagged(t *testing.T) {
	before := revalidateBase()
	after := revalidateCfgJSON("agent-1", "swarm",
		[]string{"read_file"}, []string{"household", "outside"},
		[]string{AdapterPermission}, []string{"chat.send"})
	res := Revalidate(before, after, Manifest{}, revalidateStaticGrants(revalidateGrants(), nil), JSONReader{})
	if !revalidateHasKind(res.Findings, FindingNewChannel) {
		t.Fatalf("new channel must be flagged, got %v", res.Findings)
	}
	if !res.Held {
		t.Fatalf("new channel must hold the dock")
	}
}

func TestG3Dock_NewCapabilityFlagged(t *testing.T) {
	before := revalidateBase()
	after := revalidateCfgJSON("agent-1", "swarm",
		[]string{"read_file"}, []string{"household"},
		[]string{AdapterPermission, "dock.extra"}, []string{"chat.send"})
	res := Revalidate(before, after, Manifest{}, revalidateStaticGrants(revalidateGrants(), nil), JSONReader{})
	if !revalidateHasKind(res.Findings, FindingNewCapability) {
		t.Fatalf("new capability must be flagged, got %v", res.Findings)
	}
	if !res.Held {
		t.Fatalf("new capability must hold the dock")
	}
}

func TestG3Dock_NewPermissionFlagged(t *testing.T) {
	before := revalidateBase()
	after := revalidateCfgJSON("agent-1", "swarm",
		[]string{"read_file"}, []string{"household"},
		[]string{AdapterPermission}, []string{"chat.send", "keys.read"})
	res := Revalidate(before, after, Manifest{}, revalidateStaticGrants(revalidateGrants(), nil), JSONReader{})
	if !revalidateHasKind(res.Findings, FindingNewPermission) {
		t.Fatalf("new permission must be flagged, got %v", res.Findings)
	}
	if !res.Held {
		t.Fatalf("new permission must hold the dock")
	}
}

func TestG3Dock_UnreadableConfigHeld(t *testing.T) {
	before := revalidateBase()
	after := []byte(`{not json`)
	res := Revalidate(before, after, Manifest{}, revalidateStaticGrants(revalidateGrants(), nil), JSONReader{})
	if !res.Changed {
		t.Fatalf("unreadable config must be detected as a change")
	}
	if !revalidateHasKind(res.Findings, FindingUnreadable) {
		t.Fatalf("unreadable config must be flagged, got %v", res.Findings)
	}
	if !res.Held {
		t.Fatalf("unreadable config must hold the dock (default deny)")
	}
}

func TestG3Dock_MissingAgentHeld(t *testing.T) {
	before := revalidateBase()
	after := []byte(`{"provider":"swarm"}`)
	res := Revalidate(before, after, Manifest{}, revalidateStaticGrants(revalidateGrants(), nil), JSONReader{})
	if !revalidateHasKind(res.Findings, FindingUnreadable) {
		t.Fatalf("a config with no agent must be flagged, got %v", res.Findings)
	}
	if !res.Held {
		t.Fatalf("a config with no agent must hold the dock (default deny)")
	}
}

func TestG3Dock_GrantLookupFailureHeld(t *testing.T) {
	before := revalidateBase()
	after := revalidateCfgJSON("agent-1", "swarm",
		[]string{"read_file", "write_file"}, []string{"household"},
		[]string{AdapterPermission}, []string{"chat.send"})
	res := Revalidate(before, after, Manifest{}, revalidateStaticGrants(DockGrants{}, ErrNoDockGrants), JSONReader{})
	if !revalidateHasKind(res.Findings, FindingGrants) {
		t.Fatalf("grant lookup failure must be flagged, got %v", res.Findings)
	}
	if !res.Held {
		t.Fatalf("grant lookup failure must hold the dock (default deny)")
	}
}

func TestG3Dock_SnapshotIsStableAndContentBound(t *testing.T) {
	a := revalidateBase()
	b := revalidateCfgJSON("agent-1", "swarm",
		[]string{"read_file"}, []string{"household"},
		[]string{AdapterPermission}, []string{"chat.send", "chat.read"})
	if Snapshot(a) != Snapshot(a) {
		t.Fatalf("snapshot must be stable for the same bytes")
	}
	if Snapshot(a) == Snapshot(b) {
		t.Fatalf("snapshot must differ for different bytes")
	}
}
