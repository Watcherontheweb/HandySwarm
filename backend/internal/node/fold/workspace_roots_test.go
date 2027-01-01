package fold

import (
	"testing"

	"skeinworks/shim/internal/node/entry"
)

func wrSet(t *testing.T, st *State, root string, trusted bool, hash string) error {
	t.Helper()
	_, err := setBApply(t, st, setBEntry(t, KindWorkspaceRootSet, WorkspaceRootSetBody{Root: root, Trusted: trusted}), hash)
	return err
}

func TestG526WorkspaceRoot_SetTrusts(t *testing.T) {
	st := akState(t)
	if WorkspaceRootTrusted(st, "/srv/ws-a") {
		t.Fatal("trusted before any entry")
	}
	if err := wrSet(t, st, "/srv/ws-a", true, "h1"); err != nil {
		t.Fatal(err)
	}
	if !WorkspaceRootTrusted(st, "/srv/ws-a") || WorkspaceRootTrusted(st, "/srv/ws-b") {
		t.Fatal("trust not exactly the set root")
	}
}

func TestG526WorkspaceRoot_ClearTakesTrustAway(t *testing.T) {
	st := akState(t)
	if err := wrSet(t, st, "/srv/ws-a", true, "h1"); err != nil {
		t.Fatal(err)
	}
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceRootClear, WorkspaceRootClearBody{Root: "/srv/ws-a"}), "h2"); err != nil {
		t.Fatal(err)
	}
	if WorkspaceRootTrusted(st, "/srv/ws-a") {
		t.Fatal("still trusted after clear")
	}
}

func TestG526WorkspaceRoot_SetUntrustedIsUntrusted(t *testing.T) {
	st := akState(t)
	if err := wrSet(t, st, "/srv/ws-a", false, "h1"); err != nil {
		t.Fatal(err)
	}
	if WorkspaceRootTrusted(st, "/srv/ws-a") {
		t.Fatal("trusted=false trusted the root")
	}
}

func TestG526WorkspaceRoot_BadRootsRefused(t *testing.T) {
	for _, root := range []string{"", "srv/ws-a", "/srv/ws-a/", "/srv/../etc", "/srv/./ws", "/srv//ws"} {
		st := akState(t)
		if err := wrSet(t, st, root, true, "h1"); err == nil {
			t.Fatalf("root %q accepted", root)
		}
	}
}

func TestG526WorkspaceRoot_MinorMayNotSet(t *testing.T) {
	st := akState(t)
	e := setBEntry(t, KindWorkspaceRootSet, WorkspaceRootSetBody{Root: "/srv/ws-a", Trusted: true})
	e.Signer = entry.Signer{Kind: entry.SignerCredential, ID: "cred-minor-1"}
	if _, err := setBApply(t, st, e, "h1"); err == nil {
		t.Fatal("a minor trusted a workspace root")
	}
}

func TestG526WorkspaceRoot_PendingInMulti(t *testing.T) {
	st := akState(t)
	st.Mode = "multi"
	if err := wrSet(t, st, "/srv/ws-a", true, "h1"); err != nil {
		t.Fatal(err)
	}
	if WorkspaceRootTrusted(st, "/srv/ws-a") {
		t.Fatal("trust applied at once in multi mode")
	}
	if p := st.Pending["h1"]; p == nil || p.Kind != KindWorkspaceRootSet || p.Status != PendingOpen {
		t.Fatalf("pending: %+v", p)
	}
}

func TestG526WorkspaceRoot_ClearUnknownRefused(t *testing.T) {
	st := akState(t)
	if _, err := setBApply(t, st, setBEntry(t, KindWorkspaceRootClear, WorkspaceRootClearBody{Root: "/srv/ws-a"}), "h1"); err == nil {
		t.Fatal("clear of an unknown root accepted")
	}
}
