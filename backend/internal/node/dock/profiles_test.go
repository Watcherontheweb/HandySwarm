package dock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestG3DockProfileDirPerUser(t *testing.T) {
	root := t.TempDir()
	a, err := ProfileDir(root, "owner-1", "agent-1")
	if err != nil {
		t.Fatalf("ProfileDir owner-1: %v", err)
	}
	b, err := ProfileDir(root, "coowner-1", "agent-1")
	if err != nil {
		t.Fatalf("ProfileDir coowner-1: %v", err)
	}
	if a == b {
		t.Fatalf("profiles are shared between users: %q", a)
	}
	if a != filepath.Join(root, "owner-1", "agent-1") {
		t.Fatalf("unexpected owner path %q", a)
	}
	if b != filepath.Join(root, "coowner-1", "agent-1") {
		t.Fatalf("unexpected coowner path %q", b)
	}
	again, err := ProfileDir(root, "owner-1", "agent-1")
	if err != nil || again != a {
		t.Fatalf("ProfileDir is not idempotent: %q %v", again, err)
	}
	for _, d := range []string{
		filepath.Join(root, "owner-1"),
		filepath.Join(root, "coowner-1"),
		a,
		b,
	} {
		fi, err := os.Lstat(d)
		if err != nil {
			t.Fatalf("Lstat %q: %v", d, err)
		}
		if !fi.IsDir() {
			t.Fatalf("%q is not a directory", d)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("%q mode is %o, want 0700", d, fi.Mode().Perm())
		}
	}
}

func TestG3DockProfileDirInvalidUserRefused(t *testing.T) {
	root := t.TempDir()
	bad := []string{
		"",
		".",
		"..",
		"../owner-1",
		"Owner-1",
		"owner 1",
		"owner/1",
		strings.Repeat("a", maxProfileIDLen+1),
	}
	for _, id := range bad {
		if _, err := ProfileDir(root, id, "agent-1"); !errors.Is(err, ErrInvalidID) {
			t.Fatalf("user %q: got %v, want ErrInvalidID", id, err)
		}
	}
}

func TestG3DockProfileDirInvalidAgentRefused(t *testing.T) {
	root := t.TempDir()
	bad := []string{"", "Agent-1", "agent-1/2", strings.Repeat("b", maxProfileIDLen+1)}
	for _, id := range bad {
		if _, err := ProfileDir(root, "owner-1", id); !errors.Is(err, ErrInvalidID) {
			t.Fatalf("agent %q: got %v, want ErrInvalidID", id, err)
		}
	}
}

func TestG3DockProfileDirEmptyRootRefused(t *testing.T) {
	if _, err := ProfileDir("", "owner-1", "agent-1"); !errors.Is(err, ErrInvalidRoot) {
		t.Fatalf("got %v, want ErrInvalidRoot", err)
	}
}

func TestG3DockProfileDirSymlinkUserRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "owner-1")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, err := ProfileDir(root, "owner-1", "agent-1")
	if !errors.Is(err, ErrSymlink) {
		t.Fatalf("got %v, want ErrSymlink", err)
	}
	if _, err := os.Lstat(filepath.Join(outside, "agent-1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the symlink target was written through: %v", err)
	}
}

func TestG3DockProfileDirSymlinkAgentRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "owner-1"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "owner-1", "agent-1")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, err := ProfileDir(root, "owner-1", "agent-1")
	if !errors.Is(err, ErrSymlink) {
		t.Fatalf("got %v, want ErrSymlink", err)
	}
}

func TestG3DockProfilePathCrossUserRefused(t *testing.T) {
	root := t.TempDir()
	if _, err := ProfileDir(root, "owner-1", "agent-1"); err != nil {
		t.Fatalf("ProfileDir: %v", err)
	}
	got, err := ProfilePath(root, "owner-1", "agent-1")
	if err != nil {
		t.Fatalf("ProfilePath own profile: %v", err)
	}
	if got != filepath.Join(root, "owner-1", "agent-1") {
		t.Fatalf("unexpected path %q", got)
	}
	if _, err := ProfilePath(root, "coowner-1", "agent-1"); !errors.Is(err, ErrNoProfile) {
		t.Fatalf("cross-user: got %v, want ErrNoProfile", err)
	}
	if _, err := ProfilePath(root, "owner-1", "agent-2"); !errors.Is(err, ErrNoProfile) {
		t.Fatalf("missing agent: got %v, want ErrNoProfile", err)
	}
}

func TestG3DockProfilePathSymlinkRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "owner-1"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "owner-1", "agent-1")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := ProfilePath(root, "owner-1", "agent-1"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("got %v, want ErrSymlink", err)
	}
}

type fakeVisibility struct {
	calls int
	allow bool
}

func (f *fakeVisibility) Visible(content Content, viewer Viewer) (bool, error) {
	f.calls++
	return f.allow, nil
}

func TestG3DockVisibleInjectedSource(t *testing.T) {
	content := Content{ID: "content-1", Participants: []string{"owner-1"}}
	allow := &fakeVisibility{allow: true}
	ok, err := Visible(allow, content, Viewer{Principal: "owner-1", Node: "node-a"})
	if err != nil || !ok {
		t.Fatalf("allow: got %v %v", ok, err)
	}
	deny := &fakeVisibility{allow: false}
	ok, err = Visible(deny, content, Viewer{Principal: "owner-1", Node: "node-a"})
	if err != nil || ok {
		t.Fatalf("deny: got %v %v", ok, err)
	}
	if allow.calls != 1 || deny.calls != 1 {
		t.Fatalf("the injected source was not consulted exactly once: %d %d", allow.calls, deny.calls)
	}
}

func TestG3DockVisibleNoSourceRefused(t *testing.T) {
	ok, err := Visible(nil, Content{ID: "content-1"}, Viewer{Principal: "owner-1"})
	if !errors.Is(err, ErrNoVisibility) {
		t.Fatalf("got %v %v, want ErrNoVisibility", ok, err)
	}
	if ok {
		t.Fatalf("default deny failed: content was visible with no source")
	}
}

func TestG3DockVisibleParticipant(t *testing.T) {
	content := Content{ID: "content-1", Participants: []string{"owner-1", "coowner-1"}}
	ok, err := (D1Visibility{}).Visible(content, Viewer{Principal: "owner-1", Node: "node-a"})
	if err != nil || !ok {
		t.Fatalf("participant: got %v %v", ok, err)
	}
	ok, err = (D1Visibility{}).Visible(content, Viewer{Principal: "coowner-1", Node: "node-b"})
	if err != nil || !ok {
		t.Fatalf("participant: got %v %v", ok, err)
	}
}

func TestG3DockVisibleAdultTrustedMachine(t *testing.T) {
	content := Content{ID: "content-1", Participants: []string{"owner-1"}}
	ok, err := (D1Visibility{}).Visible(content, Viewer{Principal: "adult-1", Node: "node-c", Adult: true, TrustedMachine: true})
	if err != nil || !ok {
		t.Fatalf("adult trusted machine: got %v %v", ok, err)
	}
}

func TestG3DockVisibleMinorRefused(t *testing.T) {
	content := Content{ID: "content-1", Participants: []string{"owner-1"}}
	ok, err := (D1Visibility{}).Visible(content, Viewer{Principal: "minor-1", Node: "node-c", Adult: false, TrustedMachine: true})
	if err != nil {
		t.Fatalf("minor: %v", err)
	}
	if ok {
		t.Fatalf("a minor saw content that is not theirs")
	}
}

func TestG3DockVisibleAdultUntrustedRefused(t *testing.T) {
	content := Content{ID: "content-1", Participants: []string{"owner-1"}}
	ok, err := (D1Visibility{}).Visible(content, Viewer{Principal: "adult-1", Node: "node-c", Adult: true, TrustedMachine: false})
	if err != nil {
		t.Fatalf("adult untrusted: %v", err)
	}
	if ok {
		t.Fatalf("an untrusted machine saw content")
	}
}

func TestG3DockVisibleStrangerRefused(t *testing.T) {
	content := Content{ID: "content-1", Participants: []string{"owner-1"}}
	ok, err := (D1Visibility{}).Visible(content, Viewer{Principal: "stranger-1", Node: "node-c"})
	if err != nil {
		t.Fatalf("stranger: %v", err)
	}
	if ok {
		t.Fatalf("a stranger saw content")
	}
	ok, err = (D1Visibility{}).Visible(content, Viewer{})
	if err != nil {
		t.Fatalf("empty viewer: %v", err)
	}
	if ok {
		t.Fatalf("an empty viewer saw content")
	}
}

func TestG3DockRoomAddSigned(t *testing.T) {
	r, err := NewRoom("room-1")
	if err != nil {
		t.Fatalf("NewRoom: %v", err)
	}
	m := AgentMember{User: "owner-1", Agent: "agent-1", KeyID: "key-1"}
	if err := r.Add("owner-1", true, m); err != nil {
		t.Fatalf("signed add: %v", err)
	}
	got, ok := r.Member("agent-1")
	if !ok || got != m {
		t.Fatalf("member lookup: got %+v %v", got, ok)
	}
	if len(r.Members()) != 1 {
		t.Fatalf("members: got %d, want 1", len(r.Members()))
	}
}

func TestG3DockRoomAddUnsignedRefused(t *testing.T) {
	r, err := NewRoom("room-1")
	if err != nil {
		t.Fatalf("NewRoom: %v", err)
	}
	err = r.Add("owner-1", false, AgentMember{User: "owner-1", Agent: "agent-1", KeyID: "key-1"})
	if !errors.Is(err, ErrUnsignedAdmin) {
		t.Fatalf("got %v, want ErrUnsignedAdmin", err)
	}
	if _, ok := r.Member("agent-1"); ok {
		t.Fatalf("an unsigned add joined the room")
	}
}

func TestG3DockRoomAddNoAdminRefused(t *testing.T) {
	r, err := NewRoom("room-1")
	if err != nil {
		t.Fatalf("NewRoom: %v", err)
	}
	err = r.Add("", true, AgentMember{User: "owner-1", Agent: "agent-1", KeyID: "key-1"})
	if !errors.Is(err, ErrNoAdmin) {
		t.Fatalf("got %v, want ErrNoAdmin", err)
	}
}

func TestG3DockRoomAddInvalidAgentRefused(t *testing.T) {
	r, err := NewRoom("room-1")
	if err != nil {
		t.Fatalf("NewRoom: %v", err)
	}
	err = r.Add("owner-1", true, AgentMember{User: "owner-1", Agent: "Agent-1", KeyID: "key-1"})
	if !errors.Is(err, ErrInvalidID) {
		t.Fatalf("got %v, want ErrInvalidID", err)
	}
}

func TestG3DockRoomAddDuplicateRefused(t *testing.T) {
	r, err := NewRoom("room-1")
	if err != nil {
		t.Fatalf("NewRoom: %v", err)
	}
	m := AgentMember{User: "owner-1", Agent: "agent-1", KeyID: "key-1"}
	if err := r.Add("owner-1", true, m); err != nil {
		t.Fatalf("first add: %v", err)
	}
	err = r.Add("owner-1", true, AgentMember{User: "owner-1", Agent: "agent-1", KeyID: "key-2"})
	if !errors.Is(err, ErrDuplicateAgent) {
		t.Fatalf("got %v, want ErrDuplicateAgent", err)
	}
}
