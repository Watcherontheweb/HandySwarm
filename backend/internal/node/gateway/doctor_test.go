package gateway

import (
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testSocket = "/run/skein/model.sock"
	testDir    = "/run/skein"
	modelUID   = uint32(5000)
	nodeUID    = uint32(5001)
	groupGID   = uint32(5000)
)

func testSpec() Spec {
	return Spec{
		SocketPath: testSocket,
		ModelUser:  "model-svc",
		NodeUser:   "node-svc",
		NodeGroup:  "node-svc",
	}
}

// fakeFS is an in-memory FS view. contents is never read by the checker; it
// exists so the privacy test can prove findings never quote it.
type fakeFS struct {
	infos    map[string]Info
	groups   map[string]Group
	users    map[string]uint32
	contents map[string]string
}

func (f *fakeFS) Stat(path string) (Info, error) {
	if info, ok := f.infos[path]; ok {
		return info, nil
	}
	return Info{}, fmt.Errorf("no such file %s", path)
}

func (f *fakeFS) Group(name string) (Group, error) {
	if g, ok := f.groups[name]; ok {
		return g, nil
	}
	return Group{}, fmt.Errorf("no such group %s", name)
}

func (f *fakeFS) User(name string) (uint32, error) {
	if uid, ok := f.users[name]; ok {
		return uid, nil
	}
	return 0, fmt.Errorf("no such user %s", name)
}

// setInfo copies the stored Info out of the map, lets mutate change it and
// writes the copy back. Map values are not addressable, so a test cannot
// assign to a field of a map entry directly.
func setInfo(fsys *fakeFS, path string, mutate func(Info) Info) {
	info := fsys.infos[path]
	fsys.infos[path] = mutate(info)
}

func newExactFS() *fakeFS {
	return &fakeFS{
		infos: map[string]Info{
			testSocket: {Mode: 0o660, UID: modelUID, GID: groupGID, IsSocket: true},
			testDir:    {Mode: 0o750, UID: modelUID, GID: groupGID, IsDir: true},
			"/run":     {Mode: 0o755, UID: 0, GID: 0, IsDir: true},
			"/":        {Mode: 0o755, UID: 0, GID: 0, IsDir: true},
		},
		groups: map[string]Group{
			"node-svc": {GID: groupGID, Members: []uint32{nodeUID, modelUID}},
		},
		users: map[string]uint32{
			"model-svc": modelUID,
			"node-svc":  nodeUID,
		},
		contents: map[string]string{},
	}
}

func hasRule(findings []Finding, rule string) bool {
	for _, f := range findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func TestG4Doctor_PassesOnExactLayout(t *testing.T) {
	findings := Check(newExactFS(), testSpec())
	if len(findings) != 0 {
		t.Fatalf("exact layout produced %d finding(s): %+v", len(findings), findings)
	}
}

func TestG4Doctor_FailsWorldReadableSocket(t *testing.T) {
	fsys := newExactFS()
	setInfo(fsys, testSocket, func(i Info) Info { i.Mode = 0o664; return i })
	findings := Check(fsys, testSpec())
	if !hasRule(findings, RuleSocketWorld) {
		t.Fatalf("world-readable socket did not raise %s: %+v", RuleSocketWorld, findings)
	}
}

func TestG4Doctor_FailsWorldReadableDirectory(t *testing.T) {
	fsys := newExactFS()
	setInfo(fsys, testDir, func(i Info) Info { i.Mode = 0o755; return i })
	findings := Check(fsys, testSpec())
	if !hasRule(findings, RuleDirWorld) {
		t.Fatalf("world-readable directory did not raise %s: %+v", RuleDirWorld, findings)
	}
}

func TestG4Doctor_FailsOtherGroup(t *testing.T) {
	fsys := newExactFS()
	setInfo(fsys, testSocket, func(i Info) Info { i.GID = 6000; return i })
	findings := Check(fsys, testSpec())
	if !hasRule(findings, RuleSocketGroup) {
		t.Fatalf("socket in another group did not raise %s: %+v", RuleSocketGroup, findings)
	}
}

func TestG4Doctor_FailsExtraGroupMember(t *testing.T) {
	fsys := newExactFS()
	g := fsys.groups["node-svc"]
	g.Members = []uint32{nodeUID, modelUID, 6002}
	fsys.groups["node-svc"] = g
	findings := Check(fsys, testSpec())
	if !hasRule(findings, RuleGroupMembers) {
		t.Fatalf("extra group member did not raise %s: %+v", RuleGroupMembers, findings)
	}
}

func TestG4Doctor_FailsWrongDirOwner(t *testing.T) {
	fsys := newExactFS()
	setInfo(fsys, testDir, func(i Info) Info { i.UID = nodeUID; return i })
	findings := Check(fsys, testSpec())
	if !hasRule(findings, RuleDirOwner) {
		t.Fatalf("directory owned by another user did not raise %s: %+v", RuleDirOwner, findings)
	}
}

func TestG4Doctor_FailsNotASocket(t *testing.T) {
	fsys := newExactFS()
	setInfo(fsys, testSocket, func(i Info) Info { i.IsSocket = false; return i })
	findings := Check(fsys, testSpec())
	if !hasRule(findings, RuleSocketNotSocket) {
		t.Fatalf("regular file did not raise %s: %+v", RuleSocketNotSocket, findings)
	}
}

func TestG4Doctor_FailsMissingSocket(t *testing.T) {
	fsys := newExactFS()
	delete(fsys.infos, testSocket)
	findings := Check(fsys, testSpec())
	if !hasRule(findings, RuleSocketMissing) {
		t.Fatalf("missing socket did not raise %s: %+v", RuleSocketMissing, findings)
	}
}

func TestG4Doctor_FailsWorldWritableAncestor(t *testing.T) {
	fsys := newExactFS()
	setInfo(fsys, "/run", func(i Info) Info { i.Mode = 0o777; return i })
	findings := Check(fsys, testSpec())
	if !hasRule(findings, RuleAncestorWorldWritable) {
		t.Fatalf("world-writable ancestor did not raise %s: %+v", RuleAncestorWorldWritable, findings)
	}
}

func TestG4Doctor_StickyAncestorAllowed(t *testing.T) {
	fsys := newExactFS()
	setInfo(fsys, "/run", func(i Info) Info { i.Mode = fs.ModeSticky | 0o777; return i })
	findings := Check(fsys, testSpec())
	if hasRule(findings, RuleAncestorWorldWritable) {
		t.Fatalf("sticky world-writable ancestor raised %s: %+v", RuleAncestorWorldWritable, findings)
	}
	if len(findings) != 0 {
		t.Fatalf("sticky ancestor layout produced other findings: %+v", findings)
	}
}

func TestG4Doctor_GateNotReadyUntilCleanStart(t *testing.T) {
	fsys := newExactFS()
	setInfo(fsys, testSocket, func(i Info) Info { i.Mode = 0o666; return i })
	g := &Gate{Spec: testSpec(), FS: fsys}
	if err := g.Start(); err == nil {
		t.Fatal("Start on a dirty layout returned no error")
	}
	if g.Ready() {
		t.Fatal("Ready true after a dirty start")
	}
	setInfo(fsys, testSocket, func(i Info) Info { i.Mode = 0o660; return i })
	if err := g.Start(); err != nil {
		t.Fatalf("Start on a clean layout: %v", err)
	}
	if !g.Ready() {
		t.Fatal("Ready false after a clean start")
	}
}

func TestG4Doctor_GateRechecksAfterRestartAndFailsClosed(t *testing.T) {
	fsys := newExactFS()
	g := &Gate{Spec: testSpec(), FS: fsys}
	if err := g.Start(); err != nil {
		t.Fatalf("clean start: %v", err)
	}
	if !g.Ready() {
		t.Fatal("Ready false after a clean start")
	}
	setInfo(fsys, testSocket, func(i Info) Info { i.Mode = 0o664; return i })
	if err := g.OnRestart(); err == nil {
		t.Fatal("OnRestart on a changed layout returned no error")
	}
	if g.Ready() {
		t.Fatal("Ready stayed true after a restart that changed the layout")
	}
	setInfo(fsys, testSocket, func(i Info) Info { i.Mode = 0o660; return i })
	if err := g.OnRestart(); err != nil {
		t.Fatalf("OnRestart after the layout was fixed: %v", err)
	}
	if !g.Ready() {
		t.Fatal("Ready false after a clean recheck")
	}
}

func TestG4Doctor_FindingsNeverQuoteFileContents(t *testing.T) {
	const sentinel = "sentinel-message-body"
	fsys := newExactFS()
	fsys.contents[testSocket] = sentinel
	setInfo(fsys, testSocket, func(i Info) Info { i.Mode = 0o666; return i })
	findings := Check(fsys, testSpec())
	if len(findings) == 0 {
		t.Fatal("dirty layout produced no findings; the test is vacuous")
	}
	known := []string{testSocket, testDir, "/run", "/"}
	for _, f := range findings {
		if strings.Contains(f.Detail, sentinel) {
			t.Fatalf("finding %q quotes file contents", f.Rule)
		}
		if !strings.Contains(f.Detail, "mode") {
			t.Fatalf("finding %q does not name a mode: %q", f.Rule, f.Detail)
		}
		named := false
		for _, p := range known {
			if strings.Contains(f.Detail, p) {
				named = true
				break
			}
		}
		if !named {
			t.Fatalf("finding %q does not name a path: %q", f.Rule, f.Detail)
		}
	}
}

func TestG4Doctor_NoTimersInPackageSources(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(src)
		for _, bad := range []string{"time.Now", "time.Sleep", "time.NewTimer", "time.After(", "time.Tick", "\"time\""} {
			if strings.Contains(text, bad) {
				t.Fatalf("%s contains %q; the package must not read the wall clock or use timers", name, bad)
			}
		}
	}
}

func TestG4Doctor_OSRealLayout(t *testing.T) {
	if realFS == nil {
		t.Skip("G4-06: the real file-system view is only built on linux")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "model.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen on unix socket: %v", err)
	}
	defer l.Close()

	fsys := realFS()
	info, err := fsys.Stat(sock)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if !info.IsSocket {
		t.Fatal("real FS does not report the socket as a socket")
	}
	dinfo, err := fsys.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if !dinfo.IsDir {
		t.Fatal("real FS does not report the directory as a directory")
	}

	if os.Geteuid() != 0 {
		t.Skip("G4-06: the owner and group checks need root; the pure rules are covered by the fake-FS tests")
	}
	u, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		t.Fatalf("primary group: %v", err)
	}
	spec := Spec{SocketPath: sock, ModelUser: u.Username, NodeUser: u.Username, NodeGroup: g.Name}
	findings := Check(fsys, spec)
	for _, f := range findings {
		switch f.Rule {
		case RuleDirOwner, RuleSocketGroup, RuleGroupMembers:
			t.Fatalf("owner check failed on a root-built layout: %+v", findings)
		}
	}
}
