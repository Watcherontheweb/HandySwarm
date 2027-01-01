package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path"
	"strings"
	"testing"
)

// stageFS is an in-memory FS so no real disk path is assumed.
type stageFS struct {
	files map[string][]byte
}

func newStageFS() *stageFS { return &stageFS{files: map[string][]byte{}} }

func (f *stageFS) ReadFile(p string) ([]byte, error) {
	b, ok := f.files[p]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return append([]byte(nil), b...), nil
}

func (f *stageFS) WriteFile(p string, data []byte) error {
	f.files[p] = append([]byte(nil), data...)
	return nil
}

func (f *stageFS) Rename(oldpath, newpath string) error {
	b, ok := f.files[oldpath]
	if !ok {
		return fs.ErrNotExist
	}
	f.files[newpath] = b
	delete(f.files, oldpath)
	return nil
}

func (f *stageFS) Remove(p string) error {
	if _, ok := f.files[p]; !ok {
		return fs.ErrNotExist
	}
	delete(f.files, p)
	return nil
}

func (f *stageFS) Exists(p string) (bool, error) {
	_, ok := f.files[p]
	return ok, nil
}

// stageEnv is the test fixture: a machine over an in-memory FS with its keys.
type stageEnv struct {
	m         *Machine
	filesys   *stageFS
	keys      KeySet
	paths     Paths
	privs     []ed25519.PrivateKey
	ownerPub  ed25519.PublicKey
	ownerPriv ed25519.PrivateKey
}

const stageTestArtifact = "new-binary-bytes"

func newStageEnv(t *testing.T, multi bool, tweak func(*Paths)) *stageEnv {
	t.Helper()
	var privs []ed25519.PrivateKey
	var ks KeySet
	for i := 0; i < KeyCount; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate release key: %v", err)
		}
		privs = append(privs, priv)
		ks.Keys[i] = pub
	}
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate owner key: %v", err)
	}
	fsys := newStageFS()
	fsys.files["bin/skein-node"] = []byte("old-binary")
	fsys.files["data/projection.sqlite"] = []byte("projection-v1")
	fsys.files["data/gui.sqlite"] = []byte("gui-v1")
	fsys.files["data/authlog.sqlite"] = []byte("authority-log-bytes")
	fsys.files["data/convlog.sqlite"] = []byte("conversation-log-bytes")
	p := Paths{
		Binary:       "bin/skein-node",
		Staged:       "bin/staged",
		Previous:     "bin/previous",
		SnapshotDir:  "snapshots",
		ProjectionDB: "data/projection.sqlite",
		GuiDB:        "data/gui.sqlite",
		Floor:        "state/floor",
		State:        "state/machine",
		Rebuild:      "state/rebuild",
	}
	if tweak != nil {
		tweak(&p)
	}
	m, err := NewMachine(Config{
		FS:       fsys,
		Keys:     ks,
		Platform: Platform{OS: "linux", Arch: "amd64"},
		Multi:    multi,
		OwnerPub: ownerPub,
		Paths:    p,
	})
	if err != nil {
		t.Fatalf("new machine: %v", err)
	}
	return &stageEnv{
		m:         m,
		filesys:   fsys,
		keys:      ks,
		paths:     p,
		privs:     privs,
		ownerPub:  ownerPub,
		ownerPriv: ownerPriv,
	}
}

func stagePayload(version string) Payload {
	sum := sha256.Sum256([]byte(stageTestArtifact))
	return Payload{
		AppID:   "skein-node",
		Version: version,
		OS:      "linux",
		Arch:    "amd64",
		SHA256:  hex.EncodeToString(sum[:]),
	}
}

func stageSignRelease(t *testing.T, privs []ed25519.PrivateKey, indices []int, p Payload) []Signature {
	t.Helper()
	pre, err := canonicalBytes(p, releaseDomain)
	if err != nil {
		t.Fatalf("canonical payload: %v", err)
	}
	var sigs []Signature
	for _, idx := range indices {
		sig := ed25519.Sign(privs[idx], pre)
		sigs = append(sigs, Signature{KeyIndex: idx, Sig: sig})
	}
	return sigs
}

func stageSignOrder(t *testing.T, priv ed25519.PrivateKey, o RollbackOrder) []byte {
	t.Helper()
	pre, err := RollbackOrderBytes(o)
	if err != nil {
		t.Fatalf("canonical order: %v", err)
	}
	return ed25519.Sign(priv, pre)
}

func stageReadyProbes() []ProbeEvent {
	return []ProbeEvent{
		{Kind: ProbeKindSignIn, OK: true, Distinct: "p1"},
		{Kind: ProbeKindCheckpoint, OK: true, Distinct: "p2"},
		{Kind: ProbeKindTurn, OK: true, Distinct: "p3"},
		{Kind: ProbeKindPeerSync, OK: true, Distinct: "p4"},
		{Kind: ProbeKindGatewayRoundTrip, OK: true, Distinct: "p5"},
	}
}

func stageSoloRoles() Roles {
	return Roles{
		Kinds:      []string{ProbeKindCheckpoint, ProbeKindSignIn, ProbeKindTurn},
		Solo:       true,
		QuorumSize: 1,
	}
}

func stageInstall(t *testing.T, e *stageEnv, version string) {
	t.Helper()
	p := stagePayload(version)
	sigs := stageSignRelease(t, e.privs, []int{0, 1}, p)
	if err := e.m.Stage([]byte(stageTestArtifact), p, sigs); err != nil {
		t.Fatalf("stage: %v", err)
	}
	if err := e.m.Install(); err != nil {
		t.Fatalf("install: %v", err)
	}
}

func TestG6Update_StageInstallProbeCommit(t *testing.T) {
	e := newStageEnv(t, false, nil)
	if e.m.State() != StateIdle {
		t.Fatalf("start state = %s, want idle", e.m.State())
	}
	p := stagePayload("1.1.0")
	sigs := stageSignRelease(t, e.privs, []int{0, 1}, p)
	if err := e.m.Stage([]byte(stageTestArtifact), p, sigs); err != nil {
		t.Fatalf("stage: %v", err)
	}
	if e.m.State() != StateStaged {
		t.Fatalf("state = %s, want staged", e.m.State())
	}
	if got := string(e.filesys.files["bin/staged"]); got != stageTestArtifact {
		t.Fatalf("staged binary = %q, want the artifact", got)
	}
	if err := e.m.Install(); err != nil {
		t.Fatalf("install: %v", err)
	}
	if e.m.State() != StateInstalled {
		t.Fatalf("state = %s, want installed", e.m.State())
	}
	if got := string(e.filesys.files["bin/previous"]); got != "old-binary" {
		t.Fatalf("previous binary = %q, want the binary that was running", got)
	}
	if got := string(e.filesys.files["bin/skein-node"]); got != stageTestArtifact {
		t.Fatalf("binary = %q, want the staged artifact", got)
	}
	if _, ok := e.filesys.files["snapshots/projection.sqlite"]; !ok {
		t.Fatal("projection snapshot is missing")
	}
	if _, ok := e.filesys.files["snapshots/gui.sqlite"]; !ok {
		t.Fatal("gui snapshot is missing")
	}
	reasons, err := e.m.Probe(stageReadyProbes(), stageSoloRoles())
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(reasons) != 0 {
		t.Fatalf("probe reasons = %v, want none", reasons)
	}
	if e.m.State() != StateCommitted {
		t.Fatalf("state = %s, want committed", e.m.State())
	}
	if got := string(e.filesys.files["state/floor"]); got != "1.1.0" {
		t.Fatalf("floor = %q, want 1.1.0", got)
	}
	if e.m.Floor() != "1.1.0" {
		t.Fatalf("Floor() = %q, want 1.1.0", e.m.Floor())
	}
}

func TestG6Update_BadReleaseSignatureLeavesIdle(t *testing.T) {
	e := newStageEnv(t, false, nil)
	p := stagePayload("1.1.0")
	sigs := stageSignRelease(t, e.privs, []int{0}, p)
	err := e.m.Stage([]byte(stageTestArtifact), p, sigs)
	if !errors.Is(err, ErrInsufficientSignatures) {
		t.Fatalf("stage error = %v, want insufficient signatures", err)
	}
	if e.m.State() != StateIdle {
		t.Fatalf("state = %s, want idle", e.m.State())
	}
	if _, ok := e.filesys.files["bin/staged"]; ok {
		t.Fatal("a refused artifact was written to the staged path")
	}
}

func TestG6Update_DowngradeLeavesIdle(t *testing.T) {
	e := newStageEnv(t, false, nil)
	if err := e.filesys.WriteFile("state/floor", []byte("2.0.0")); err != nil {
		t.Fatalf("seed floor: %v", err)
	}
	m, err := NewMachine(Config{
		FS:       e.filesys,
		Keys:     e.keys,
		Platform: Platform{OS: "linux", Arch: "amd64"},
		OwnerPub: e.ownerPub,
		Paths:    e.paths,
	})
	if err != nil {
		t.Fatalf("new machine: %v", err)
	}
	p := stagePayload("1.0.0")
	sigs := stageSignRelease(t, e.privs, []int{0, 1}, p)
	if err := m.Stage([]byte(stageTestArtifact), p, sigs); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("stage error = %v, want downgrade", err)
	}
	if m.State() != StateIdle {
		t.Fatalf("state = %s, want idle", m.State())
	}
	if _, ok := e.filesys.files["bin/staged"]; ok {
		t.Fatal("a refused artifact was written to the staged path")
	}
}

func TestG6Update_SnapshotNamingALogIsRefused(t *testing.T) {
	e := newStageEnv(t, false, func(p *Paths) { p.ProjectionDB = "data/authlog.sqlite" })
	p := stagePayload("1.1.0")
	sigs := stageSignRelease(t, e.privs, []int{0, 1}, p)
	if err := e.m.Stage([]byte(stageTestArtifact), p, sigs); err != nil {
		t.Fatalf("stage: %v", err)
	}
	err := e.m.Install()
	if !errors.Is(err, ErrLogSnapshot) {
		t.Fatalf("install error = %v, want a log snapshot refusal", err)
	}
	if e.m.State() != StateStaged {
		t.Fatalf("state = %s, want staged", e.m.State())
	}
	if _, ok := e.filesys.files["snapshots/authlog.sqlite"]; ok {
		t.Fatal("a log file was snapshotted")
	}
	if got := string(e.filesys.files["bin/skein-node"]); got != "old-binary" {
		t.Fatalf("binary = %q, want it untouched", got)
	}
}

func TestG6Update_RollbackOrderWithoutOwnerSignature(t *testing.T) {
	e := newStageEnv(t, false, nil)
	stageInstall(t, e, "1.1.0")
	order := RollbackOrder{From: "1.1.0", To: "1.0.0", Reason: "probe failed"}
	err := e.m.RollbackTo(order, []byte("not-a-signature"), false)
	if !errors.Is(err, ErrBadOrderSignature) {
		t.Fatalf("rollback error = %v, want a signature refusal", err)
	}
	if e.m.State() != StateInstalled {
		t.Fatalf("state = %s, want installed", e.m.State())
	}
	if got := string(e.filesys.files["bin/skein-node"]); got != stageTestArtifact {
		t.Fatalf("binary = %q, want it untouched", got)
	}
}

func TestG6Update_MultiRollbackOrderWithoutPeerApproval(t *testing.T) {
	e := newStageEnv(t, true, nil)
	stageInstall(t, e, "1.1.0")
	order := RollbackOrder{From: "1.1.0", To: "1.0.0", Reason: "probe failed"}
	sig := stageSignOrder(t, e.ownerPriv, order)
	err := e.m.RollbackTo(order, sig, false)
	if !errors.Is(err, ErrPeerApprovalRequired) {
		t.Fatalf("rollback error = %v, want a peer approval refusal", err)
	}
	if e.m.State() != StateInstalled {
		t.Fatalf("state = %s, want installed", e.m.State())
	}
	if got := string(e.filesys.files["bin/skein-node"]); got != stageTestArtifact {
		t.Fatalf("binary = %q, want it untouched", got)
	}
}

func TestG6Update_MultiRollbackOrderWithPeerApproval(t *testing.T) {
	e := newStageEnv(t, true, nil)
	stageInstall(t, e, "1.1.0")
	order := RollbackOrder{From: "1.1.0", To: "1.0.0", Reason: "probe failed"}
	sig := stageSignOrder(t, e.ownerPriv, order)
	if err := e.m.RollbackTo(order, sig, true); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if e.m.State() != StateRolledBack {
		t.Fatalf("state = %s, want rolled_back", e.m.State())
	}
}

func TestG6Update_AutomaticRollbackRestoresAndMarksRebuild(t *testing.T) {
	e := newStageEnv(t, false, nil)
	stageInstall(t, e, "1.1.0")
	if err := e.filesys.WriteFile("data/projection.sqlite", []byte("projection-v2")); err != nil {
		t.Fatalf("mutate projection: %v", err)
	}
	if err := e.filesys.WriteFile("data/gui.sqlite", []byte("gui-v2")); err != nil {
		t.Fatalf("mutate gui: %v", err)
	}
	if err := e.m.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if e.m.State() != StateRolledBack {
		t.Fatalf("state = %s, want rolled_back", e.m.State())
	}
	if got := string(e.filesys.files["bin/skein-node"]); got != "old-binary" {
		t.Fatalf("binary = %q, want the previous binary", got)
	}
	if _, ok := e.filesys.files["bin/previous"]; ok {
		t.Fatal("the previous binary was not moved back")
	}
	if got := string(e.filesys.files["data/projection.sqlite"]); got != "projection-v1" {
		t.Fatalf("projection = %q, want the snapshot", got)
	}
	if got := string(e.filesys.files["data/gui.sqlite"]); got != "gui-v1" {
		t.Fatalf("gui = %q, want the snapshot", got)
	}
	marked, err := e.m.RebuildMarked()
	if err != nil {
		t.Fatalf("rebuild marked: %v", err)
	}
	if !marked {
		t.Fatal("the projection was not marked for rebuild")
	}
}

func TestG6Update_RollbackLeavesLogsUntouched(t *testing.T) {
	e := newStageEnv(t, false, nil)
	stageInstall(t, e, "1.1.0")
	if err := e.m.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if got := string(e.filesys.files["data/authlog.sqlite"]); got != "authority-log-bytes" {
		t.Fatalf("authority log = %q, want it untouched", got)
	}
	if got := string(e.filesys.files["data/convlog.sqlite"]); got != "conversation-log-bytes" {
		t.Fatalf("conversation log = %q, want it untouched", got)
	}
	for name := range e.filesys.files {
		if !strings.HasPrefix(name, "snapshots/") {
			continue
		}
		base := strings.ToLower(path.Base(name))
		if strings.Contains(base, "authlog") || strings.Contains(base, "convlog") {
			t.Fatalf("snapshot %q names a log file", name)
		}
	}
}

func TestG6Update_ProbeNotReadyStaysProbing(t *testing.T) {
	e := newStageEnv(t, false, nil)
	stageInstall(t, e, "1.1.0")
	reasons, err := e.m.Probe(stageReadyProbes()[:2], stageSoloRoles())
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(reasons) == 0 {
		t.Fatal("probe returned no reasons for too few probes")
	}
	if e.m.State() != StateProbing {
		t.Fatalf("state = %s, want probing", e.m.State())
	}
	if _, ok := e.filesys.files["state/floor"]; ok {
		t.Fatal("the floor was persisted before the probes were ready")
	}
}

func TestG6Update_NoClockIsRead(t *testing.T) {
	src, err := os.ReadFile("stage.go")
	if err != nil {
		t.Fatalf("read stage.go: %v", err)
	}
	text := string(src)
	if strings.Contains(text, "\"time\"") {
		t.Fatal("stage.go imports the time package")
	}
	if strings.Contains(text, "time.Now") {
		t.Fatal("stage.go reads the wall clock")
	}
	if strings.Contains(text, "time.Sleep") || strings.Contains(text, "time.After") {
		t.Fatal("stage.go uses a timer")
	}
}
