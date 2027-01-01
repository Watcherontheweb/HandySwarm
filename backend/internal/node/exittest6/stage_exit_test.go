package exittest6

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"testing"

	"skeinworks/shim/internal/node/update"
)

type memFS struct{ files map[string][]byte }

func (f *memFS) ReadFile(p string) ([]byte, error) {
	b, ok := f.files[p]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return append([]byte(nil), b...), nil
}
func (f *memFS) WriteFile(p string, d []byte) error {
	f.files[p] = append([]byte(nil), d...)
	return nil
}
func (f *memFS) Rename(a, b string) error {
	v, ok := f.files[a]
	if !ok {
		return fs.ErrNotExist
	}
	f.files[b] = v
	delete(f.files, a)
	return nil
}
func (f *memFS) Remove(p string) error {
	if _, ok := f.files[p]; !ok {
		return fs.ErrNotExist
	}
	delete(f.files, p)
	return nil
}
func (f *memFS) Exists(p string) (bool, error) { _, ok := f.files[p]; return ok, nil }

func TestG6Exit_StagedInstallAndRollback(t *testing.T) {
	ks, privs := releaseKeys()
	owner := key("owner")
	fsys := &memFS{files: map[string][]byte{
		"bin/skein-node":         []byte("old-binary"),
		"data/projection.sqlite": []byte("projection-v1"),
		"data/gui.sqlite":        []byte("gui-v1"),
		"data/authlog.sqlite":    []byte("authority-log"),
	}}
	m, err := update.NewMachine(update.Config{
		FS: fsys, Keys: ks, Platform: update.Platform{OS: "linux", Arch: "amd64"},
		OwnerPub: owner.Public().(ed25519.PublicKey),
		Paths: update.Paths{Binary: "bin/skein-node", Staged: "bin/staged", Previous: "bin/previous", SnapshotDir: "snapshots",
			ProjectionDB: "data/projection.sqlite", GuiDB: "data/gui.sqlite", Floor: "state/floor", State: "state/machine", Rebuild: "state/rebuild"},
	})
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte("new-binary")
	sum := sha256.Sum256(artifact)
	p := update.Payload{AppID: "skein-node", Version: "1.1.0", OS: "linux", Arch: "amd64", SHA256: hex.EncodeToString(sum[:])}
	var sigs []update.Signature
	for _, i := range []int{0, 1} {
		sigs = append(sigs, update.Signature{KeyIndex: i, Sig: ed25519.Sign(privs[i], releaseBytes(t, p))})
	}
	if err := m.Stage(artifact, p, sigs[:1]); err == nil {
		t.Fatal("release with one signature staged")
	}
	if err := m.Stage(artifact, p, sigs); err != nil {
		t.Fatalf("stage: %v", err)
	}
	if err := m.Install(); err != nil {
		t.Fatalf("install: %v", err)
	}
	if !bytes.Equal(fsys.files["bin/skein-node"], artifact) || !bytes.Equal(fsys.files["bin/previous"], []byte("old-binary")) {
		t.Fatal("install did not swap the binary and keep the previous one")
	}
	if _, ok := fsys.files["snapshots/projection.sqlite"]; !ok {
		t.Fatal("projection snapshot missing")
	}
	// Not enough probes: stays probing, floor not persisted.
	if reasons, err := m.Probe(nil, update.Roles{Kinds: []string{update.ProbeKindSignIn}, Solo: true, QuorumSize: 1}); err != nil || len(reasons) == 0 {
		t.Fatalf("empty probes: %v %v", reasons, err)
	}
	if _, ok := fsys.files["state/floor"]; ok {
		t.Fatal("floor persisted before the probes passed")
	}
	if err := m.Rollback(); err != nil {
		t.Fatalf("automatic rollback: %v", err)
	}
	if !bytes.Equal(fsys.files["bin/skein-node"], []byte("old-binary")) {
		t.Fatalf("rollback did not restore the previous binary: %q", fsys.files["bin/skein-node"])
	}
	if !bytes.Equal(fsys.files["data/projection.sqlite"], []byte("projection-v1")) {
		t.Fatal("rollback did not restore the projection database")
	}
	if !bytes.Equal(fsys.files["data/authlog.sqlite"], []byte("authority-log")) {
		t.Fatal("rollback touched the authority log")
	}
	if ok, err := m.RebuildMarked(); err != nil || !ok {
		t.Fatalf("projection rebuild not marked after rollback: %v %v", ok, err)
	}
}
