//go:build devnode

package main

// G6-22: end-to-end coverage of the update wiring (G6-21) through the command table:
// stage, install, probe, the version floor, and rollback with the rebuild marker.
// Synthetic data only; no timers, no network. No test here skips.

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/update"
)

type g622UpdateEnv struct {
	state, bin string
	keys       []ed25519.PrivateKey
}

func g622UpdateSetup(t *testing.T) *g622UpdateEnv {
	t.Helper()
	e := &g622UpdateEnv{state: t.TempDir()}
	e.keys = updateTestKeys(t)
	updateTestWriteKeys(t, e.state, e.keys)
	e.bin = filepath.Join(e.state, "bin")
	updateTestWrite(t, e.bin, "orig")
	updateTestWrite(t, filepath.Join(e.state, "projection.db"), "proj-old")
	updateTestWrite(t, filepath.Join(e.state, "gui.db"), "gui-old")
	return e
}

// release writes one artifact and its two-signature release file and returns
// the pair as "artifact" and "release" joined by a newline.
func (e *g622UpdateEnv) release(t *testing.T, version string, art []byte) string {
	t.Helper()
	artPath := filepath.Join(e.state, "art-"+version)
	updateTestWrite(t, artPath, string(art))
	raw, err := json.Marshal(updateTestRelease(t, version, art, e.keys, 2))
	if err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join(e.state, "release-"+version+".json")
	updateTestWrite(t, rel, string(raw))
	return artPath + "\n" + rel
}

func g622Stage(t *testing.T, state, bin, pair string) int {
	t.Helper()
	parts := strings.SplitN(pair, "\n", 2)
	code, _, _ := updateTestRun(t, "stage", "-state", state, "-binary", bin, "-artifact", parts[0], "-release", parts[1])
	return code
}

func g622Evidence(t *testing.T, state string) string {
	t.Helper()
	ev := updateEvidenceFile{
		Events: []update.ProbeEvent{
			{Kind: update.ProbeKindSignIn, OK: true, Distinct: "e1"},
			{Kind: update.ProbeKindTurn, OK: true, Distinct: "e2"},
			{Kind: update.ProbeKindCheckpoint, OK: true, Distinct: "e3"},
			{Kind: update.ProbeKindTurn, OK: true, Distinct: "e4"},
			{Kind: update.ProbeKindSignIn, OK: true, Distinct: "e5"},
		},
		Roles: update.Roles{Kinds: []string{update.ProbeKindSignIn, update.ProbeKindTurn, update.ProbeKindCheckpoint}, Solo: true, QuorumSize: 1},
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(state, "evidence.json")
	updateTestWrite(t, p, string(raw))
	return p
}

func g622Read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Stage, install, probe with evidence: the floor moves to the new version, the
// binary is swapped, and an older signed release is refused afterwards.
func TestG6Exit_UpdateStageInstallProbeMovesFloor(t *testing.T) {
	e := g622UpdateSetup(t)
	state, bin := e.state, e.bin
	if code := g622Stage(t, state, bin, e.release(t, "1.1.0", []byte("v1.1"))); code != 0 {
		t.Fatalf("stage exit = %d", code)
	}
	_, out, _ := updateTestRun(t, "status", "-state", state)
	if !strings.Contains(out, "state=staged") {
		t.Fatalf("want state=staged, got %q", out)
	}
	if code, _, _ := updateTestRun(t, "install", "-state", state, "-binary", bin); code != 0 {
		t.Fatalf("install exit = %d", code)
	}
	if got := g622Read(t, bin); got != "v1.1" {
		t.Fatalf("binary after install = %q", got)
	}
	ev := g622Evidence(t, state)
	if code, _, _ := updateTestRun(t, "probe", "-state", state, "-evidence", ev); code != 0 {
		t.Fatalf("probe exit = %d", code)
	}
	if got := strings.TrimSpace(g622Read(t, filepath.Join(state, "update", "floor"))); got != "1.1.0" {
		t.Fatalf("floor = %q, want 1.1.0", got)
	}
	if code := g622Stage(t, state, bin, e.release(t, "1.0.0", []byte("v1.0"))); code == 0 {
		t.Fatal("a release below the committed floor was staged")
	}
	if got := g622Read(t, bin); got != "v1.1" {
		t.Fatalf("refused stage changed the binary: %q", got)
	}
}

// Install then roll back before the probe commits: the previous binary is back
// and the rebuild marker is written. No timer moves the floor or clears the marker.
func TestG6Exit_UpdateRollbackRestoresPrevious(t *testing.T) {
	e := g622UpdateSetup(t)
	state, bin := e.state, e.bin
	if code := g622Stage(t, state, bin, e.release(t, "1.2.0", []byte("v1.2"))); code != 0 {
		t.Fatalf("stage exit = %d", code)
	}
	if code, _, _ := updateTestRun(t, "install", "-state", state, "-binary", bin); code != 0 {
		t.Fatalf("install exit = %d", code)
	}
	if got := g622Read(t, bin); got != "v1.2" {
		t.Fatalf("binary after install = %q", got)
	}
	if code, _, _ := updateTestRun(t, "rollback", "-state", state, "-binary", bin); code != 0 {
		t.Fatalf("rollback exit = %d", code)
	}
	if got := g622Read(t, bin); got != "orig" {
		t.Fatalf("binary after rollback = %q, want orig", got)
	}
	if _, err := os.Stat(filepath.Join(state, "update", "rebuild")); err != nil {
		t.Fatalf("rebuild marker missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "update", "floor")); !os.IsNotExist(err) {
		t.Fatal("rollback without a committed probe wrote a floor")
	}
}

// Without release keys, stage refuses with the fixed sentence and stages nothing.
func TestG6Exit_UpdateNoReleaseKeysRefuses(t *testing.T) {
	state := t.TempDir()
	bin := filepath.Join(state, "bin")
	updateTestWrite(t, bin, "orig")
	updateTestWrite(t, filepath.Join(state, "art"), "x")
	updateTestWrite(t, filepath.Join(state, "rel.json"), "{}")
	code, _, errOut := updateTestRun(t, "stage", "-state", state, "-binary", bin, "-artifact", filepath.Join(state, "art"), "-release", filepath.Join(state, "rel.json"))
	if code != 2 {
		t.Fatalf("stage without release keys exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, updateReleaseKeysRefusal) {
		t.Fatalf("want fixed refusal, got %q", errOut)
	}
	if _, err := os.Stat(filepath.Join(state, "update", "staged")); !os.IsNotExist(err) {
		t.Fatal("refused stage wrote a staged file")
	}
}
