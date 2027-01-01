//go:build devnode

package initcmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/initflow"
	"skeinworks/shim/internal/node/keystore"
)

// TestG2CmdInit_FullFakeInit runs a complete fake init to a committed genesis
// in a temp state dir and checks that the genesis marker exists afterwards.
func TestG2CmdInit_FullFakeInit(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	deps, _, _, gen, conf, _ := devnodeInitDeps(dir)

	res, err := initflow.Run(deps)
	if err != nil {
		t.Fatalf("initflow.Run: %v", err)
	}
	if res.AlreadyInitialised {
		t.Fatal("expected a fresh init, got AlreadyInitialised")
	}
	if res.NotConfirmed {
		t.Fatal("expected confirmed, got NotConfirmed")
	}
	if !gen.committed {
		t.Fatal("expected genesis to be committed")
	}
	if !conf.stored {
		t.Fatal("expected confirm to be called")
	}

	markerPath := filepath.Join(dir, "init", "genesis.committed")
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("genesis.committed marker not found: %v", err)
	}
}

// TestG2CmdInit_NotTerminalExits2 checks that when the display refuses the
// read-back the init errors and the state dir has no genesis.
func TestG2CmdInit_NotTerminalExits2(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	st, err := keystore.Open(dir)
	if err != nil {
		t.Fatalf("keystore.Open: %v", err)
	}

	disp := &fakeTerminalDisplay{readBackOK: false}
	emb := &embeddedFake{}
	pk := &fakePasskey{}
	gen := &fakeGenesis{}
	conf := &fakeConfirm{stored: true}

	deps := initflow.Deps{
		State:           st,
		Embedded:        emb,
		PromptAuthKey:   func() (string, error) { return "key", nil },
		Display:         disp,
		Passkey:         pk,
		Genesis:         gen,
		Confirm:         conf,
		HouseholdRandom: strings.NewReader("00000000000000000000000000000000"),
		Random:          strings.NewReader("0000000000000000000000000000000000000000000000000000000000000000"),
		Positions:       strings.NewReader("00"),
		Fault:           nil,
	}

	_, err = initflow.Run(deps)
	if err == nil {
		t.Fatal("expected an error when display refuses, got nil")
	}

	markerPath := filepath.Join(dir, "init", "genesis.committed")
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("expected no genesis.committed marker, got err=%v", err)
	}
}

// TestG2CmdInit_CrashFaultThenRerun checks that a crash fault mid-way followed
// by a re-run produces the void notice and that no seed is written to a marker.
func TestG2CmdInit_CrashFaultThenRerun(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	faultPoint := initflow.PointAfterStep3
	deps, _, _, _, _, _ := devnodeInitDeps(dir)
	deps.Fault = func(p initflow.Point) error {
		if p == faultPoint {
			return errors.New("simulated crash")
		}
		return nil
	}

	_, err := initflow.Run(deps)
	if err == nil {
		t.Fatal("expected a crash error, got nil")
	}

	deps2, _, _, gen2, _, _ := devnodeInitDeps(dir)
	res, err := initflow.Run(deps2)
	if err != nil {
		t.Fatalf("second initflow.Run: %v", err)
	}
	if res.Notice == "" {
		t.Fatal("expected a void notice on re-run after crash")
	}
	if !strings.Contains(res.Notice, "void") {
		t.Fatalf("expected notice to mention 'void', got: %s", res.Notice)
	}
	if !gen2.committed {
		t.Fatal("expected genesis to be committed on re-run")
	}

	initDir := filepath.Join(dir, "init")
	entries, err := os.ReadDir(initDir)
	if err != nil {
		t.Fatalf("ReadDir init: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(initDir, e.Name()))
		if err != nil {
			t.Fatalf("ReadFile %s: %v", e.Name(), err)
		}
		content := string(data)
		if len(content) > 200 && strings.Contains(content, " ") {
			t.Fatalf("marker %s looks like it contains sheet words", e.Name())
		}
	}
}

// TestG2CmdInit_DefaultBuildExits2 checks that the default embedded adapter
// refuses with the embedded-node message, which is what the default build
// (no devnode tag) exits 2 on.
func TestG2CmdInit_DefaultBuildExits2(t *testing.T) {
	emb := EmbeddedNone{}
	_, ok := emb.Identity()
	if ok {
		t.Fatal("embeddedNone.Identity should return false")
	}
	_, err := emb.Up(func() (string, error) { return "", nil })
	if err == nil {
		t.Fatal("embeddedNone.Up should return an error")
	}
	if !strings.Contains(err.Error(), "the embedded tailnet node is not built into this binary") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

// TestG2CmdInit_AuthKeyNeverInOutput checks that the auth key never appears in
// captured output during a full fake init.
func TestG2CmdInit_AuthKeyNeverInOutput(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	const secretKey = "super-secret-auth-key-do-not-log"

	deps, _, _, _, _, _ := devnodeInitDeps(dir)
	deps.PromptAuthKey = func() (string, error) {
		return secretKey, nil
	}

	or, ow, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	er, ew, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStdout, oldStderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = ow, ew
	_, runErr := initflow.Run(deps)
	os.Stdout, os.Stderr = oldStdout, oldStderr
	ow.Close()
	ew.Close()
	var stdout, stderr bytes.Buffer
	_, _ = stdout.ReadFrom(or)
	_, _ = stderr.ReadFrom(er)
	if runErr != nil {
		t.Fatalf("initflow.Run: %v", runErr)
	}

	combined := stdout.String() + stderr.String()
	if strings.Contains(combined, secretKey) {
		t.Fatalf("auth key appeared in output: %q", combined)
	}

	initDir := filepath.Join(dir, "init")
	entries, err := os.ReadDir(initDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(initDir, e.Name()))
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if strings.Contains(string(data), secretKey) {
			t.Fatalf("auth key found in marker file %s", e.Name())
		}
	}
}
