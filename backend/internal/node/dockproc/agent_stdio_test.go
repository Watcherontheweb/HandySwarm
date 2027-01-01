//go:build linux

package dockproc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/dock"
)

// An ACP agent exits when stdin reaches end-of-file, and Hermes ACP crashes when
// stdout is a regular file. The supervisor must keep stdin open and give the
// agent pipes, while still writing the agent's output to agent.log.
func TestDockAgentStdioStaysOpenAndUsesPipes(t *testing.T) {
	work := t.TempDir()
	script := filepath.Join(work, "agent.py")
	body := `import os, select, stat, sys, time
def kind(fd):
    m = os.fstat(fd).st_mode
    return "pipe" if stat.S_ISFIFO(m) else "other"
print("stdin=" + kind(0), flush=True)
print("stdout=" + kind(1), flush=True)
r, _, _ = select.select([0], [], [], 1.0)
print("stdin=eof" if r else "stdin=open", flush=True)
print("agent-said-hello", flush=True)
time.sleep(5)
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	s := NewOSSupervisor(t.TempDir())
	rep, err := s.Launch(dock.LaunchRequest{InstanceID: "stdio-1", AdapterType: "custom", Mode: dock.ModeUnsandboxed, Argv: []string{"/usr/bin/python3", script}, WorkDir: work, ProfileDir: work})
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	defer s.Stop("stdio-1")
	if !s.Running("stdio-1") {
		t.Fatalf("agent not running after launch: %+v", rep)
	}
	var log string
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(filepath.Join(work, "agent.log"))
		log = string(b)
		if strings.Contains(log, "agent-said-hello") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, want := range []string{"stdin=pipe", "stdout=pipe", "stdin=open", "agent-said-hello"} {
		if !strings.Contains(log, want) {
			t.Errorf("agent.log missing %q; got:\n%s", want, log)
		}
	}
	if !s.Running("stdio-1") {
		t.Errorf("agent exited while its stdin should have stayed open")
	}
}

func TestPrepareHermesInstallsPrivateCopyAndLink(t *testing.T) {
	owner := t.TempDir()
	src := filepath.Join(owner, ".hermes", "installs", "key1")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "facts.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(owner, ".hermes", ".env"), []byte("SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	// A failed earlier start left a real installs folder behind.
	if err := os.MkdirAll(filepath.Join(work, ".hermes", "installs"), 0o700); err != nil {
		t.Fatal(err)
	}
	copyDir, at := prepareHermesInstalls(work, owner, "hermes", nil)
	if copyDir == "" || at != filepath.Join(owner, ".hermes", "installs") {
		t.Fatalf("copy=%q at=%q", copyDir, at)
	}
	if _, err := os.Stat(filepath.Join(copyDir, "key1", "facts.json")); err != nil {
		t.Fatalf("prepared store not copied: %v", err)
	}
	if _, err := os.Stat(filepath.Join(copyDir, ".env")); err == nil {
		t.Fatal("owner .env must not be copied")
	}
	link := filepath.Join(work, ".hermes", "installs")
	if target, err := os.Readlink(link); err != nil || target != at {
		t.Fatalf("installs link = %q, %v", target, err)
	}
	aside, _ := filepath.Glob(link + ".before-prepared-*")
	if len(aside) != 1 {
		t.Fatalf("old installs folder should be moved aside, found %v", aside)
	}
	// Second start reuses the copy and the link.
	copy2, at2 := prepareHermesInstalls(work, owner, "hermes", nil)
	if copy2 != copyDir || at2 != at {
		t.Fatalf("second prepare copy=%q at=%q", copy2, at2)
	}
	if c, a := prepareHermesInstalls(t.TempDir(), owner, "opencode", []string{"/usr/bin/opencode", "acp"}); c != "" || a != "" {
		t.Fatalf("non-Hermes adapter should not get a Hermes store: %q %q", c, a)
	}
}

func TestBwrapArgvBindsPrivateHermesInstalls(t *testing.T) {
	argv, err := BuildAgentBwrapArgv(BwrapProfile{WorkDir: "/tmp/w", Argv: []string{"/bin/true"}, HermesInstalls: "/tmp/w/.handyswarm-hermes-installs", HermesInstallsAt: "/srv/owner/.hermes/installs"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "--bind /tmp/w/.handyswarm-hermes-installs /srv/owner/.hermes/installs") {
		t.Fatalf("missing private Hermes installs bind: %s", joined)
	}
}
