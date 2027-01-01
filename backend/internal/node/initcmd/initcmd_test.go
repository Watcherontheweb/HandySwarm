package initcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/initflow"
)

func runDefault(t *testing.T, args []string, stdin string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, Env{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errOut, Adapters: Default()})
	return code, out.String(), errOut.String()
}

func TestG2FX10_DefaultBuildRefusesWithTheEmbeddedNodeMessage(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runDefault(t, []string{"-state", dir}, "")
	if code != 2 || !strings.HasPrefix(errOut, "skein-node init: ") || !strings.Contains(errOut, "the embedded tailnet node is not built into this binary") || out != "" {
		t.Fatalf("exit %d out %q err %q", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "init", "genesis.committed")); err == nil {
		t.Fatal("a genesis was recorded")
	}
}

func TestG2FX10_FlagsAndExitCodes(t *testing.T) {
	if code, _, errOut := runDefault(t, nil, ""); code != 2 || !strings.Contains(errOut, "-state is required") {
		t.Fatalf("no -state: %d %q", code, errOut)
	}
	if code, _, _ := runDefault(t, []string{"-nope"}, ""); code != 2 {
		t.Fatalf("unknown flag: %d", code)
	}
	if code, _, _ := runDefault(t, []string{"-state", filepath.Join(t.TempDir(), "missing", "deeper")}, ""); code != 1 && code != 2 {
		t.Fatalf("unusable state dir: %d", code)
	}
}

func TestG2FX10_PromptReadsTheKeyAndNeverEchoesIt(t *testing.T) {
	var errOut bytes.Buffer
	key, err := PromptAuthKey(strings.NewReader("synthetic-key-123\n"), &errOut)()
	if err != nil || key != "synthetic-key-123" {
		t.Fatalf("%q %v", key, err)
	}
	if strings.Contains(errOut.String(), "synthetic-key-123") || !strings.Contains(errOut.String(), "auth key accepted (not stored)") {
		t.Fatalf("prompt output %q", errOut.String())
	}
	if _, err := PromptAuthKey(strings.NewReader("\n"), &errOut)(); err == nil {
		t.Fatal("an empty key was accepted")
	}
}

func TestG2FX10_TerminalDisplay(t *testing.T) {
	var out bytes.Buffer
	d := &TerminalDisplay{Stdin: strings.NewReader("beta\r\ngamma\n"), Stdout: &out}
	if err := d.Show([]string{"alpha"}); err == nil {
		t.Fatal("an unlisted terminal was not refused")
	}
	d.AllowUnlisted = true
	if err := d.Show([]string{"alpha", "beta", "gamma"}); err != nil || out.String() != "alpha\nbeta\ngamma\n" {
		t.Fatalf("show: %v %q", err, out.String())
	}
	if err := d.ReadBack([]string{"alpha", "beta", "gamma"}, []int{1, 2}); err != nil {
		t.Fatalf("read-back: %v", err)
	}
	d.Stdin = strings.NewReader("wrong\n")
	if err := d.ReadBack([]string{"alpha"}, []int{0}); err == nil {
		t.Fatal("a wrong word was accepted")
	}
	if err := d.ReadBack([]string{"alpha"}, []int{3}); err == nil {
		t.Fatal("a position out of range was accepted")
	}
}

var _ = initflow.VoidNotice
