package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeClient struct {
	inv   Invocation
	err   error
	pulls int
}

func (c *fakeClient) Pull(_ context.Context, _ string, _ uint64) (Invocation, error) {
	c.pulls++
	return c.inv, c.err
}

type fakeLauncher struct {
	started bool
	argv    []string
	env     []string
	dir     string
	err     error
}

func (l *fakeLauncher) Start(_ context.Context, argv, env []string, dir string) error {
	l.started = true
	l.argv = append([]string(nil), argv...)
	l.env = append([]string(nil), env...)
	l.dir = dir
	return l.err
}

func envValue(env []string, key string) (string, bool) {
	prefix := key + "="
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			return strings.TrimPrefix(e, prefix), true
		}
	}
	return "", false
}

func TestG5Runner_StaleTokenRefusesBeforeStart(t *testing.T) {
	root := t.TempDir()
	l := &fakeLauncher{}
	r := New(Config{
		Client:   &fakeClient{inv: Invocation{ID: "inv-1", Token: 7, Argv: []string{"tool"}}},
		Root:     root,
		Launcher: l,
	})
	err := r.Run(context.Background(), "inv-1", 8)
	if !errors.Is(err, ErrStaleToken) {
		t.Fatalf("Run() error = %v, want ErrStaleToken", err)
	}
	if l.started {
		t.Fatal("launcher started on a stale token")
	}
}

func TestG5Runner_EnvOverridesDropped(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	l := &fakeLauncher{}
	inv := Invocation{
		ID:    "inv-1",
		Token: 1,
		Argv:  []string{"tool"},
		Env: map[string]string{
			"PATH":       "/bin",
			"LD_PRELOAD": "preload.so",
			"PYTHONPATH": "elsewhere",
			"GIT_DIR":    ".git",
			"LANG":       "C",
			"OTHER":      "value",
		},
	}
	r := New(Config{
		Client:   &fakeClient{inv: inv},
		Root:     root,
		AllowEnv: []string{"LANG"},
		HomeDir:  home,
		Launcher: l,
	})
	if err := r.Run(context.Background(), "inv-1", 1); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	for _, key := range []string{"PATH", "LD_PRELOAD", "PYTHONPATH", "GIT_DIR", "OTHER"} {
		if _, ok := envValue(l.env, key); ok {
			t.Fatalf("environment passed %q through", key)
		}
	}
	if v, ok := envValue(l.env, "LANG"); !ok || v != "C" {
		t.Fatalf("allowlisted LANG not passed: %v", l.env)
	}
}

func TestG5Runner_PathEscapeThroughSymlinkRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	l := &fakeLauncher{}
	inv := Invocation{ID: "inv-1", Token: 1, Argv: []string{"tool"}, Path: "link/file"}
	r := New(Config{Client: &fakeClient{inv: inv}, Root: root, Launcher: l})
	err := r.Run(context.Background(), "inv-1", 1)
	if !errors.Is(err, ErrPathEscape) {
		t.Fatalf("Run() error = %v, want ErrPathEscape", err)
	}
	if l.started {
		t.Fatal("launcher started on a path escape")
	}
}

func TestG5Runner_PathEscapeThroughDotDotRefused(t *testing.T) {
	root := t.TempDir()
	l := &fakeLauncher{}
	inv := Invocation{ID: "inv-1", Token: 1, Argv: []string{"tool"}, Path: "../escape"}
	r := New(Config{Client: &fakeClient{inv: inv}, Root: root, Launcher: l})
	err := r.Run(context.Background(), "inv-1", 1)
	if !errors.Is(err, ErrPathEscape) {
		t.Fatalf("Run() error = %v, want ErrPathEscape", err)
	}
	if l.started {
		t.Fatal("launcher started on a path escape")
	}
}

func TestG5Runner_BytecodeRefused(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "pkg"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "pkg", "mod.pyc"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := &fakeLauncher{}
	inv := Invocation{ID: "inv-1", Token: 1, Argv: []string{"tool"}}
	r := New(Config{Client: &fakeClient{inv: inv}, Root: root, Launcher: l})
	err := r.Run(context.Background(), "inv-1", 1)
	if !errors.Is(err, ErrBytecode) {
		t.Fatalf("Run() error = %v, want ErrBytecode", err)
	}
	if l.started {
		t.Fatal("launcher started with bytecode under the root")
	}
}

func TestG5Runner_ArgvPassedUnchanged(t *testing.T) {
	root := t.TempDir()
	l := &fakeLauncher{}
	argv := []string{"tool", "a b", "--flag=value", "", "plain"}
	inv := Invocation{ID: "inv-1", Token: 1, Argv: argv}
	r := New(Config{Client: &fakeClient{inv: inv}, Root: root, Launcher: l})
	if err := r.Run(context.Background(), "inv-1", 1); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(l.argv) != len(argv) {
		t.Fatalf("argv length = %d, want %d", len(l.argv), len(argv))
	}
	for i := range argv {
		if l.argv[i] != argv[i] {
			t.Fatalf("argv[%d] = %q, want %q", i, l.argv[i], argv[i])
		}
	}
	if l.dir != root {
		t.Fatalf("working dir = %q, want the workspace root", l.dir)
	}
}

func TestG5Runner_HomePrivate(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	l := &fakeLauncher{}
	inv := Invocation{
		ID:    "inv-1",
		Token: 1,
		Argv:  []string{"tool"},
		Env:   map[string]string{"HOME": "/not/private", "LANG": "C"},
	}
	r := New(Config{Client: &fakeClient{inv: inv}, Root: root, HomeDir: home, Launcher: l})
	if err := r.Run(context.Background(), "inv-1", 1); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if v, ok := envValue(l.env, "HOME"); !ok || v != home {
		t.Fatalf("HOME = %q (present %v), want the private dir", v, ok)
	}
	if len(l.env) != 1 {
		t.Fatalf("environment = %v, want only the private HOME", l.env)
	}
}

func TestG5Runner_OutputInsideRootRefused(t *testing.T) {
	root := t.TempDir()
	l := &fakeLauncher{}
	inv := Invocation{ID: "inv-1", Token: 1, Argv: []string{"tool"}, Outputs: []string{filepath.Join(root, "out")}}
	r := New(Config{Client: &fakeClient{inv: inv}, Root: root, Launcher: l})
	err := r.Run(context.Background(), "inv-1", 1)
	if !errors.Is(err, ErrOutputInsideRoot) {
		t.Fatalf("Run() error = %v, want ErrOutputInsideRoot", err)
	}
	if l.started {
		t.Fatal("launcher started with an output inside the source tree")
	}
}

func TestG5Runner_OutputOutsideCreated(t *testing.T) {
	root := t.TempDir()
	out := filepath.Join(t.TempDir(), "out")
	l := &fakeLauncher{}
	inv := Invocation{ID: "inv-1", Token: 1, Argv: []string{"tool"}, Outputs: []string{out}}
	r := New(Config{Client: &fakeClient{inv: inv}, Root: root, Launcher: l})
	if err := r.Run(context.Background(), "inv-1", 1); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if st, err := os.Stat(out); err != nil || !st.IsDir() {
		t.Fatalf("output directory not created: %v", err)
	}
}
