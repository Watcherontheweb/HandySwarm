package runner

import (
	"errors"
	"testing"
)

func containsArgv(argv []string, want string) bool {
	for _, a := range argv {
		if a == want {
			return true
		}
	}
	return false
}

func TestG5Sandbox_GoldenArgv(t *testing.T) {
	got, err := BuildArgv(SandboxConfig{
		Argv:     []string{"tool-a"},
		Root:     "/srv/root-a",
		HomeDir:  "/srv/home-a",
		AllowEnv: []string{"LANG", "PATH"},
		Env:      map[string]string{"LANG": "C.UTF-8", "PATH": "/usr/bin", "LD_PRELOAD": "preload-me"},
	})
	if err != nil {
		t.Fatalf("BuildArgv: %v", err)
	}
	want := []string{
		"bwrap",
		"--unshare-all",
		"--die-with-parent",
		"--new-session",
		"--clearenv",
		"--setenv", "LANG", "C.UTF-8",
		"--ro-bind", "/usr", "/usr",
		"--ro-bind", "/bin", "/bin",
		"--ro-bind", "/lib", "/lib",
		"--ro-bind", "/etc", "/etc",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/srv/home-a",
		"--ro-bind", "/srv/root-a", "/srv/root-a",
		"--",
		"tool-a",
	}
	if len(got) != len(want) {
		t.Fatalf("argv length %d, want %d: %q", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("argv[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestG5Sandbox_NetworkUnsharedWithoutEgress(t *testing.T) {
	got, err := BuildArgv(SandboxConfig{Argv: []string{"tool-a"}})
	if err != nil {
		t.Fatalf("BuildArgv: %v", err)
	}
	if !containsArgv(got, "--unshare-all") {
		t.Fatalf("network is not unshared: %q", got)
	}
	if containsArgv(got, "--share-net") {
		t.Fatalf("network is shared without a grant: %q", got)
	}
}

func TestG5Sandbox_EgressGrantLeavesNetworkShared(t *testing.T) {
	got, err := BuildArgv(SandboxConfig{Argv: []string{"tool-a"}, Egress: true})
	if err != nil {
		t.Fatalf("BuildArgv: %v", err)
	}
	if containsArgv(got, "--unshare-all") || containsArgv(got, "--unshare-net") {
		t.Fatalf("egress grant did not leave the network shared: %q", got)
	}
	if !containsArgv(got, "--unshare-user") {
		t.Fatalf("egress grant dropped the other unshares: %q", got)
	}
}

func TestG5Sandbox_EnvClearedAndAllowlisted(t *testing.T) {
	got, err := BuildArgv(SandboxConfig{
		Argv:     []string{"tool-a"},
		AllowEnv: []string{"LANG", "PATH", "LD_PRELOAD", "HOME"},
		Env: map[string]string{
			"LANG":       "C.UTF-8",
			"PATH":       "/usr/bin",
			"LD_PRELOAD": "preload-me",
			"HOME":       "/srv/evil-home",
			"GIT_DIR":    "/srv/gitdir",
		},
	})
	if err != nil {
		t.Fatalf("BuildArgv: %v", err)
	}
	if !containsArgv(got, "--clearenv") {
		t.Fatalf("environment is not cleared: %q", got)
	}
	if !containsArgv(got, "LANG") {
		t.Fatalf("allowlisted variable is missing: %q", got)
	}
	for _, bad := range []string{"/usr/bin", "preload-me", "/srv/evil-home", "/srv/gitdir"} {
		if containsArgv(got, bad) {
			t.Fatalf("denied or unallowlisted value reached the sandbox: %q", got)
		}
	}
}

func TestG5Sandbox_NoSocketBinds(t *testing.T) {
	got, err := BuildArgv(SandboxConfig{Argv: []string{"tool-a"}, Root: "/srv/root-a", HomeDir: "/srv/home-a"})
	if err != nil {
		t.Fatalf("BuildArgv: %v", err)
	}
	for _, a := range got {
		if a == "/run" || a == "/var/run" {
			t.Fatalf("argv binds a socket directory: %q", got)
		}
	}
}

func TestG5Sandbox_RootReadOnlyWithoutWrites(t *testing.T) {
	got, err := BuildArgv(SandboxConfig{Argv: []string{"tool-a"}, Root: "/srv/root-a"})
	if err != nil {
		t.Fatalf("BuildArgv: %v", err)
	}
	if containsArgv(got, "--bind") {
		t.Fatalf("root is writable without a write grant: %q", got)
	}
	if !containsArgv(got, "/srv/root-a") {
		t.Fatalf("root is not bound at all: %q", got)
	}
}

func TestG5Sandbox_RootWritableWithWrites(t *testing.T) {
	got, err := BuildArgv(SandboxConfig{Argv: []string{"tool-a"}, Root: "/srv/root-a", WritableRoot: true})
	if err != nil {
		t.Fatalf("BuildArgv: %v", err)
	}
	found := false
	for i := 0; i+2 < len(got); i++ {
		if got[i] == "--bind" && got[i+1] == "/srv/root-a" && got[i+2] == "/srv/root-a" {
			found = true
		}
	}
	if !found {
		t.Fatalf("root is not read-write with a write grant: %q", got)
	}
}

func TestG5Sandbox_EmptyArgvRefused(t *testing.T) {
	_, err := BuildArgv(SandboxConfig{})
	if !errors.Is(err, ErrEmptyArgv) {
		t.Fatalf("BuildArgv error = %v, want ErrEmptyArgv", err)
	}
}

type fakeSeccomp struct{}

func (fakeSeccomp) Argv() []string { return []string{"--seccomp-fd", "7"} }

func TestG5Sandbox_SeccompHookAppended(t *testing.T) {
	got, err := BuildArgv(SandboxConfig{Argv: []string{"tool-a"}, Seccomp: fakeSeccomp{}})
	if err != nil {
		t.Fatalf("BuildArgv: %v", err)
	}
	if !containsArgv(got, "--seccomp-fd") || !containsArgv(got, "7") {
		t.Fatalf("seccomp hook argv is missing: %q", got)
	}
}
