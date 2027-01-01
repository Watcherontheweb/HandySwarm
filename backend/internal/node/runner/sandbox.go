package runner

import (
	"sort"
)

// SeccompFilter is the hook for a seccomp filter file descriptor. It is left
// as an interface: this slice ships no production implementation, and the
// next slice that wires one says so in its commit message.
type SeccompFilter interface {
	// Argv returns the extra bwrap arguments that install the filter.
	Argv() []string
}

// SandboxConfig describes one sandboxed invocation. BuildArgv is pure: it
// reads no clock, touches no file and starts nothing.
type SandboxConfig struct {
	// Argv is the tool invocation to run inside the sandbox.
	Argv []string
	// Root is the workspace root the tool works on.
	Root string
	// HomeDir is the fresh private HOME inside the sandbox.
	HomeDir string
	// Egress is true when the signed grant allows egress through
	// skein-egress. Without it the network is unshared.
	Egress bool
	// WritableRoot is true when the invocation writes inside Root.
	WritableRoot bool
	// AllowEnv is the per-tool allowlist of environment variables.
	AllowEnv []string
	// Env is what the request asked for; most of it is dropped.
	Env map[string]string
	// Seccomp is the optional seccomp filter fd hook.
	Seccomp SeccompFilter
	// Mounts are additional server-selected files and folders.
	Mounts []SandboxMount
}

// SandboxMount binds one host path at a fixed location inside the sandbox.
type SandboxMount struct {
	Source   string
	Target   string
	Writable bool
	Device   bool
	Temporary bool
}

// systemBinds are the read-only binds of the system dirs. /run and /var/run
// are never bound: no host socket reaches the sandbox.
var systemBinds = [][2]string{
	{"/usr", "/usr"},
	{"/bin", "/bin"},
	{"/lib", "/lib"},
	{"/etc", "/etc"},
}

// BuildArgv returns the bwrap argv for one invocation. It refuses an empty
// argv. The network is unshared unless cfg.Egress is set; the environment is
// cleared and only allowlisted, non-denied variables are set.
func BuildArgv(cfg SandboxConfig) ([]string, error) {
	if len(cfg.Argv) == 0 {
		return nil, ErrEmptyArgv
	}
	argv := []string{"bwrap"}
	if cfg.Egress {
		// Everything unshared except the network, which the egress
		// grant opens through skein-egress.
		argv = append(argv, "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup")
	} else {
		argv = append(argv, "--unshare-all")
	}
	argv = append(argv, "--die-with-parent", "--new-session")
	argv = append(argv, "--clearenv")
	argv = append(argv, setenvArgv(cfg.Env, cfg.AllowEnv)...)
	for _, b := range systemBinds {
		argv = append(argv, "--ro-bind", b[0], b[1])
	}
	argv = append(argv, "--proc", "/proc", "--dev", "/dev")
	if cfg.HomeDir != "" {
		argv = append(argv, "--tmpfs", cfg.HomeDir)
	}
	if cfg.Root != "" {
		if cfg.WritableRoot {
			argv = append(argv, "--bind", cfg.Root, cfg.Root)
		} else {
			argv = append(argv, "--ro-bind", cfg.Root, cfg.Root)
		}
	}
	for _, m := range cfg.Mounts {
		if m.Temporary {
			argv = append(argv, "--tmpfs", m.Target)
			continue
		}
		mode := "--ro-bind"
		if m.Writable {
			mode = "--bind"
		}
		if m.Device {
			mode = "--dev-bind"
		}
		argv = append(argv, mode, m.Source, m.Target)
	}
	if cfg.Seccomp != nil {
		argv = append(argv, cfg.Seccomp.Argv()...)
	}
	argv = append(argv, "--")
	argv = append(argv, cfg.Argv...)
	return argv, nil
}

// setenvArgv returns the --setenv pairs for the allowlisted, non-denied
// variables of the request, in a stable order.
func setenvArgv(request map[string]string, allow []string) []string {
	allowed := make(map[string]bool, len(allow))
	for _, k := range allow {
		allowed[k] = true
	}
	keys := make([]string, 0, len(request))
	for k := range request {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		if envDenied(k) || !allowed[k] {
			continue
		}
		out = append(out, "--setenv", k, request[k])
	}
	return out
}
