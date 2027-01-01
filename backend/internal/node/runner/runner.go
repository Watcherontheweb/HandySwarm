// Package runner starts one tool invocation on behalf of a signed job. It is a
// skeleton: it pulls one invocation by id and fencing token from the node
// socket, opens paths only through os.Root at the workspace root, and starts
// the tool with an empty environment plus a per-tool allowlist of variables.
// Launching under a sandbox is G5-11.
//
// Rules this package enforces:
//
//   - a stale fencing token refuses before anything starts;
//   - environment overrides from the request (PATH, LD_PRELOAD, PYTHONPATH,
//     GIT_* and anything not on the allowlist) are dropped, never passed;
//   - argv is executed as an array, never through a shell;
//   - HOME points at a fresh private directory;
//   - output directories must live outside the source tree;
//   - the run refuses when any .pyc or .pyo exists under the workspace root;
//   - the runner never reads a clock to grant anything (CONTRACT R1, R5).
package runner

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// Refusal errors. Each carries a fixed message only: no argument text, path or
// secret ever reaches an error string (CONTRACT 6, 11).
var (
	ErrStaleToken       = errors.New("runner: fencing token is stale")
	ErrEmptyArgv        = errors.New("runner: invocation carries no argv")
	ErrBytecode         = errors.New("runner: compiled python bytecode under the workspace root")
	ErrPathEscape       = errors.New("runner: path escapes the workspace root")
	ErrOutputInsideRoot = errors.New("runner: output directory is inside the source tree")
)

// Invocation is one job the node socket hands the runner. Token is the fencing
// token the invocation was issued under; Run refuses when it does not match the
// token the caller holds. Env is what the request asked for; most of it is
// dropped (see buildEnv). Path is a path inside the workspace root the tool
// works on, empty when there is none. Outputs are directories outside the
// source tree the tool may write to.
type Invocation struct {
	ID      string
	Token   uint64
	Argv    []string
	Env     map[string]string
	Path    string
	Outputs []string
}

// Client pulls one invocation by id and fencing token from the node socket.
// Tests fake it; the real client lands with the next slice.
type Client interface {
	Pull(ctx context.Context, id string, token uint64) (Invocation, error)
}

// Launcher starts the tool. The default runs argv as an array with no shell;
// tests fake it so nothing is spawned and no clock is read.
type Launcher interface {
	Start(ctx context.Context, argv, env []string, dir string) error
}

type execLauncher struct{}

func (execLauncher) Start(ctx context.Context, argv, env []string, dir string) error {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Dir = dir
	return cmd.Run()
}

// Config wires a Runner. AllowEnv is the per-tool allowlist of environment
// variables the request may set; everything else is dropped. HomeDir is the
// fresh private HOME; when empty, Run creates one.
type Config struct {
	Client   Client
	Root     string
	AllowEnv []string
	HomeDir  string
	Launcher Launcher
}

// Runner holds one configuration. It reads no clock and holds no state.
type Runner struct{ cfg Config }

// New builds a Runner. A nil Launcher defaults to the array exec.
func New(cfg Config) *Runner {
	if cfg.Launcher == nil {
		cfg.Launcher = execLauncher{}
	}
	return &Runner{cfg: cfg}
}

// Run pulls the invocation and starts the tool. Every refusal happens before
// the launcher is touched.
func (r *Runner) Run(ctx context.Context, id string, token uint64) error {
	inv, err := r.cfg.Client.Pull(ctx, id, token)
	if err != nil {
		return err
	}
	if inv.Token != token {
		return ErrStaleToken
	}
	if len(inv.Argv) == 0 {
		return ErrEmptyArgv
	}
	if err := scanBytecode(r.cfg.Root); err != nil {
		return err
	}
	rootDir, err := os.OpenRoot(r.cfg.Root)
	if err != nil {
		return err
	}
	defer rootDir.Close()
	if inv.Path != "" {
		if _, err := rootDir.Open(inv.Path); err != nil {
			return ErrPathEscape
		}
	}
	for _, out := range inv.Outputs {
		if err := prepareOutput(r.cfg.Root, out); err != nil {
			return err
		}
	}
	home := r.cfg.HomeDir
	if home == "" {
		home, err = os.MkdirTemp("", "skein-home-")
		if err != nil {
			return err
		}
	}
	env := buildEnv(inv.Env, r.cfg.AllowEnv, home)
	return r.cfg.Launcher.Start(ctx, inv.Argv, env, r.cfg.Root)
}

// scanBytecode refuses a workspace root that holds any .pyc or .pyo anywhere
// under it.
func scanBytecode(root string) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		name := strings.ToLower(d.Name())
		if strings.HasSuffix(name, ".pyc") || strings.HasSuffix(name, ".pyo") {
			return ErrBytecode
		}
		return nil
	})
}

// prepareOutput refuses an output directory inside the source tree and creates
// one outside it.
func prepareOutput(root, out string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	absOut, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	if absOut == absRoot || strings.HasPrefix(absOut, absRoot+string(filepath.Separator)) {
		return ErrOutputInsideRoot
	}
	return os.MkdirAll(absOut, 0o700)
}

// deniedEnv are never passed, even when the allowlist names them.
var deniedEnv = map[string]bool{
	"PATH":       true,
	"LD_PRELOAD": true,
	"PYTHONPATH": true,
	"HOME":       true,
}

func envDenied(key string) bool {
	if deniedEnv[key] {
		return true
	}
	return strings.HasPrefix(key, "GIT_")
}

// buildEnv returns the empty environment plus the private HOME plus exactly
// the allowlisted, non-denied variables of the request, in a stable order.
func buildEnv(request map[string]string, allow []string, home string) []string {
	allowed := make(map[string]bool, len(allow))
	for _, k := range allow {
		allowed[k] = true
	}
	keys := make([]string, 0, len(request))
	for k := range request {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env := []string{"HOME=" + home}
	for _, k := range keys {
		if envDenied(k) || !allowed[k] {
			continue
		}
		env = append(env, k+"="+request[k])
	}
	return env
}
