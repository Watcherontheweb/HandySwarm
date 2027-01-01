package swarmdecomp

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// ResolvedToolchain describes a verified test program and the read-only
// directory that must be exposed inside bwrap when it lives outside /usr/bin.
type ResolvedToolchain struct {
	ProgramName string
	ProgramPath string
	BinDir      string
	BindRoot    string
}

// ResolveVerifyProgram resolves argv[0] on the host running tests without any
// hardcoded machine paths. Returns a clear plain-English error if missing.
func ResolveVerifyProgram(argv []string) (ResolvedToolchain, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return ResolvedToolchain{}, nil
	}
	prog := strings.TrimSpace(argv[0])
	found, err := exec.LookPath(prog)
	if err != nil && prog == "go" {
		if goroot := strings.TrimSpace(runtime.GOROOT()); goroot != "" {
			cand := filepath.Join(goroot, "bin", "go")
			if st, statErr := os.Stat(cand); statErr == nil && !st.IsDir() {
				found = cand
				err = nil
			}
		}
	}
	if err != nil || found == "" {
		return ResolvedToolchain{}, fmt.Errorf("test program %q was not found on this machine; install it or choose a different test command", prog)
	}
	abs, absErr := filepath.Abs(found)
	if absErr == nil {
		found = abs
	}
	if realPath, evalErr := filepath.EvalSymlinks(found); evalErr == nil && realPath != "" {
		found = realPath
	}
	binDir := filepath.Dir(found)
	bindRoot := ""
	if binDir != "/usr/bin" && binDir != "/bin" {
		if filepath.Base(binDir) == "bin" {
			bindRoot = filepath.Dir(binDir)
		} else {
			bindRoot = binDir
		}
	}
	return ResolvedToolchain{
		ProgramName: prog,
		ProgramPath: found,
		BinDir:      binDir,
		BindRoot:    bindRoot,
	}, nil
}

// PreflightVerifyCommand checks that a requested test command's program exists
// on this machine BEFORE any model work starts.
func PreflightVerifyCommand(argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	_, err := ResolveVerifyProgram(argv)
	return err
}
