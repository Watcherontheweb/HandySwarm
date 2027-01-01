package runner

import (
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"strconv"
	"strings"
)

// Blocker is a fixed code naming one reason the sandbox cannot run.
type Blocker string

const (
	BlockerUsernsOff  Blocker = "userns_off"
	BlockerAppArmor   Blocker = "apparmor_restricts_userns"
	BlockerNoLandlock Blocker = "no_landlock"
	BlockerNoBwrap    Blocker = "no_bwrap"
)

// ErrSandboxBlocked refuses execution when any blocker is present.
var ErrSandboxBlocked = errors.New("runner: sandbox prerequisites are not met")

// Report is the result of one probe. Blockers holds the fixed codes in a
// stable order; BwrapPath is the bwrap found on PATH, empty when none.
type Report struct {
	Blockers  []Blocker
	BwrapPath string
}

// Blocked reports whether any blocker is present.
func (r Report) Blocked() bool { return len(r.Blockers) > 0 }

// Err returns an error wrapping ErrSandboxBlocked when any blocker is
// present, else nil. Only the fixed codes appear in the message.
func (r Report) Err() error {
	if !r.Blocked() {
		return nil
	}
	names := make([]string, 0, len(r.Blockers))
	for _, b := range r.Blockers {
		names = append(names, string(b))
	}
	return fmt.Errorf("%w: %s", ErrSandboxBlocked, strings.Join(names, ","))
}

// Probe reads the host sandbox prerequisites through fsys and finds bwrap on
// PATH. It refuses execution (a non-nil error wrapping ErrSandboxBlocked)
// when any blocker is present.
func Probe(fsys fs.FS) (Report, error) {
	return ProbeWith(fsys, exec.LookPath)
}

// ProbeWith is Probe with an injectable PATH lookup so tests never depend on
// the host. Missing files for the userns sysctls are not blockers: those
// kernels allow unprivileged user namespaces by default. A missing LSM list
// is a blocker: landlock cannot be confirmed, and the default is deny.
func ProbeWith(fsys fs.FS, lookPath func(string) (string, error)) (Report, error) {
	var r Report
	if v, err := fs.ReadFile(fsys, "proc/sys/kernel/unprivileged_userns_clone"); err == nil {
		if strings.TrimSpace(string(v)) == "0" {
			r.Blockers = append(r.Blockers, BlockerUsernsOff)
		}
	}
	if v, err := fs.ReadFile(fsys, "proc/sys/user/max_user_namespaces"); err == nil {
		n, perr := strconv.Atoi(strings.TrimSpace(string(v)))
		if perr != nil || n <= 0 {
			r.Blockers = append(r.Blockers, BlockerUsernsOff)
		}
	}
	if v, err := fs.ReadFile(fsys, "proc/sys/kernel/apparmor_restrict_unprivileged_userns"); err == nil {
		if strings.TrimSpace(string(v)) == "1" {
			r.Blockers = append(r.Blockers, BlockerAppArmor)
		}
	}
	if v, err := fs.ReadFile(fsys, "sys/kernel/security/lsm"); err != nil {
		r.Blockers = append(r.Blockers, BlockerNoLandlock)
	} else if !hasLandlock(string(v)) {
		r.Blockers = append(r.Blockers, BlockerNoLandlock)
	}
	p, err := lookPath("bwrap")
	if err != nil || p == "" {
		r.Blockers = append(r.Blockers, BlockerNoBwrap)
	} else {
		r.BwrapPath = p
	}
	return r, r.Err()
}

func hasLandlock(lsm string) bool {
	for _, name := range strings.Split(lsm, ",") {
		if strings.TrimSpace(name) == "landlock" {
			return true
		}
	}
	return false
}
