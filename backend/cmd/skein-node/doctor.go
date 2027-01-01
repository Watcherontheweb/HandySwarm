package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"skeinworks/shim/internal/node/egresswizard"
	"skeinworks/shim/internal/node/embedded"
)

// doctorCheck is one line of the doctor report: Status is ok, warn or fail.
type doctorCheck struct {
	Status string
	Msg    string
}

func okCheck(msg string) doctorCheck   { return doctorCheck{"ok", msg} }
func warnCheck(msg string) doctorCheck { return doctorCheck{"warn", msg} }
func failCheck(msg string) doctorCheck { return doctorCheck{"fail", msg} }

// doctorEmbeddedBuilt reports whether this binary contains the embedded tailnet node.
func doctorEmbeddedBuilt() bool { return embedded.RealDriverBuilt }

// doctorExitCode is 0 when no check failed (warnings do not fail) and 1 otherwise.
func doctorExitCode(checks []doctorCheck) int {
	for _, c := range checks {
		if c.Status == "fail" {
			return 1
		}
	}
	return 0
}

// checkPrivateDir checks that path is a real directory (not a symlink) with mode 0700. what names it in the lines.
// It only reads: Lstat, nothing else. The returned bool is true when the directory exists and is a real directory.
func checkPrivateDir(path, what string) (doctorCheck, bool) {
	return checkDirModes(path, what, 0o700)
}

// checkDirModes checks that path is a real directory whose mode is one of allowed.
func checkDirModes(path, what string, allowed ...os.FileMode) (doctorCheck, bool) {
	fi, err := os.Lstat(path)
	switch {
	case err != nil && os.IsNotExist(err):
		return failCheck(what + " does not exist"), false
	case err != nil:
		return failCheck(what + " cannot be inspected"), false
	case fi.Mode()&os.ModeSymlink != 0:
		return failCheck(what + " is a symlink"), false
	case !fi.IsDir():
		return failCheck(what + " is not a directory"), false
	}
	if runtime.GOOS != "windows" {
		perm := fi.Mode().Perm()
		ok := false
		for _, a := range allowed {
			if perm == a {
				ok = true
			}
		}
		if !ok {
			want := "0700"
			if len(allowed) == 2 {
				want = "0700 or 0750"
			}
			return failCheck(fmt.Sprintf("%s mode is %04o, want %s", what, perm, want)), true
		}
	}
	return okCheck(what), true
}

// checkIdentity checks that the embedded identity file exists as a regular file. It never opens or prints it.
func regularFile(path string) (bool, bool) {
	fi, err := os.Lstat(path)
	if err != nil {
		return false, false
	}
	return true, fi.Mode().IsRegular()
}

// checkIdentity checks the embedded identity. Local-only nodes keep a marker
// (local-identity or devnode-identity) instead of a tailnet identity; a missing
// tailnet identity is then informational, not a failure.
func checkIdentity(tailnet string) doctorCheck {
	for _, name := range []string{"local-identity", "devnode-identity"} {
		present, regular := regularFile(filepath.Join(tailnet, name))
		if present && regular {
			return okCheck("local-only mode: tailnet identity is not required")
		}
	}
	for _, name := range []string{"identity", "skein-node-id"} {
		present, regular := regularFile(filepath.Join(tailnet, name))
		if present && !regular {
			return failCheck("embedded identity is not a regular file")
		}
		if present && regular {
			return okCheck("embedded identity present")
		}
	}
	return failCheck("embedded identity is not present")
}

// checkSigningHost checks the configured signing host name: set, no invalid characters, not an IP literal, and a
// dotted (tailnet) name.
func checkSigningHost(host string) doctorCheck {
	if host == "" {
		return failCheck("signing host name is not configured")
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return failCheck("signing host name is an IP literal, want a tailnet name")
	}
	for _, r := range host {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.'
		if !ok {
			return failCheck("signing host name contains invalid characters")
		}
	}
	if !strings.Contains(strings.Trim(host, "."), ".") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return failCheck("signing host name is not a tailnet name")
	}
	return okCheck("signing host name is a tailnet name")
}

// checkSocket applies the socket rules (G2-32): when the socket path is given and present it is not a symlink and its
// directory is private. A missing socket is skipped, not failed: the node may not be running.
func checkSocket(socket string) []doctorCheck {
	if socket == "" {
		return []doctorCheck{okCheck("no socket configured (skipped)")}
	}
	fi, err := os.Lstat(socket)
	if err != nil {
		return []doctorCheck{okCheck("socket not present (skipped)")}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return []doctorCheck{failCheck("socket is a symlink")}
	}
	dir, _ := checkDirModes(filepath.Dir(socket), "socket directory", 0o700, 0o750)
	return []doctorCheck{dir}
}

// doctorRun runs every check. It reads the file system only: it writes nothing, joins nothing and contacts nothing.
func doctorRun(state, signingHost, socket string) []doctorCheck {
	return doctorRunWithGateway(state, signingHost, socket, "")
}

// doctorRunWithGateway is doctorRun plus the model gateway checks (G4-09).
func doctorRunWithGateway(state, signingHost, socket, gatewaySocket string) []doctorCheck {
	var out []doctorCheck
	sc, _ := checkPrivateDir(state, "state directory")
	out = append(out, sc)
	tailnet := filepath.Join(state, "tailnet")
	tc, _ := checkPrivateDir(tailnet, "tailnet state directory")
	out = append(out, tc)
	out = append(out, checkIdentity(tailnet))
	if doctorEmbeddedBuilt() {
		out = append(out, okCheck("the embedded tailnet node is built into this binary"))
	} else {
		out = append(out, warnCheck("the embedded tailnet node is not built into this binary"))
	}
	out = append(out, checkSigningHost(signingHost))
	out = append(out, checkSocket(socket)...)
	out = append(out, checkGateway(gatewaySocket)...)
	out = append(out, checkEgressBlocking(state))
	return out
}

// runDoctor parses flags, runs the checks and prints one line per check. It returns the process exit code: 0 when
// nothing failed, 1 when a check failed, 2 for a usage error.
func runDoctor(args []string) int { return runDoctorTo(args, os.Stdout, os.Stderr) }

// egressBlockingFile is the optional state file recording whether the admin
// confirmed OS-level egress blocking (D149). Missing defaults to not_in_place.
type egressBlockingFile struct {
	State  string `json:"state"`
	Admin  string `json:"admin,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// checkEgressBlocking reads <state>/egress-blocking.json (read-only) and
// returns the D149 status check. Missing or not_in_place produces the
// persistent admin warning without failing doctor's exit code.
func checkEgressBlocking(state string) doctorCheck {
	w := egresswizard.New(nil, nil)
	raw, err := os.ReadFile(filepath.Join(state, "egress-blocking.json"))
	if err != nil {
		return warnCheck(w.Warning())
	}
	var st egressBlockingFile
	if err := json.Unmarshal(raw, &st); err != nil {
		return warnCheck(w.Warning())
	}
	switch strings.ToLower(strings.TrimSpace(st.State)) {
	case egresswizard.InPlace.String():
		return okCheck("OS-level egress blocking is in place")
	case egresswizard.SkippedByAdmin.String():
		return warnCheck("OS-level egress blocking was skipped by admin. The model-runner account can still open its own connections.")
	default:
		return warnCheck(w.Warning())
	}
}

func runDoctorTo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var state, host, socket, gatewaySocket, egressOS string
	var egressInstructions bool
	fs.StringVar(&state, "state", "", "state directory (required)")
	fs.StringVar(&host, "signing-host", "", "signing host name (a tailnet name)")
	fs.StringVar(&socket, "socket", "", "node API socket path (optional)")
	fs.StringVar(&gatewaySocket, "gateway-socket", "", "model gateway socket path (optional)")
	fs.BoolVar(&egressInstructions, "egress-instructions", false, "print OS-level egress blocking explanation and setup instructions (D149)")
	fs.StringVar(&egressOS, "egress-os", runtime.GOOS, "target OS for -egress-instructions (linux, windows, darwin)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if state == "" {
		fmt.Fprintln(stderr, "skein-node doctor: -state is required")
		return 2
	}
	checks := doctorRunWithGateway(state, host, socket, gatewaySocket)
	for _, c := range checks {
		fmt.Fprintf(stdout, "%s  %s\n", c.Status, c.Msg)
	}
	if egressInstructions {
		step := egresswizard.Step(egressOS)
		fmt.Fprintf(stdout, "\n%s\n\n%s\n", step.Why, step.Instructions)
	}
	return doctorExitCode(checks)
}

// runEgressWizard prints the D149 OS-level egress blocking explanation,
// platform-specific instructions, and (when -state is given) the current
// blocking status with the persistent warning when not_in_place.
func runEgressWizard(args []string) int { return runEgressWizardTo(args, os.Stdout, os.Stderr) }

func runEgressWizardTo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("egress-wizard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var state, targetOS string
	fs.StringVar(&state, "state", "", "state directory to check egress-blocking status (optional)")
	fs.StringVar(&targetOS, "os", runtime.GOOS, "target OS (linux, windows, darwin, or empty for all)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: skein-node egress-wizard [-state <dir>] [-os <linux|windows|darwin>]")
		return 2
	}
	step := egresswizard.Step(targetOS)
	if state != "" {
		c := checkEgressBlocking(state)
		fmt.Fprintf(stdout, "%s  %s\n\n", c.Status, c.Msg)
	}
	fmt.Fprintf(stdout, "%s\n\n%s\n", step.Why, step.Instructions)
	return 0
}
