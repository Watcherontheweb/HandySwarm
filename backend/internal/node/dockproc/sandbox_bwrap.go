package dockproc

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"skeinworks/shim/internal/node/dock"
	"sort"
	"strings"
)

const (
	sandboxTmpSize = "268435456" // 256 MiB scratch
)

// BwrapProfile describes one sandboxed agent launch.
type BwrapProfile struct {
	BwrapPath   string
	WorkDir     string   // host path of the private folder, bound at dock.SandboxHome
	BridgeDir   string   // host path of the bridge socket folder, bound at /bridge
	HelperPath  string   // host path of the HandySwarm binary used as loopback helper
	HelperPy    string   // optional host path of the Python helper (test binaries)
	PasswdFile  string   // generated minimal /etc/passwd
	GroupFile   string   // generated minimal /etc/group
	ProgramDirs []string // host program folders/files bound read-only at the same path
	Env         []string // clean environment, KEY=VALUE
	Argv        []string // agent command (absolute argv[0])
	Lookups     bool     // Phase 2: the lookup socket exists in /bridge for this launch
	// HermesInstalls, when set, is a private writable copy of the host Hermes
	// dependency store, bound at HermesInstallsAt (the host path Hermes recorded).
	HermesInstalls   string
	HermesInstallsAt string
}

var systemRO = []string{"/usr", "/bin", "/lib", "/lib64", "/lib32"}

// BuildAgentBwrapArgv returns the bwrap argv (starting with the bwrap path)
// for one long-running sandboxed agent.
func BuildAgentBwrapArgv(p BwrapProfile) ([]string, error) {
	if len(p.Argv) == 0 {
		return nil, dock.ErrEmptyArgv
	}
	bw := p.BwrapPath
	if bw == "" {
		bw = "bwrap"
	}
	argv := []string{bw,
		"--unshare-all",
		"--unshare-user",
		"--die-with-parent",
		"--new-session",
		"--disable-userns",
		"--hostname", "handyswarm-agent",
		"--clearenv",
	}
	env := append([]string(nil), p.Env...)
	sort.Strings(env)
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		argv = append(argv, "--setenv", k, v)
	}
	for _, d := range systemRO {
		if _, err := os.Lstat(d); err == nil {
			argv = append(argv, "--ro-bind", d, d)
		}
	}
	argv = append(argv,
		"--ro-bind-try", "/etc/ssl/certs", "/etc/ssl/certs",
		"--ro-bind-try", "/etc/ssl/cert.pem", "/etc/ssl/cert.pem",
		"--ro-bind-try", "/etc/localtime", "/etc/localtime",
		"--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
	)
	if p.PasswdFile != "" {
		argv = append(argv, "--ro-bind", p.PasswdFile, "/etc/passwd")
	}
	if p.GroupFile != "" {
		argv = append(argv, "--ro-bind", p.GroupFile, "/etc/group")
	}
	argv = append(argv, "--proc", "/proc", "--dev", "/dev",
		"--size", sandboxTmpSize, "--tmpfs", "/tmp",
		"--dir", "/home",
	)
	if p.WorkDir != "" {
		argv = append(argv, "--bind", p.WorkDir, dock.SandboxHome)
	} else {
		argv = append(argv, "--tmpfs", dock.SandboxHome)
	}
	for _, d := range p.ProgramDirs {
		if d == "" || !safeProgramBind(d) {
			continue
		}
		argv = append(argv, "--ro-bind-try", d, d)
	}
	if p.HermesInstalls != "" && p.HermesInstallsAt != "" {
		argv = append(argv, "--bind", p.HermesInstalls, p.HermesInstallsAt)
	}
	if p.BridgeDir != "" {
		argv = append(argv, "--bind", p.BridgeDir, dock.SandboxBridgeDir)
	}
	if p.HelperPy != "" {
		argv = append(argv, "--ro-bind", p.HelperPy, "/opt/handyswarm/bridge_helper.py")
	} else if p.HelperPath != "" {
		argv = append(argv, "--ro-bind", p.HelperPath, dock.SandboxHelperPath)
	}
	argv = append(argv, "--chdir", dock.SandboxHome, "--")
	lookupArgs := []string{}
	if p.Lookups && p.BridgeDir != "" {
		lookupArgs = []string{"--lookup-sock", dock.SandboxBridgeDir + "/lookups.sock", "--lookup-port", fmt.Sprint(dock.SandboxLookupPort)}
	}
	if p.HelperPy != "" {
		argv = append(argv, "/usr/bin/python3", "-I", "/opt/handyswarm/bridge_helper.py",
			"--model-sock", dock.SandboxBridgeDir+"/model.sock",
			"--tools-sock", dock.SandboxBridgeDir+"/tools.sock",
			"--model-port", fmt.Sprint(dock.SandboxModelPort),
			"--tools-port", fmt.Sprint(dock.SandboxToolsPort))
		argv = append(argv, lookupArgs...)
		argv = append(argv, "--")
	} else if p.HelperPath != "" {
		argv = append(argv, dock.SandboxHelperPath, "dock-bridge",
			"--model-sock", dock.SandboxBridgeDir+"/model.sock",
			"--tools-sock", dock.SandboxBridgeDir+"/tools.sock",
			"--model-port", fmt.Sprint(dock.SandboxModelPort),
			"--tools-port", fmt.Sprint(dock.SandboxToolsPort))
		argv = append(argv, lookupArgs...)
		argv = append(argv, "--")
	}
	argv = append(argv, p.Argv...)
	return argv, nil
}

// safeProgramBind refuses binds that would expose a whole home folder, the
// filesystem root or system state folders.
func safeProgramBind(p string) bool {
	c := filepath.Clean(p)
	if !filepath.IsAbs(c) {
		return false
	}
	switch c {
	case "/", "/home", "/root", "/etc", "/var", "/run", "/mnt", "/media", "/srv", "/opt", "/tmp":
		return false
	}
	if filepath.Dir(c) == "/home" {
		return false
	}
	switch filepath.Base(c) {
	case ".ssh", ".gnupg", ".mozilla", ".config":
		return false
	}
	return true
}

var absPathRe = regexp.MustCompile("/[A-Za-z0-9._+@/-]+")

// ProgramBinds finds the program folders an agent command needs, to be bound
// read-only at the same path. It follows wrapper scripts (bounded) and never
// returns a whole home folder.
func ProgramBinds(argv0 string, homeDir string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		p = filepath.Clean(p)
		if p == "" || seen[p] || !safeProgramBind(p) {
			return
		}
		if homeDir != "" && (p == homeDir || strings.HasPrefix(homeDir, p+"/")) {
			return
		}
		if _, err := os.Stat(p); err != nil {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	var visit func(path string, depth int)
	visit = func(path string, depth int) {
		if depth > 4 || path == "" {
			return
		}
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			real = path
		}
		for _, f := range []string{path, real} {
			if underSystem(f) {
				continue
			}
			dir := filepath.Dir(f)
			if filepath.Base(dir) == "bin" && !underSystem(filepath.Dir(dir)) && filepath.Base(filepath.Dir(dir)) != ".local" {
				// A program inside <install>/bin needs its install folder
				// (libraries, standard library), bound read-only.
				dir = filepath.Dir(dir)
			}
			if filepath.Base(dir) == "bin" && filepath.Base(filepath.Dir(dir)) == ".local" {
				add(f)
			} else {
				add(dir)
			}
		}
		if underSystem(real) {
			return
		}
		fi, err := os.Stat(real)
		if err != nil || fi.Size() > 1<<20 {
			return
		}
		data, err := os.ReadFile(real)
		if err != nil || len(data) == 0 || data[0] != '#' {
			return
		}
		for _, m := range absPathRe.FindAllString(string(data), -1) {
			m = strings.TrimRight(m, "/")
			if underSystem(m) {
				continue
			}
			st, err := os.Stat(m)
			if err != nil {
				continue
			}
			if st.IsDir() {
				add(m)
				continue
			}
			if st.Mode()&0o111 != 0 {
				visit(m, depth+1)
			} else {
				add(filepath.Dir(m))
			}
		}
	}
	visit(argv0, 0)
	// Hermes keeps its prepared Python runtime under ~/.hermes/installs.
	if homeDir != "" && strings.Contains(strings.Join(out, " "), "/.hermes/") {
		add(filepath.Join(homeDir, ".hermes", "installs"))
		add(filepath.Join(homeDir, ".hermes", "tools"))
	}
	sort.Strings(out)
	return out
}

func underSystem(p string) bool {
	for _, d := range []string{"/usr", "/bin", "/lib", "/lib64", "/sbin"} {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}
