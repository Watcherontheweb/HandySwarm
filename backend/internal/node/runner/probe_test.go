package runner

import (
	"errors"
	"testing"
	"testing/fstest"
)

const (
	probeUsernsClone = "proc/sys/kernel/unprivileged_userns_clone"
	probeMaxNS       = "proc/sys/user/max_user_namespaces"
	probeAppArmor    = "proc/sys/kernel/apparmor_restrict_unprivileged_userns"
	probeLSM         = "sys/kernel/security/lsm"
)

func goodProbeFS() fstest.MapFS {
	return fstest.MapFS{
		probeUsernsClone: &fstest.MapFile{Data: []byte("1\n")},
		probeMaxNS:       &fstest.MapFile{Data: []byte("262144\n")},
		probeAppArmor:    &fstest.MapFile{Data: []byte("0\n")},
		probeLSM:         &fstest.MapFile{Data: []byte("capability,landlock,yama\n")},
	}
}

func fakeLookPath(path string, err error) func(string) (string, error) {
	return func(string) (string, error) { return path, err }
}

func hasBlocker(r Report, b Blocker) bool {
	for _, x := range r.Blockers {
		if x == b {
			return true
		}
	}
	return false
}

func TestG5Probe_AllClear(t *testing.T) {
	r, err := ProbeWith(goodProbeFS(), fakeLookPath("/usr/bin/bwrap", nil))
	if err != nil {
		t.Fatalf("ProbeWith: %v", err)
	}
	if r.Blocked() {
		t.Fatalf("unexpected blockers: %v", r.Blockers)
	}
	if r.BwrapPath != "/usr/bin/bwrap" {
		t.Fatalf("BwrapPath = %q, want /usr/bin/bwrap", r.BwrapPath)
	}
}

func TestG5Probe_UsernsOff(t *testing.T) {
	fsys := goodProbeFS()
	fsys[probeUsernsClone] = &fstest.MapFile{Data: []byte("0\n")}
	r, err := ProbeWith(fsys, fakeLookPath("/usr/bin/bwrap", nil))
	if !errors.Is(err, ErrSandboxBlocked) {
		t.Fatalf("ProbeWith error = %v, want ErrSandboxBlocked", err)
	}
	if !hasBlocker(r, BlockerUsernsOff) {
		t.Fatalf("blockers = %v, want userns_off", r.Blockers)
	}
}

func TestG5Probe_MaxUserNamespacesZero(t *testing.T) {
	fsys := goodProbeFS()
	fsys[probeMaxNS] = &fstest.MapFile{Data: []byte("0\n")}
	r, err := ProbeWith(fsys, fakeLookPath("/usr/bin/bwrap", nil))
	if !errors.Is(err, ErrSandboxBlocked) {
		t.Fatalf("ProbeWith error = %v, want ErrSandboxBlocked", err)
	}
	if !hasBlocker(r, BlockerUsernsOff) {
		t.Fatalf("blockers = %v, want userns_off", r.Blockers)
	}
}

func TestG5Probe_AppArmorRestricts(t *testing.T) {
	fsys := goodProbeFS()
	fsys[probeAppArmor] = &fstest.MapFile{Data: []byte("1\n")}
	r, err := ProbeWith(fsys, fakeLookPath("/usr/bin/bwrap", nil))
	if !errors.Is(err, ErrSandboxBlocked) {
		t.Fatalf("ProbeWith error = %v, want ErrSandboxBlocked", err)
	}
	if !hasBlocker(r, BlockerAppArmor) {
		t.Fatalf("blockers = %v, want apparmor_restricts_userns", r.Blockers)
	}
}

func TestG5Probe_NoLandlock(t *testing.T) {
	fsys := goodProbeFS()
	fsys[probeLSM] = &fstest.MapFile{Data: []byte("capability,yama\n")}
	r, err := ProbeWith(fsys, fakeLookPath("/usr/bin/bwrap", nil))
	if !errors.Is(err, ErrSandboxBlocked) {
		t.Fatalf("ProbeWith error = %v, want ErrSandboxBlocked", err)
	}
	if !hasBlocker(r, BlockerNoLandlock) {
		t.Fatalf("blockers = %v, want no_landlock", r.Blockers)
	}
}

func TestG5Probe_MissingLSMIsABlocker(t *testing.T) {
	fsys := goodProbeFS()
	delete(fsys, probeLSM)
	r, err := ProbeWith(fsys, fakeLookPath("/usr/bin/bwrap", nil))
	if !errors.Is(err, ErrSandboxBlocked) {
		t.Fatalf("ProbeWith error = %v, want ErrSandboxBlocked", err)
	}
	if !hasBlocker(r, BlockerNoLandlock) {
		t.Fatalf("blockers = %v, want no_landlock", r.Blockers)
	}
}

func TestG5Probe_NoBwrap(t *testing.T) {
	r, err := ProbeWith(goodProbeFS(), fakeLookPath("", errors.New("not found")))
	if !errors.Is(err, ErrSandboxBlocked) {
		t.Fatalf("ProbeWith error = %v, want ErrSandboxBlocked", err)
	}
	if !hasBlocker(r, BlockerNoBwrap) {
		t.Fatalf("blockers = %v, want no_bwrap", r.Blockers)
	}
	if r.BwrapPath != "" {
		t.Fatalf("BwrapPath = %q, want empty", r.BwrapPath)
	}
}

func TestG5Probe_MissingUsernsCloneIsNotABlocker(t *testing.T) {
	fsys := goodProbeFS()
	delete(fsys, probeUsernsClone)
	delete(fsys, probeMaxNS)
	r, err := ProbeWith(fsys, fakeLookPath("/usr/bin/bwrap", nil))
	if err != nil {
		t.Fatalf("ProbeWith: %v", err)
	}
	if r.Blocked() {
		t.Fatalf("unexpected blockers: %v", r.Blockers)
	}
}

func TestG5Probe_MultipleBlockers(t *testing.T) {
	fsys := goodProbeFS()
	fsys[probeUsernsClone] = &fstest.MapFile{Data: []byte("0\n")}
	r, err := ProbeWith(fsys, fakeLookPath("", errors.New("not found")))
	if !errors.Is(err, ErrSandboxBlocked) {
		t.Fatalf("ProbeWith error = %v, want ErrSandboxBlocked", err)
	}
	if !hasBlocker(r, BlockerUsernsOff) || !hasBlocker(r, BlockerNoBwrap) {
		t.Fatalf("blockers = %v, want userns_off and no_bwrap", r.Blockers)
	}
}
