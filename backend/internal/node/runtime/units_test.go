package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// unitFilesDir is the packaging directory relative to this test:
// backend/internal/node/runtime -> repo root -> packaging/systemd.
const unitFilesDir = "../../../../packaging/systemd"

var unitFileNames = []string{
	"skein-node",
	"skein-runner",
	"skein-egress",
	"skein-model",
}

// unitAddressFamilies is the per-unit RestrictAddressFamilies contract.
var unitAddressFamilies = map[string][]string{
	"skein-node":   {"AF_UNIX", "AF_INET", "AF_INET6"},
	"skein-runner": {"AF_UNIX"},
	"skein-egress": {"AF_UNIX", "AF_INET", "AF_INET6"},
	"skein-model":  {"AF_UNIX"},
}

// unitSystemPathPrefixes are the only absolute path prefixes a unit may name
// literally. Everything user-facing must use %h or %S specifiers.
var unitSystemPathPrefixes = []string{
	"/usr/", "/bin/", "/sbin/", "/etc/", "/dev/", "/var/", "/run/", "/lib/",
}

var unitPathKeys = []string{
	"ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost",
	"WorkingDirectory", "ReadOnlyPaths", "ReadWritePaths", "ExecSearchPath",
}

// unitTimerKeys are timer and sleep directives: nothing in a unit may be
// approved by a timer, so none of these may appear.
var unitTimerKeys = []string{
	"OnCalendar", "OnBootSec", "OnStartupSec", "OnUnitActiveSec",
	"OnUnitInactiveSec", "OnActiveSec",
}

func readUnit(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(unitFilesDir, name+".service"))
	if err != nil {
		t.Fatalf("unit %s.service is missing or unreadable: %v", name, err)
	}
	return string(data)
}

// parseUnit parses a systemd unit as simple key=value per section. It has no
// dependency on systemd. Values are split on whitespace so list directives
// (RestrictAddressFamilies, DeviceAllow, ReadOnlyPaths) become slices.
func parseUnit(t *testing.T, text string) map[string]map[string][]string {
	t.Helper()
	sections := map[string]map[string][]string{}
	current := ""
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = line[1 : len(line)-1]
			if _, ok := sections[current]; !ok {
				sections[current] = map[string][]string{}
			}
			continue
		}
		eq := strings.Index(line, "=")
		if eq < 0 {
			t.Fatalf("unit line %d is not key=value: %q", i+1, line)
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		sec, ok := sections[current]
		if !ok {
			t.Fatalf("unit key %q appears before any section", key)
			continue
		}
		sec[key] = append(sec[key], strings.Fields(val)...)
	}
	return sections
}

func unitContains(vals []string, want string) bool {
	for _, v := range vals {
		if v == want {
			return true
		}
	}
	return false
}

func unitSetEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, v := range a {
		if !unitContains(b, v) {
			return false
		}
	}
	return true
}

// checkUnit returns every hardening violation in a parsed unit. An empty slice
// means the unit satisfies the Gate 6 packaging contract.
func checkUnit(name string, u map[string]map[string][]string) []string {
	var problems []string
	svc, ok := u["Service"]
	if !ok {
		return []string{name + ": no [Service] section"}
	}

	require := func(key, want string) {
		vals, ok := svc[key]
		if !ok {
			problems = append(problems, name+": missing "+key)
			return
		}
		if len(vals) != 1 || vals[0] != want {
			problems = append(problems, name+": "+key+" is not "+want)
		}
	}

	require("ProtectSystem", "strict")
	require("ProtectHome", "yes")
	require("PrivateTmp", "yes")
	require("NoNewPrivileges", "yes")
	require("DevicePolicy", "closed")

	if vals, ok := svc["CapabilityBoundingSet"]; !ok {
		problems = append(problems, name+": missing CapabilityBoundingSet")
	} else if len(vals) != 0 {
		problems = append(problems, name+": CapabilityBoundingSet is not empty")
	}

	if vals, ok := svc["SystemCallFilter"]; !ok || !unitContains(vals, "@system-service") {
		problems = append(problems, name+": SystemCallFilter does not include @system-service")
	}

	// RestrictNamespaces is required on every unit except the runner, which
	// needs user namespaces for its sandbox.
	if name != "skein-runner" {
		require("RestrictNamespaces", "yes")
	}

	// RestrictAddressFamilies per unit.
	wantFamilies, ok := unitAddressFamilies[name]
	if !ok {
		problems = append(problems, name+": no address family contract")
	} else {
		got, ok := svc["RestrictAddressFamilies"]
		if !ok {
			problems = append(problems, name+": missing RestrictAddressFamilies")
		} else if !unitSetEqual(got, wantFamilies) {
			problems = append(problems, name+": RestrictAddressFamilies is not "+strings.Join(wantFamilies, " "))
		}
	}

	// MemoryDenyWriteExecute is required except on the model and the runner.
	if name != "skein-model" && name != "skein-runner" {
		require("MemoryDenyWriteExecute", "yes")
	}

	// DeviceAllow is only allowed on the GPU unit, and must cover GPU devices.
	if name == "skein-model" {
		allow := svc["DeviceAllow"]
		if !unitContains(allow, "/dev/nvidia*") || !unitContains(allow, "/dev/dri") {
			problems = append(problems, name+": DeviceAllow must cover /dev/nvidia* and /dev/dri")
		}
	} else if _, ok := svc["DeviceAllow"]; ok {
		problems = append(problems, name+": DeviceAllow is only allowed on skein-model")
	}

	// The model must read the weights directory read-only via a specifier.
	if name == "skein-model" {
		found := false
		for _, p := range svc["ReadOnlyPaths"] {
			if strings.Contains(p, "weights") && (strings.Contains(p, "%S") || strings.Contains(p, "%h")) {
				found = true
			}
		}
		if !found {
			problems = append(problems, name+": ReadOnlyPaths must cover the weights directory with a %S or %h specifier")
		}
	}

	// Path hygiene: no literal home directory, and absolute paths only under
	// system prefixes or via %h/%S specifiers.
	for secName, sec := range u {
		for key, vals := range sec {
			for _, v := range vals {
				if strings.Contains(v, "/ho"+"me/") {
					problems = append(problems, name+": "+secName+"."+key+" contains a literal home path")
				}
			}
		}
	}
	for _, key := range unitPathKeys {
		for _, tok := range svc[key] {
			if !strings.HasPrefix(tok, "/") {
				continue
			}
			allowed := false
			for _, p := range unitSystemPathPrefixes {
				if strings.HasPrefix(tok, p) {
					allowed = true
					break
				}
			}
			if !allowed {
				problems = append(problems, name+": "+key+" path "+tok+" is not a system path or a %h/%S specifier")
			}
		}
	}

	// Only skein- service accounts may be named; never a personal user name.
	for _, key := range []string{"User", "Group"} {
		for _, v := range svc[key] {
			if !strings.HasPrefix(v, "skein-") {
				problems = append(problems, name+": "+key+" names a non-service user "+v)
			}
		}
	}

	// No timers and no sleeps: nothing is approved by a timer.
	for secName, sec := range u {
		if secName == "Timer" {
			problems = append(problems, name+": a [Timer] section is not allowed")
		}
		for _, key := range unitTimerKeys {
			if _, ok := sec[key]; ok {
				problems = append(problems, name+": "+secName+"."+key+" is a timer directive")
			}
		}
	}

	return problems
}

func TestG6Units_AllUnitsParse(t *testing.T) {
	for _, name := range unitFileNames {
		u := parseUnit(t, readUnit(t, name))
		if _, ok := u["Unit"]; !ok {
			t.Errorf("%s.service has no [Unit] section", name)
		}
		if _, ok := u["Service"]; !ok {
			t.Errorf("%s.service has no [Service] section", name)
		}
	}
}

func TestG6Units_Hardening(t *testing.T) {
	for _, name := range unitFileNames {
		u := parseUnit(t, readUnit(t, name))
		if problems := checkUnit(name, u); len(problems) != 0 {
			t.Errorf("%s.service hardening violations: %v", name, problems)
		}
	}
}

func TestG6Units_NoLiteralHomeOrUserName(t *testing.T) {
	for _, name := range unitFileNames {
		text := readUnit(t, name)
		if strings.Contains(text, "/ho"+"me/") {
			t.Errorf("%s.service contains a literal home path", name)
		}
		u := parseUnit(t, text)
		for _, key := range []string{"User", "Group"} {
			for _, v := range u["Service"][key] {
				if !strings.HasPrefix(v, "skein-") {
					t.Errorf("%s.service names user %q; only skein- service accounts are allowed", name, v)
				}
			}
		}
	}
}

func TestG6Units_NoTimerSections(t *testing.T) {
	for _, name := range unitFileNames {
		u := parseUnit(t, readUnit(t, name))
		if _, ok := u["Timer"]; ok {
			t.Errorf("%s.service has a [Timer] section", name)
		}
		for secName, sec := range u {
			for _, key := range unitTimerKeys {
				if _, ok := sec[key]; ok {
					t.Errorf("%s.service has timer directive %s in [%s]", name, key, secName)
				}
			}
		}
	}
}

func TestG6Units_ExceptionsAreNotOverEnforced(t *testing.T) {
	// The runner is exempt from RestrictNamespaces and MemoryDenyWriteExecute;
	// the model is exempt from MemoryDenyWriteExecute. Removing those from a
	// copy must not produce a violation.
	runner := parseUnit(t, readUnit(t, "skein-runner"))
	delete(runner["Service"], "RestrictNamespaces")
	delete(runner["Service"], "MemoryDenyWriteExecute")
	if problems := checkUnit("skein-runner", runner); len(problems) != 0 {
		t.Errorf("runner exceptions over-enforced: %v", problems)
	}
	model := parseUnit(t, readUnit(t, "skein-model"))
	delete(model["Service"], "MemoryDenyWriteExecute")
	if problems := checkUnit("skein-model", model); len(problems) != 0 {
		t.Errorf("model exception over-enforced: %v", problems)
	}
}

func mutateRemoveLine(t *testing.T, text, key string) string {
	t.Helper()
	var out []string
	removed := false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), key+"=") {
			removed = true
			continue
		}
		out = append(out, line)
	}
	if !removed {
		t.Fatalf("mutation could not find %s= to remove", key)
	}
	return strings.Join(out, "\n")
}

func mutateReplaceValue(t *testing.T, text, key, newVal string) string {
	t.Helper()
	var out []string
	replaced := false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), key+"=") {
			out = append(out, key+"="+newVal)
			replaced = true
			continue
		}
		out = append(out, line)
	}
	if !replaced {
		t.Fatalf("mutation could not find %s= to replace", key)
	}
	return strings.Join(out, "\n")
}

// mutateInsertInService inserts one line directly after the [Service] header so
// the added directive lands in the section the checker reads.
func mutateInsertInService(t *testing.T, text, line string) string {
	t.Helper()
	var out []string
	inserted := false
	for _, l := range strings.Split(text, "\n") {
		out = append(out, l)
		if !inserted && strings.TrimSpace(l) == "[Service]" {
			out = append(out, line)
			inserted = true
		}
	}
	if !inserted {
		t.Fatalf("mutation could not find a [Service] section to insert into")
	}
	return strings.Join(out, "\n")
}

func expectViolationMentioning(t *testing.T, name, text, substr string) {
	t.Helper()
	u := parseUnit(t, text)
	problems := checkUnit(name, u)
	if len(problems) == 0 {
		t.Fatalf("%s.service mutation passed the checker; the rule is not enforced", name)
	}
	for _, p := range problems {
		if strings.Contains(p, substr) {
			return
		}
	}
	t.Fatalf("%s.service mutation produced violations but none mention %q: %v", name, substr, problems)
}

func TestG6Units_NegativeProtectSystemRemoved(t *testing.T) {
	text := mutateRemoveLine(t, readUnit(t, "skein-node"), "ProtectSystem")
	expectViolationMentioning(t, "skein-node", text, "ProtectSystem")
}

func TestG6Units_NegativeProtectHomeChanged(t *testing.T) {
	text := mutateReplaceValue(t, readUnit(t, "skein-node"), "ProtectHome", "no")
	expectViolationMentioning(t, "skein-node", text, "ProtectHome")
}

func TestG6Units_NegativePrivateTmpRemoved(t *testing.T) {
	text := mutateRemoveLine(t, readUnit(t, "skein-node"), "PrivateTmp")
	expectViolationMentioning(t, "skein-node", text, "PrivateTmp")
}

func TestG6Units_NegativeNoNewPrivilegesRemoved(t *testing.T) {
	text := mutateRemoveLine(t, readUnit(t, "skein-node"), "NoNewPrivileges")
	expectViolationMentioning(t, "skein-node", text, "NoNewPrivileges")
}

func TestG6Units_NegativeCapabilityBoundingSetFilled(t *testing.T) {
	text := mutateReplaceValue(t, readUnit(t, "skein-node"), "CapabilityBoundingSet", "CAP_SYS_ADMIN")
	expectViolationMentioning(t, "skein-node", text, "CapabilityBoundingSet")
}

func TestG6Units_NegativeSystemCallFilterChanged(t *testing.T) {
	text := mutateReplaceValue(t, readUnit(t, "skein-node"), "SystemCallFilter", "@clock")
	expectViolationMentioning(t, "skein-node", text, "SystemCallFilter")
}

func TestG6Units_NegativeRestrictNamespacesRemoved(t *testing.T) {
	text := mutateRemoveLine(t, readUnit(t, "skein-node"), "RestrictNamespaces")
	expectViolationMentioning(t, "skein-node", text, "RestrictNamespaces")
}

func TestG6Units_NegativeRestrictAddressFamiliesTooWide(t *testing.T) {
	text := mutateReplaceValue(t, readUnit(t, "skein-node"), "RestrictAddressFamilies", "AF_UNIX")
	expectViolationMentioning(t, "skein-node", text, "RestrictAddressFamilies")
}

func TestG6Units_NegativeRestrictAddressFamiliesRunnerTooWide(t *testing.T) {
	text := mutateReplaceValue(t, readUnit(t, "skein-runner"), "RestrictAddressFamilies", "AF_UNIX AF_INET")
	expectViolationMentioning(t, "skein-runner", text, "RestrictAddressFamilies")
}

func TestG6Units_NegativeMemoryDenyWriteExecuteRemoved(t *testing.T) {
	text := mutateRemoveLine(t, readUnit(t, "skein-node"), "MemoryDenyWriteExecute")
	expectViolationMentioning(t, "skein-node", text, "MemoryDenyWriteExecute")
}

func TestG6Units_NegativeWeightsReadOnlyRemoved(t *testing.T) {
	text := mutateRemoveLine(t, readUnit(t, "skein-model"), "ReadOnlyPaths")
	expectViolationMentioning(t, "skein-model", text, "ReadOnlyPaths")
}

func TestG6Units_NegativeDevicePolicyRemoved(t *testing.T) {
	text := mutateRemoveLine(t, readUnit(t, "skein-node"), "DevicePolicy")
	expectViolationMentioning(t, "skein-node", text, "DevicePolicy")
}

func TestG6Units_NegativeDeviceAllowOnNonGPU(t *testing.T) {
	text := mutateInsertInService(t, readUnit(t, "skein-node"), "DeviceAllow=/dev/nvidia*")
	expectViolationMentioning(t, "skein-node", text, "DeviceAllow")
}

func TestG6Units_NegativeModelGPUDeviceMissing(t *testing.T) {
	text := mutateReplaceValue(t, readUnit(t, "skein-model"), "DeviceAllow", "/dev/snd")
	expectViolationMentioning(t, "skein-model", text, "DeviceAllow")
}

func TestG6Units_NegativeLiteralHomePath(t *testing.T) {
	text := mutateInsertInService(t, readUnit(t, "skein-node"), "ReadOnlyPaths=/"+"/ho"+"me/"+"someone")
	expectViolationMentioning(t, "skein-node", text, "literal home path")
}

func TestG6Units_NegativeUserName(t *testing.T) {
	text := mutateReplaceValue(t, readUnit(t, "skein-node"), "User", "alice")
	expectViolationMentioning(t, "skein-node", text, "User")
}

func TestG6Units_NegativeTimerDirective(t *testing.T) {
	text := mutateInsertInService(t, readUnit(t, "skein-node"), "OnBootSec=5min")
	expectViolationMentioning(t, "skein-node", text, "OnBootSec")
}
