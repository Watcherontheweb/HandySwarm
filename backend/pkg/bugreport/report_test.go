package bugreport

import (
	"strings"
	"testing"
)

func TestScrubPrivateInformation(t *testing.T) {
	fixture := strings.NewReplacer(
		"LINUX_HOME", "/home/"+"alice",
		"WINDOWS_HOME", "C:"+"\\Users\\"+"Bob",
		"PRIVATE_IP", "192"+".168.0.4",
	).Replace
	id := Identity{Home: fixture("LINUX_HOME"), Usernames: []string{"alice", "Alice Smith"}, Hostnames: []string{"workshop-pc"}}
	input := strings.Join([]string{
		"time 2026-12-31T01:28:00Z",
		"password=hunter2",
		"{\"api_key\": \"abc123\"}",
		"Authorization: Bearer private-auth",
		"pairing code: 123-456",
		"--api-key command-secret",
		"file LINUX_HOME/data and WINDOWS_HOME\\file",
		"alice was seen as Alice Smith on workshop-pc",
		"connect PRIVATE_IP:8080 [2001:db8::1] ::1",
		"hostname=other-machine",
		"mail person@example.com",
		"server build.internal",
	}, "\n")
	input = fixture(input)
	got := Scrub(input, id)
	for _, secret := range []string{"hunter2", "abc123", "private-auth", "123-456", "command-secret", "LINUX_HOME", "WINDOWS_HOME", "Alice Smith", "workshop-pc", "PRIVATE_IP", "2001:db8::1", "other-machine", "person@example.com", "build.internal"} {
		secret = fixture(secret)
		if strings.Contains(got, secret) {
			t.Errorf("scrubbed log still contains %q:\n%s", secret, got)
		}
	}
	if !strings.Contains(got, "2026-12-31T01:28:00Z") {
		t.Errorf("timestamp was removed: %s", got)
	}
	if again := Scrub(got, id); again != got {
		t.Logf("second scrub changed output:\n%s\n---\n%s", got, again)
	}
}

func TestAlphaVersionGate(t *testing.T) {
	for v, want := range map[string]bool{
		"0.1.0-alpha": true, "0.9.9": true, "1.0.0": false, "v1.0.0": false, "1.2.3": false, "2.0.0": false,
	} {
		if got := IsAlpha(v); got != want {
			t.Errorf("%s: got %v", v, got)
		}
	}
}
