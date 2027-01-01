package fold

import (
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G3-FX18 (D108): only a backupKey-signed entry may void or cancel a backupKey recovery; a two-passkey rotation
// never voids one.
func TestG3FX18_PasskeyRotationNeverVoidsAnUncoveredBackupKeyEntry(t *testing.T) {
	base := smPasskeys(t)
	g := base[0]
	rot := smTwo(t, "cred-p1", "cred-p2", last(base))
	saw := false
	for n := byte(1); n < 40 && !saw; n++ {
		x := smOffline(t, n, g)
		log := append(append([]entry.Entry{}, base...), x, rot)
		st := rvFold(t, log)
		if !before(t, st, x, rot) {
			continue
		}
		saw = true
		if why, bad := st.Rejected[gtHash(t, x)]; bad {
			t.Fatalf("the passkey rotation cancelled the backupKey recovery: %s", why)
		}
		if v := voidsOf(st, gtHash(t, x)); len(v) != 0 {
			t.Fatalf("the passkey rotation voided the backupKey recovery: %+v", v)
		}
		if c := st.Credentials["cred-rec"]; c == nil || c.Status != CredActive {
			t.Fatalf("the backupKey recovery's credential is not active: %+v", c)
		}
	}
	if !saw {
		t.Fatal("no ordering put the offline recovery before the rotation")
	}
}
