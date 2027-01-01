package fold_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
)

// G2-54b: sheet.recover's device body carries the tailnet id, so a recovered device is bound as soon as it is recovered,
// with the same rules as device.register.

const (
	rtA = "nTESTA1CNTRL"
	rtB = "nTESTB2CNTRL"
)

func recoverWithTailnet(gen uint32, prev, cred, node, tailnet string, next *SheetSpec, n byte) SheetRecoverBody {
	b := recoverBody(gen, prev, cred, node, "", next, n)
	b.Device.TailnetID = tailnet
	return b
}

func TestG2FoldSheetTailnet_RecoveryBindsTheDevice(t *testing.T) {
	g := genesisEntry(t)
	rec := bySheet(t, 1, KindSheetRecover, recoverWithTailnet(1, h(t, g), "cred-rec", "node-new", rtA, spec(2, 0x54), 1), 0x53, g)
	st := foldAll(t, []entry.Entry{g, rec})
	if len(st.Rejected) != 0 {
		t.Fatalf("rejected: %v", st.Rejected)
	}
	if d := st.Devices["node-new"]; d == nil || d.TailnetID != rtA {
		t.Fatalf("the recovered device must carry the tailnet id: %+v", d)
	}
	if d, ok := st.DeviceByTailnet(rtA); !ok || d.ID != "node-new" || !d.Recovery {
		t.Fatalf("the tailnet id must resolve to the recovered device at once: %+v %v", d, ok)
	}
}

func TestG2FoldSheetTailnet_AbsentFieldMeansUnbound(t *testing.T) {
	g := genesisEntry(t)
	rec := bySheet(t, 1, KindSheetRecover, recoverBody(1, h(t, g), "cred-rec", "node-new", "", spec(2, 0x54), 1), 0x53, g)
	st := foldAll(t, []entry.Entry{g, rec})
	if len(st.Rejected) != 0 {
		t.Fatalf("an old sheet.recover must still fold: %v", st.Rejected)
	}
	if d := st.Devices["node-new"]; d == nil || d.TailnetID != "" {
		t.Fatalf("unbound device expected: %+v", d)
	}
	raw, _ := json.Marshal(RecoveryDevice{Node: "n", Tag: "personal"})
	if strings.Contains(string(raw), "tailnet") {
		t.Fatalf("an unbound recovery device must serialise as before: %s", raw)
	}
	raw, _ = json.Marshal(RecoveryDevice{Node: "n", TailnetID: rtA})
	if !strings.Contains(string(raw), `"tailnet_id":"nTESTA1CNTRL"`) {
		t.Fatalf("wire name: %s", raw)
	}
}

func TestG2FoldSheetTailnet_ClaimOnAnotherDevicesBindingIsRefused(t *testing.T) {
	g := genesisEntry(t)
	dev := signed(t, ownerCred, 2, KindDeviceRegister, DeviceRegisterBody{Node: "node-p", Tag: "personal", Principal: ownerID, TailnetID: rtA}, g)
	base := []entry.Entry{g, dev}
	rec := bySheet(t, 1, KindSheetRecover, recoverWithTailnet(1, h(t, g), "cred-rec", "node-new", rtA, spec(2, 0x54), 1), 0x53, dev)
	if err := applyErr(t, base, rec); !errors.Is(err, ErrConflict) {
		t.Fatalf("a recovery claiming a bound id: want ErrConflict, got %v", err)
	}
	// Folded as a log, the refused recovery changes nothing: no device, no new sheet, the binding stays.
	st := foldAll(t, append(base, rec))
	if _, bad := st.Rejected[h(t, rec)]; !bad {
		t.Fatal("the fold must reject the conflicting recovery")
	}
	if st.Devices["node-new"] != nil || st.Sheet.Generation != 1 || st.Credentials["cred-rec"] != nil {
		t.Fatalf("a refused recovery left state behind: %+v gen %d", st.Devices["node-new"], st.Sheet.Generation)
	}
	if d, ok := st.DeviceByTailnet(rtA); !ok || d.ID != "node-p" {
		t.Fatalf("the first binding must stay: %+v %v", d, ok)
	}
}

func TestG2FoldSheetTailnet_InvalidIdRefused(t *testing.T) {
	g := genesisEntry(t)
	for _, bad := range []string{" nA", "n A", "n\nA", strings.Repeat("x", 129)} {
		rec := bySheet(t, 1, KindSheetRecover, recoverWithTailnet(1, h(t, g), "cred-rec", "node-new", bad, spec(2, 0x54), 1), 0x53, g)
		if err := applyErr(t, []entry.Entry{g}, rec); !errors.Is(err, ErrInvalidBody) {
			t.Fatalf("%q: want ErrInvalidBody, got %v", bad, err)
		}
	}
}

func TestG2FoldSheetTailnet_ReRecoveryOfTheSameDeviceMovesTheBinding(t *testing.T) {
	g := genesisEntry(t)
	rec1 := bySheet(t, 1, KindSheetRecover, recoverWithTailnet(1, h(t, g), "cred-rec", "node-new", rtA, spec(2, 0x54), 1), 0x53, g)
	rec2 := bySheet(t, 1, KindSheetRecover, recoverWithTailnet(2, h(t, rec1), "cred-rec2", "node-new", rtB, spec(3, 0x55), 2), 0x54, rec1)
	st := foldAll(t, []entry.Entry{g, rec1, rec2})
	if len(st.Rejected) != 0 {
		t.Fatalf("rejected: %v", st.Rejected)
	}
	if _, ok := st.DeviceByTailnet(rtA); ok {
		t.Fatal("the old id still resolves after the device was recovered again under a new one")
	}
	if d, ok := st.DeviceByTailnet(rtB); !ok || d.ID != "node-new" {
		t.Fatalf("the new id: %+v %v", d, ok)
	}
}

func TestG2FoldSheetTailnet_AbsentFieldOnReRecoveryKeepsTheBinding(t *testing.T) {
	g := genesisEntry(t)
	rec1 := bySheet(t, 1, KindSheetRecover, recoverWithTailnet(1, h(t, g), "cred-rec", "node-new", rtA, spec(2, 0x54), 1), 0x53, g)
	rec2 := bySheet(t, 1, KindSheetRecover, recoverBody(2, h(t, rec1), "cred-rec2", "node-new", "", spec(3, 0x55), 2), 0x54, rec1)
	st := foldAll(t, []entry.Entry{g, rec1, rec2})
	if d, ok := st.DeviceByTailnet(rtA); !ok || d.ID != "node-new" {
		t.Fatalf("binding lost: %+v %v", d, ok)
	}
}
