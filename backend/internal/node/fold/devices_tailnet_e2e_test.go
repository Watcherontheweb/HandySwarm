package fold_test

import (
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
)

// G2-54 through the real folder: a signed device.register carries the tailnet id, a second device claiming it is
// rejected by the fold, and a re-enrolment moves the binding.
func TestG2Tailnet_ThroughTheFolder(t *testing.T) {
	g := genesisEntry(t)
	a := signed(t, ownerCred, 1, KindDeviceRegister, DeviceRegisterBody{Node: "node-a", Tag: "personal", Principal: ownerID, TailnetID: "nTESTA1CNTRL"}, g)
	b := signed(t, ownerCred, 2, KindDeviceRegister, DeviceRegisterBody{Node: "node-b", Tag: "personal", Principal: ownerID, TailnetID: "nTESTA1CNTRL"}, a)
	c := signed(t, ownerCred, 3, KindDeviceRegister, DeviceRegisterBody{Node: "node-a", Tag: "personal", Principal: ownerID, TailnetID: "nTESTC3CNTRL"}, b)
	st := foldAll(t, []entry.Entry{g, a, b, c})
	if _, bad := st.Rejected[h(t, a)]; bad {
		t.Fatalf("enrolment refused: %v", st.Rejected)
	}
	if _, bad := st.Rejected[h(t, b)]; !bad {
		t.Fatal("a second device claiming a bound tailnet id must be rejected by the fold")
	}
	if _, bad := st.Rejected[h(t, c)]; bad {
		t.Fatalf("re-enrolment refused: %v", st.Rejected)
	}
	if _, ok := st.DeviceByTailnet("nTESTA1CNTRL"); ok {
		t.Fatal("the old id still resolves after re-enrolment")
	}
	if d, ok := st.DeviceByTailnet("nTESTC3CNTRL"); !ok || d.ID != "node-a" {
		t.Fatalf("the new id must resolve to node-a: %+v %v", d, ok)
	}
}
