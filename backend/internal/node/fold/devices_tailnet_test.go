package fold

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G2-54: a device record binds the tailnet stable node id the device enrolled with, and the fold resolves a
// tailnet id to the device through that binding only.

const (
	tnA = "nTESTA1CNTRL"
	tnB = "nTESTB2CNTRL"
)

func tnRegister(t *testing.T, st *State, node, principal, tailnet string) error {
	t.Helper()
	e := entry.Entry{
		Kind:   KindDeviceRegister,
		Body:   g22Body(t, DeviceRegisterBody{Node: node, Tag: "personal", Principal: principal, TailnetID: tailnet}),
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-" + principal},
	}
	_, err := applyDeviceRegister(st, e, "h-"+node+"-"+tailnet)
	return err
}

func TestG2Tailnet_EnrolmentBindsTheId(t *testing.T) {
	st := g22NewState(t)
	if err := tnRegister(t, st, "node-a", "owner-1", tnA); err != nil {
		t.Fatal(err)
	}
	if d := st.Devices["node-a"]; d == nil || d.TailnetID != tnA {
		t.Fatalf("the device record must carry the tailnet id: %+v", d)
	}
	d, ok := st.DeviceByTailnet(tnA)
	if !ok || d.ID != "node-a" || d.Principal != "owner-1" {
		t.Fatalf("the tailnet id must resolve to the device: %+v %v", d, ok)
	}
}

func TestG2Tailnet_ReEnrolmentUpdatesAndTheOldIdStopsResolving(t *testing.T) {
	st := g22NewState(t)
	if err := tnRegister(t, st, "node-a", "owner-1", tnA); err != nil {
		t.Fatal(err)
	}
	if err := tnRegister(t, st, "node-a", "owner-1", tnB); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.DeviceByTailnet(tnA); ok {
		t.Fatal("the old tailnet id still resolves after re-enrolment")
	}
	if d, ok := st.DeviceByTailnet(tnB); !ok || d.ID != "node-a" {
		t.Fatalf("the new tailnet id must resolve: %+v %v", d, ok)
	}
}

func TestG2Tailnet_ReEnrolmentWithoutTheFieldKeepsTheBinding(t *testing.T) {
	// A register that carries no id is the old shape (also used to change a tier); it does not unbind.
	st := g22NewState(t)
	if err := tnRegister(t, st, "node-a", "owner-1", tnA); err != nil {
		t.Fatal(err)
	}
	if err := tnRegister(t, st, "node-a", "owner-1", ""); err != nil {
		t.Fatal(err)
	}
	if d, ok := st.DeviceByTailnet(tnA); !ok || d.ID != "node-a" {
		t.Fatalf("binding lost: %+v %v", d, ok)
	}
}

func TestG2Tailnet_UnknownIdIsRefused(t *testing.T) {
	st := g22NewState(t)
	if err := tnRegister(t, st, "node-a", "owner-1", tnA); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{tnB, "", " ", tnA + "x", strings.ToLower(tnA)} {
		if d, ok := st.DeviceByTailnet(id); ok {
			t.Fatalf("%q must not resolve, got %+v", id, d)
		}
	}
	if _, ok := (*State)(nil).DeviceByTailnet(tnA); ok {
		t.Fatal("no state must not resolve")
	}
}

func TestG2Tailnet_RevokedDeviceNoLongerResolves(t *testing.T) {
	st := g22NewState(t)
	if err := tnRegister(t, st, "node-a", "owner-1", tnA); err != nil {
		t.Fatal(err)
	}
	st.Devices["node-a"].Status = "revoked"
	if d, ok := st.DeviceByTailnet(tnA); ok {
		t.Fatalf("a revoked device must not resolve: %+v", d)
	}
	st.Devices["node-a"].Status = "active"
	if _, ok := st.DeviceByTailnet(tnA); !ok {
		t.Fatal("an active device resolves")
	}
}

func TestG2Tailnet_QuarantinedNodeNoLongerResolves(t *testing.T) {
	st := g22NewState(t)
	if err := tnRegister(t, st, "node-a", "owner-1", tnA); err != nil {
		t.Fatal(err)
	}
	st.Nodes["node-a"].Status = NodeQuarantined
	if d, ok := st.DeviceByTailnet(tnA); ok {
		t.Fatalf("a quarantined node must not resolve: %+v", d)
	}
}

func TestG2Tailnet_DuplicateClaimByAnotherDeviceIsRefused(t *testing.T) {
	st := g22NewState(t)
	if err := tnRegister(t, st, "node-a", "owner-1", tnA); err != nil {
		t.Fatal(err)
	}
	if err := tnRegister(t, st, "node-b", "owner-1", tnA); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second device claiming a bound id: want ErrConflict, got %v", err)
	}
	if err := tnRegister(t, st, "node-b", "agent-1", tnA); !errors.Is(err, ErrConflict) {
		t.Fatalf("another principal claiming a bound id: want ErrConflict, got %v", err)
	}
	if d, ok := st.DeviceByTailnet(tnA); !ok || d.ID != "node-a" {
		t.Fatalf("the first binding must stay: %+v %v", d, ok)
	}
	if st.Devices["node-b"] != nil && st.Devices["node-b"].TailnetID != "" {
		t.Fatal("the refused claim left a binding behind")
	}
}

func TestG2Tailnet_RevokedHolderDoesNotBlockANewClaim(t *testing.T) {
	st := g22NewState(t)
	if err := tnRegister(t, st, "node-a", "owner-1", tnA); err != nil {
		t.Fatal(err)
	}
	st.Devices["node-a"].Status = "revoked"
	if err := tnRegister(t, st, "node-b", "owner-1", tnA); err != nil {
		t.Fatalf("an id whose holder is revoked can be claimed: %v", err)
	}
	if d, ok := st.DeviceByTailnet(tnA); !ok || d.ID != "node-b" {
		t.Fatalf("the new holder must resolve: %+v %v", d, ok)
	}
}

func TestG2Tailnet_TwoActiveHoldersResolveToNobody(t *testing.T) {
	// Not reachable through the fold, but a state that holds the id twice must fail closed rather than pick one.
	st := g22NewState(t)
	st.Devices["node-a"] = &Device{ID: "node-a", Node: "node-a", Principal: "owner-1", Tier: devTierPersonal, TailnetID: tnA}
	st.Devices["node-b"] = &Device{ID: "node-b", Node: "node-b", Principal: "owner-1", Tier: devTierPersonal, TailnetID: tnA}
	if d, ok := st.DeviceByTailnet(tnA); ok {
		t.Fatalf("an ambiguous binding must not resolve: %+v", d)
	}
}

func TestG2Tailnet_OldRegisterWithoutTheFieldStillFoldsUnbound(t *testing.T) {
	st := g22NewState(t)
	e := entry.Entry{
		Kind:   KindDeviceRegister,
		Body:   json.RawMessage(`{"node":"node-a","tier":"personal","principal":"owner-1"}`),
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"},
	}
	if _, err := applyDeviceRegister(st, e, "h-old"); err != nil {
		t.Fatalf("an old register entry must still fold: %v", err)
	}
	d := st.Devices["node-a"]
	if d == nil || d.TailnetID != "" {
		t.Fatalf("the device must exist, unbound: %+v", d)
	}
	if got, ok := st.DeviceByTailnet(""); ok {
		t.Fatalf("an unbound device must not resolve for the empty id: %+v", got)
	}
}

func TestG2Tailnet_InvalidIdsAreRefused(t *testing.T) {
	for _, bad := range []string{" nA", "nA ", "n A", "n\nA", strings.Repeat("x", 129), "n\x00A", "n\u00c4"} {
		st := g22NewState(t)
		if err := tnRegister(t, st, "node-a", "owner-1", bad); !errors.Is(err, ErrInvalidBody) {
			t.Fatalf("%q: want ErrInvalidBody, got %v", bad, err)
		}
		if st.Devices["node-a"] != nil {
			t.Fatalf("%q: the refused entry left a device behind", bad)
		}
	}
}

func TestG2Tailnet_WireFormat(t *testing.T) {
	old, _ := json.Marshal(DeviceRegisterBody{Node: "n", Tier: "shared", Principal: "p"})
	if strings.Contains(string(old), "tailnet") {
		t.Fatalf("an unbound register must serialise exactly as before: %s", old)
	}
	b, _ := json.Marshal(DeviceRegisterBody{Node: "n", Principal: "p", TailnetID: tnA})
	if !strings.Contains(string(b), `"tailnet_id":"nTESTA1CNTRL"`) {
		t.Fatalf("wire name: %s", b)
	}
	d, _ := json.Marshal(Device{ID: "n"})
	if strings.Contains(string(d), "tailnet") {
		t.Fatalf("an unbound device record must serialise as before: %s", d)
	}
}
