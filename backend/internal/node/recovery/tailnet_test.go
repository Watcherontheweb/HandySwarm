package recovery_test

import (
	"context"
	"encoding/json"
	"testing"

	"skeinworks/shim/internal/node/fold"
)

// G2-54b: the device a recovery registers is bound to the tailnet id the page's connection came from (the raw whois
// id the board is given), on the terminal path and the page path alike. No request field can supply it.

func TestG2BoardTailnet_RegistrationBindsExactlyTheCallersId(t *testing.T) {
	tokens, b := newBoard(t, &bdClock{now: 1000})
	tok := openOn(t, tokens, b, "req-1")
	if _, err := registerOn(t, b, tok, bdPeer, bdTab, "personal", newSynthReg(0x41, bdRP, bdOrigin)); err != nil {
		t.Fatal(err)
	}
	reg, err := b.Await(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if reg.Device.Node != bdPeer || reg.Device.TailnetID != bdPeer {
		t.Fatalf("device %+v", reg.Device)
	}
}

func TestG2BoardTailnet_AnIdThatCannotBeBoundLeavesTheDeviceUnbound(t *testing.T) {
	// The fold refuses a malformed tailnet id, which would void the whole recovery; the board leaves such a device
	// unbound instead (it cannot sign in until it enrols with a valid id).
	tokens, b := newBoard(t, &bdClock{now: 1000})
	tok := openOn(t, tokens, b, "req-1")
	if _, err := registerOn(t, b, tok, "node with spaces", bdTab, "", newSynthReg(0x41, bdRP, bdOrigin)); err != nil {
		t.Fatal(err)
	}
	reg, err := b.Await(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if reg.Device.TailnetID != "" || reg.Device.Node != "node with spaces" {
		t.Fatalf("device %+v", reg.Device)
	}
	if fold.ValidTailnetID("node with spaces") || !fold.ValidTailnetID(bdPeer) {
		t.Fatal("ValidTailnetID")
	}
}

func TestG2PageCeremonyTailnet_BuiltEntryAndFoldBindTheCallersId(t *testing.T) {
	rig, pc := newPageRig(t)
	id, chal, err := pc.Open(1, bdPeer, bdTab)
	if err != nil {
		t.Fatal(err)
	}
	cd, att := newSynthReg(0x41, bdRP, bdOrigin).make(chal)
	k2 := pageNewKeys(t)
	raw, err := pc.Register(context.Background(), id, bdPeer, bdTab, "personal", cd, att, k2.SignPub, k2.Recipient)
	if err != nil {
		t.Fatal(err)
	}
	e, sig := pageSign(t, raw, rig.k1.SignPriv)
	var body fold.SheetRecoverBody
	if err := json.Unmarshal(e.Body, &body); err != nil {
		t.Fatal(err)
	}
	if body.Device.TailnetID != bdPeer {
		t.Fatalf("the built sheet.recover must carry the caller's tailnet id: %+v", body.Device)
	}
	if _, err := pc.Sign(id, bdPeer, bdTab, sig); err != nil {
		t.Fatal(err)
	}
	d, ok := rig.c.State().DeviceByTailnet(bdPeer)
	if !ok || d.ID != bdPeer || !d.Recovery {
		t.Fatalf("the recovered device must resolve by its tailnet id as soon as it is committed: %+v %v", d, ok)
	}
}
