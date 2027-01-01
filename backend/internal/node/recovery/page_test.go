package recovery_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/recovery"
	"skeinworks/shim/internal/node/sheet"
)

func newPageRig(t *testing.T) (*adRig, *recovery.PageCeremony) {
	t.Helper()
	rig := newAdRig(t, context.Background())
	pc, err := recovery.NewPageCeremony(recovery.PageCeremonyConfig{Node: rig.ad, Board: rig.board, Clock: func() int64 { return 1000 }, Rand: &bdSeq{n: 7}})
	if err != nil {
		t.Fatal(err)
	}
	return rig, pc
}

// pageNewKeys are the new sheet keys the page derives in the browser; here Go stands in for it.
func pageNewKeys(t *testing.T) sheet.Keys {
	t.Helper()
	seed, _ := sheet.NewSeed(bdRand(0x22))
	k, err := sheet.Derive(seed, bdHousehold, 2)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pageSign(t *testing.T, raw []byte, priv ed25519.PrivateKey) (entry.Entry, []byte) {
	t.Helper()
	var e entry.Entry
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := hex.DecodeString(h)
	return e, ed25519.Sign(priv, hb)
}

func TestG2PageCeremony_RotatesToTheKeysThePageDerived(t *testing.T) {
	rig, pc := newPageRig(t)
	hh, gen, err := pc.Head()
	if err != nil || hh != bdHousehold || gen != 1 {
		t.Fatalf("head: %q %d %v", hh, gen, err)
	}
	id, chal, err := pc.Open(1, bdPeer, bdTab)
	if err != nil {
		t.Fatal(err)
	}
	a := newSynthReg(0x41, bdRP, bdOrigin)
	cd, att := a.make(chal)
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
	if e.Kind != fold.KindSheetRecover || e.Signer.ID != hex.EncodeToString(rig.k1.SignPub) || len(e.Signatures) != 0 ||
		body.NewSheet == nil || body.NewSheet.Generation != 2 || !bytes.Equal(body.NewSheet.SignPub, k2.SignPub) ||
		!bytes.Equal(body.NewSheet.AgeRecipient, k2.Recipient) || !bytes.Equal(body.Credential.PubCOSE, a.cose()) || body.Device.Node != bdPeer {
		t.Fatalf("built entry: %s", raw)
	}
	for _, leak := range [][]byte{rig.k1.SignPriv, k2.SignPriv, rig.k1.X25519.Bytes(), k2.X25519.Bytes()} {
		if bytes.Contains(raw, leak) || bytes.Contains(raw, []byte(hex.EncodeToString(leak))) {
			t.Fatal("a private key reached the built entry")
		}
	}
	pos, err := pc.Sign(id, bdPeer, bdTab, sig)
	if err != nil || pos != 2 {
		t.Fatalf("sign: %d %v", pos, err)
	}
	st := rig.c.State()
	if st.Sheet.Generation != 2 || !bytes.Equal(st.Sheet.SignPub, k2.SignPub) {
		t.Fatalf("the sheet did not rotate: %+v", st.Sheet)
	}
	if _, err := pc.Sign(id, bdPeer, bdTab, sig); err == nil {
		t.Fatal("a ceremony was signed twice")
	}
}

func TestG2PageCeremony_Refusals(t *testing.T) {
	rig, pc := newPageRig(t)
	k2 := pageNewKeys(t)
	if _, _, err := pc.Open(2, bdPeer, bdTab); err == nil {
		t.Fatal("a ceremony for a generation the credential did not prove was opened")
	}
	reg := func(id string, chal []byte, node, tab string, signPub, rcpt []byte) ([]byte, error) {
		cd, att := newSynthReg(0x41, bdRP, bdOrigin).make(chal)
		return pc.Register(context.Background(), id, node, tab, "", cd, att, signPub, rcpt)
	}
	id, chal, err := pc.Open(1, bdPeer, bdTab)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.Sign(id, bdPeer, bdTab, make([]byte, 64)); err == nil {
		t.Fatal("signed before anything was built")
	}
	if id, chal, err = pc.Open(1, bdPeer, bdTab); err != nil {
		t.Fatal(err)
	}
	if _, err := reg(id, chal, "other-node", bdTab, k2.SignPub, k2.Recipient); err == nil {
		t.Fatal("another node registered on this ceremony")
	}
	if _, err := reg(id, chal, bdPeer, "other-tab", k2.SignPub, k2.Recipient); err == nil {
		t.Fatal("another tab registered on this ceremony")
	}
	if _, err := reg(id, chal, bdPeer, bdTab, k2.SignPub[:31], k2.Recipient); err == nil {
		t.Fatal("a malformed new sheet key was accepted")
	}
	if _, err := reg(id, chal, bdPeer, bdTab, k2.SignPub, k2.Recipient); err == nil {
		t.Fatal("a refused ceremony was used again")
	}
	if id, chal, err = pc.Open(1, bdPeer, bdTab); err != nil {
		t.Fatal(err)
	}
	raw, err := reg(id, chal, bdPeer, bdTab, k2.SignPub, k2.Recipient)
	if err != nil {
		t.Fatal(err)
	}
	// The new sheet key cannot sign for the old one, and a refused signature ends the ceremony.
	_, bad := pageSign(t, raw, k2.SignPriv)
	if _, err := pc.Sign(id, bdPeer, bdTab, bad); err == nil {
		t.Fatal("a signature by the new sheet key was committed")
	}
	_, good := pageSign(t, raw, rig.k1.SignPriv)
	if _, err := pc.Sign(id, bdPeer, bdTab, good); err == nil {
		t.Fatal("the ceremony outlived a refused signature")
	}
	if rig.c.State().Sheet.Generation != 1 {
		t.Fatal("a refused ceremony moved the sheet")
	}
}
