package recovery_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/recovery"
	"skeinworks/shim/internal/node/sheet"
)

// serveRecovery serves the node's recovery endpoints on a unix socket, as the serving node does.
func serveRecovery(t *testing.T, n api.RecoveryNode) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "rc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "n.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(api.NewRecoveryHandler(n))
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return sock
}

func TestG2RecoverClient_NoNodeMeansStartServeFirst(t *testing.T) {
	for _, sock := range []string{"", filepath.Join(t.TempDir(), "absent.sock")} {
		_, err := recovery.DialNode(context.Background(), sock)
		if !errors.Is(err, recovery.ErrNodeNotRunning) || !strings.Contains(err.Error(), "start skein-node serve first") {
			t.Fatalf("%q: %v", sock, err)
		}
	}
}

func TestG2RecoverClient_TheCeremonyRunsInTheServingNode(t *testing.T) {
	rig := newAdRig(t, context.Background())
	c, err := recovery.DialNode(context.Background(), serveRecovery(t, rig.ad))
	if err != nil {
		t.Fatal(err)
	}
	act, err := c.ActiveSheet()
	want, _ := rig.ad.ActiveSheet()
	if err != nil || act.Household != want.Household || act.Generation != 1 || !bytes.Equal(act.SignPub, rig.k1.SignPub) ||
		act.RecoveryHead != want.RecoveryHead || act.SignerSeq != 1 || act.Admission == nil {
		t.Fatalf("active over the socket: %+v %v", act, err)
	}
	if p, err := c.PendingNew(); err != nil || p {
		t.Fatalf("pending: %v %v", p, err)
	}
	if _, err := c.OpenCeremony(recovery.CeremonyRequest{RequestID: "req-0", Household: bdHousehold, Generation: 9}); err == nil {
		t.Fatal("a ceremony for another generation was opened over the socket")
	}
	cer, err := c.OpenCeremony(recovery.CeremonyRequest{RequestID: "req-1", Household: bdHousehold, Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	// The page registers on the same board the serving node's signing listener feeds.
	a := newSynthReg(0x41, bdRP, bdOrigin)
	if _, err := registerOn(t, rig.board, cer.Token, bdPeer, bdTab, "personal", a); err != nil {
		t.Fatal(err)
	}
	reg, err := c.AwaitCredential(cer.Token)
	if err != nil || !bytes.Equal(reg.CredPub, a.cose()) || reg.Device.Node != bdPeer {
		t.Fatalf("await over the socket: %+v %v", reg, err)
	}
	if _, err := c.AwaitCredential(strings.Repeat("ef", 32)); err == nil {
		t.Fatal("an unknown token was answered")
	}
	act, _ = c.ActiveSheet()
	seed2, _ := sheet.NewSeed(bdRand(0x22))
	k2, _ := sheet.Derive(seed2, bdHousehold, 2)
	body, _ := json.Marshal(fold.SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("ab", 16), PreviousRecoveryHash: act.RecoveryHead,
		Credential: fold.RecoveryCredential{ID: reg.CredentialID, PubCOSE: reg.CredPub, Alg: reg.Alg}, Device: reg.Device,
		NewSheet: &fold.SheetSpec{Generation: 2, SignPub: k2.SignPub, AgeRecipient: k2.Recipient},
	})
	signer := entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(rig.k1.SignPub)}
	e := entry.Entry{V: 1, Kind: fold.KindSheetRecover, Household: bdHousehold, Signer: signer, SignerSeq: act.SignerSeq,
		PrevSignerHash: act.PrevSignerHash, Parents: act.Parents, Admission: act.Admission, Body: body}
	bad := e
	if err := entry.SignEd25519(&bad, signer, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Submit(bad); err == nil {
		t.Fatal("a badly signed entry was committed over the socket")
	}
	if err := entry.SignEd25519(&e, signer, rig.k1.SignPriv); err != nil {
		t.Fatal(err)
	}
	if pos, err := c.Submit(e); err != nil || pos != 2 {
		t.Fatalf("submit over the socket: %d %v", pos, err)
	}
}

func TestG2RecoverClient_CtrlCEndsTheWait(t *testing.T) {
	rig := newAdRig(t, context.Background())
	sock := serveRecovery(t, rig.ad)
	ctx, cancel := context.WithCancel(context.Background())
	c, err := recovery.DialNode(ctx, sock)
	if err != nil {
		t.Fatal(err)
	}
	cer, err := c.OpenCeremony(recovery.CeremonyRequest{RequestID: "req-1", Household: bdHousehold, Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := c.AwaitCredential(cer.Token); !errors.Is(err, context.Canceled) {
		t.Fatalf("await after Ctrl-C: %v", err)
	}
	// The ceremony is still open in the node: a fresh terminal client could still be told.
	c2, err := recovery.DialNode(context.Background(), sock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registerOn(t, rig.board, cer.Token, bdPeer, bdTab, "", newSynthReg(0x41, bdRP, bdOrigin)); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.AwaitCredential(cer.Token); err != nil {
		t.Fatal(err)
	}
}
