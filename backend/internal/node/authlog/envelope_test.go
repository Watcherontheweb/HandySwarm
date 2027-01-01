package authlog

import (
	"encoding/hex"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

func TestG2Envelope_NextEnvelopeAfterGenesis(t *testing.T) {
	env, _ := newReenrolEnv(t)
	all, err := env.log.All()
	if err != nil || len(all) != 1 {
		t.Fatalf("log: %v %d", err, len(all))
	}
	g := all[0]
	gh, _ := entry.Hash(g)
	sheet, err := env.log.CurrentSheetSigner()
	if err != nil || sheet != (entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(env.sheetPub)}) {
		t.Fatalf("sheet signer %+v %v", sheet, err)
	}
	ev, err := env.log.NextEnvelope(sheet)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Household != reenrolHousehold || ev.SignerSeq != 1 || ev.PrevSignerHash != "" || len(ev.Parents) != 1 || ev.Parents[0] != gh {
		t.Fatalf("sheet envelope %+v", ev)
	}
	ev, err = env.log.NextEnvelope(g.Signer)
	if err != nil || ev.SignerSeq != g.SignerSeq+1 || ev.PrevSignerHash != gh {
		t.Fatalf("owner envelope %+v %v", ev, err)
	}
}

func TestG2Envelope_FollowsTheSignersLastEntry(t *testing.T) {
	env, _ := newReenrolEnv(t)
	env.close()
	_, e, err := Reenrol(env.dir, env.sheetSigner)
	if err != nil {
		t.Fatal(err)
	}
	env.open()
	if _, err := env.log.Append(e); err != nil {
		t.Fatal(err)
	}
	h, _ := entry.Hash(e)
	ev, err := env.log.NextEnvelope(e.Signer)
	if err != nil || ev.SignerSeq != e.SignerSeq+1 || ev.PrevSignerHash != h || len(ev.Parents) != 1 || ev.Parents[0] != h {
		t.Fatalf("envelope after re-enrolment %+v %v", ev, err)
	}
}

func TestG2Envelope_EmptyLogIsRefused(t *testing.T) {
	l, err := OpenWithClock(stateDir(t), fakeClock())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := l.NextEnvelope(entry.Signer{Kind: entry.SignerSheet, ID: "aa"}); !errors.Is(err, ErrNoGenesis) {
		t.Fatalf("empty log: %v", err)
	}
	if _, err := l.CurrentSheetSigner(); !errors.Is(err, ErrNoGenesis) {
		t.Fatalf("empty log sheet signer: %v", err)
	}
	_ = genesis.Kind
}
