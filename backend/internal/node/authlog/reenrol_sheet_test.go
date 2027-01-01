package authlog

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// After a sheet recovery or rotation Reenrol must use the current generation's
// signer, not the genesis one.
func TestG2ReenrolSheet_UsesTheCurrentSheetGeneration(t *testing.T) {
	env, _ := newReenrolEnv(t)
	g, err := env.log.All()
	if err != nil || len(g) == 0 {
		t.Fatal(err)
	}
	gh, _ := entry.Hash(g[0])
	newPub, newPriv := nodeKey(0x54)
	body, _ := json.Marshal(fold.SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("0", 31) + "1", PreviousRecoveryHash: gh,
		Credential: fold.RecoveryCredential{ID: "cred-rec", PubCOSE: []byte{9}, Alg: -7},
		Device:     fold.RecoveryDevice{Node: "node-new"},
		NewSheet:   &fold.SheetSpec{Generation: 2, SignPub: newPub, AgeRecipient: bytes.Repeat([]byte{2}, 32)},
	})
	rec := entry.Entry{V: 1, Kind: fold.KindSheetRecover, Household: reenrolHousehold,
		Signer: entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(env.sheetPub)}, SignerSeq: 1,
		Parents: []string{gh}, Body: body}
	if err := entry.SignEd25519(&rec, rec.Signer, env.sheet); err != nil {
		t.Fatal(err)
	}
	if _, err := env.log.Append(rec); err != nil {
		t.Fatal(err)
	}
	env.advanceTo(env.loadKey(), 2)
	env.close()
	current := entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(newPub)}
	signer := func(e entry.Entry) (entry.Signature, error) {
		c := e
		c.Signatures = nil
		if err := entry.SignEd25519(&c, current, newPriv); err != nil {
			return entry.Signature{}, err
		}
		return c.Signatures[0], nil
	}
	_, e, err := Reenrol(env.dir, signer)
	if err != nil {
		t.Fatalf("re-enrolment after a sheet recovery: %v", err)
	}
	if e.Signer != current || e.SignerSeq != 1 {
		t.Fatalf("signer %+v seq %d, want the generation-2 sheet at seq 1", e.Signer, e.SignerSeq)
	}
}

func TestG2ReenrolSheet_FollowsARotationAndRefusesTheStaleSheet(t *testing.T) {
	env, _ := newReenrolEnv(t)
	all, err := env.log.All()
	if err != nil || len(all) == 0 {
		t.Fatal(err)
	}
	gh, _ := entry.Hash(all[0])
	newPub, _ := nodeKey(0x54)
	body, _ := json.Marshal(fold.SheetSpec{Generation: 2, SignPub: newPub, AgeRecipient: bytes.Repeat([]byte{2}, 32)})
	rot := entry.Entry{V: 1, Kind: fold.KindSheetRotate, Household: reenrolHousehold,
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"}, SignerSeq: 2, Parents: []string{gh}, Body: body}
	if _, err := env.log.Append(rot); err != nil {
		t.Fatal(err)
	}
	env.advanceTo(env.loadKey(), 1)
	env.close()
	// The genesis sheet is stale now.
	genesisSigner := entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(env.sheetPub)}
	stale := func(e entry.Entry) (entry.Signature, error) {
		c := e
		c.Signatures = nil
		if err := entry.SignEd25519(&c, genesisSigner, env.sheet); err != nil {
			return entry.Signature{}, err
		}
		return c.Signatures[0], nil
	}
	if _, _, err := Reenrol(env.dir, stale); !errors.Is(err, ErrNeedsSheet) {
		t.Fatalf("stale sheet: want ErrNeedsSheet, got %v", err)
	}
}
