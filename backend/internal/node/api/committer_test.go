package api_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/projection"
	"skeinworks/shim/internal/node/sheet"
)

const cmHousehold = "00112233445566778899aabbccddeeff"

// cmAssertions accepts exactly "assert:"+hash as an owner passkey assertion.
type cmAssertions struct{}

func (cmAssertions) VerifyEntrySignature(_ entry.Entry, hash string, s entry.Signature) error {
	if string(s.Sig) != "assert:"+hash {
		return entry.ErrBadSignature
	}
	return nil
}

func cmKeys(t *testing.T, tag byte, gen uint32) sheet.Keys {
	t.Helper()
	seed, err := sheet.NewSeed(bytes.NewReader(bytes.Repeat([]byte{tag}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	k, err := sheet.Derive(seed, cmHousehold, gen)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type cmRig struct {
	dir     string
	log     *authlog.Log
	proj    *projection.DB
	c       *api.LogCommitter
	g       entry.Entry
	k1, k2  sheet.Keys
	nodeKey ed25519.PrivateKey
}

func newCMRig(t *testing.T, admit bool) *cmRig {
	t.Helper()
	rig := &cmRig{dir: cmStateDir(t), k1: cmKeys(t, 0x11, 1), k2: cmKeys(t, 0x22, 2)}
	rig.nodeKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x4e}, ed25519.SeedSize))
	pub := rig.nodeKey.Public().(ed25519.PublicKey)
	b := genesis.Body{
		Household: cmHousehold, Owner: genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: "cred-owner", PubCOSE: bytes.Repeat([]byte{1}, 77), Alg: -7},
		FirstNode:       genesis.NodeRef{Key: hex.EncodeToString(pub), Tier: genesis.TierTrusted},
		Quorum:          []string{hex.EncodeToString(pub)}, Policy: genesis.DefaultPolicy(), Mode: genesis.ModeSolo,
		Sheet: genesis.SheetRef{Generation: 1, SignPub: rig.k1.SignPub, AgeRecipient: rig.k1.Recipient},
	}
	g, err := genesis.Build(b)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := entry.Hash(g)
	g.Signatures = append(g.Signatures, entry.Signature{Signer: genesis.OwnerSigner(b), Alg: "webauthn", Sig: []byte("assert:" + h)})
	if err := entry.SignEd25519(&g, genesis.SheetSigner(b), rig.k1.SignPriv); err != nil {
		t.Fatal(err)
	}
	rig.g = g
	if rig.log, err = authlog.OpenWithClock(rig.dir, func() int64 { return 1_700_000_000_000 }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rig.log.Close() })
	if _, err := rig.log.Append(g); err != nil {
		t.Fatal(err)
	}
	if rig.proj, err = projection.Open(rig.dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rig.proj.Close() })
	cfg := api.CommitterConfig{Log: rig.log, Verifier: api.NewSignatureVerifier(cmAssertions{}), Projection: rig.proj}
	if admit {
		cfg.Admitter = &authlog.Admitter{Log: rig.log, NodeKey: rig.nodeKey, Node: hex.EncodeToString(pub)}
	}
	if rig.c, err = api.NewCommitter(cfg); err != nil {
		t.Fatal(err)
	}
	return rig
}

// recoverEntry is a sheet.recover signed by generation 1 that binds a new credential and moves to generation 2.
func (rig *cmRig) recoverEntry(t *testing.T, signWith ed25519.PrivateKey) entry.Entry {
	t.Helper()
	gh, _ := entry.Hash(rig.g)
	body, _ := json.Marshal(fold.SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("ab", 16), PreviousRecoveryHash: gh,
		Credential: fold.RecoveryCredential{ID: "cred-new", PubCOSE: []byte{9, 9, 9}, Alg: -7},
		Device:     fold.RecoveryDevice{Node: "device-1"},
		NewSheet:   &fold.SheetSpec{Generation: 2, SignPub: rig.k2.SignPub, AgeRecipient: rig.k2.Recipient},
	})
	signer := entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(rig.k1.SignPub)}
	e := entry.Entry{V: 1, Kind: fold.KindSheetRecover, Household: cmHousehold, Signer: signer, SignerSeq: 1, Parents: []string{gh}, Body: body}
	if err := entry.SignEd25519(&e, signer, signWith); err != nil {
		t.Fatal(err)
	}
	return e
}

func (rig *cmRig) logLen(t *testing.T) int {
	t.Helper()
	all, err := rig.log.All()
	if err != nil {
		t.Fatal(err)
	}
	return len(all)
}

func (rig *cmRig) projectedPos(t *testing.T) string {
	t.Helper()
	var v string
	if err := rig.proj.Reader().QueryRow("SELECT value FROM meta WHERE key = 'fold_pos'").Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestG2Committer_CommitsFoldsAppendsAndProjects(t *testing.T) {
	rig := newCMRig(t, false)
	if rig.c.Pos() != 1 || rig.projectedPos(t) != "1" {
		t.Fatalf("start: pos %d projected %s", rig.c.Pos(), rig.projectedPos(t))
	}
	e := rig.recoverEntry(t, rig.k1.SignPriv)
	hash, pos, err := rig.c.Commit(e)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := entry.Hash(e)
	if hash != want || pos != 2 || rig.logLen(t) != 2 || rig.projectedPos(t) != "2" {
		t.Fatalf("commit: %s %d log %d projected %s", hash, pos, rig.logLen(t), rig.projectedPos(t))
	}
	st := rig.c.State()
	if c := st.Credentials["cred-new"]; c == nil || c.Status != fold.CredActive || st.Sheet.Generation != 2 {
		t.Fatalf("fold state after commit: %+v gen %d", c, st.Sheet.Generation)
	}
	// Committing the same entry again changes nothing and answers the same position.
	if h2, p2, err := rig.c.Commit(e); err != nil || h2 != hash || p2 != 2 || rig.logLen(t) != 2 {
		t.Fatalf("recommit: %s %d %v", h2, p2, err)
	}
}

func TestG2Committer_RefusedEntriesTouchNothing(t *testing.T) {
	rig := newCMRig(t, false)
	other := cmKeys(t, 0x33, 1)
	bad := rig.recoverEntry(t, other.SignPriv)
	bad.Signatures[0].Signer = bad.Signer
	orphan := rig.recoverEntry(t, rig.k1.SignPriv)
	orphan.Parents = []string{strings.Repeat("0", 64)}
	resigned := orphan
	resigned.Signatures = nil
	if err := entry.SignEd25519(&resigned, resigned.Signer, rig.k1.SignPriv); err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]entry.Entry{"bad sheet signature": bad, "unknown parent": resigned} {
		if _, _, err := rig.c.Commit(e); err == nil {
			t.Errorf("%s: committed", name)
		}
		if rig.logLen(t) != 1 || rig.c.Pos() != 1 || rig.projectedPos(t) != "1" || len(rig.c.State().Rejected) != 0 {
			t.Errorf("%s: something changed", name)
		}
	}
	// A good entry still commits afterwards.
	if _, pos, err := rig.c.Commit(rig.recoverEntry(t, rig.k1.SignPriv)); err != nil || pos != 2 {
		t.Fatalf("good entry after refusals: %d %v", pos, err)
	}
}

func TestG2Committer_ReopensFromTheLog(t *testing.T) {
	rig := newCMRig(t, false)
	if _, _, err := rig.c.Commit(rig.recoverEntry(t, rig.k1.SignPriv)); err != nil {
		t.Fatal(err)
	}
	c2, err := api.NewCommitter(api.CommitterConfig{Log: rig.log, Verifier: api.NewSignatureVerifier(cmAssertions{}), Projection: rig.proj})
	if err != nil || c2.Pos() != 2 || c2.State().Sheet.Generation != 2 {
		t.Fatalf("reopen: %v", err)
	}
}

func TestG2Committer_CountersignsAdmittedEntries(t *testing.T) {
	rig := newCMRig(t, true)
	tk, err := (&authlog.Admitter{Log: rig.log, NodeKey: rig.nodeKey, Node: hex.EncodeToString(rig.nodeKey.Public().(ed25519.PublicKey))}).IssueTicket()
	if err != nil {
		t.Fatal(err)
	}
	e := rig.recoverEntry(t, rig.k1.SignPriv)
	e.Admission = &entry.Admission{Node: tk.Node, Parents: tk.Parents, CheckpointSeq: tk.CheckpointSeq, Nonce: tk.Nonce}
	e.Signatures = nil
	if err := entry.SignEd25519(&e, e.Signer, rig.k1.SignPriv); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rig.c.Commit(e); err != nil {
		t.Fatal(err)
	}
	all, _ := rig.log.All()
	got := all[len(all)-1]
	n := 0
	for _, s := range got.Signatures {
		if s.Signer == (entry.Signer{Kind: entry.SignerNode, ID: tk.Node}) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("node countersignatures in the log: %d", n)
	}
}

func TestG2Verifier_Signatures(t *testing.T) {
	rig := newCMRig(t, false)
	v := api.NewSignatureVerifier(cmAssertions{})
	st := rig.c.State()
	good := rig.recoverEntry(t, rig.k1.SignPriv)
	if err := v.Authorize(st, good); err != nil {
		t.Fatalf("good sheet entry: %v", err)
	}
	unsigned := good
	unsigned.Signatures = nil
	if err := v.Authorize(st, unsigned); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("unsigned: %v", err)
	}
	// An admission block needs the admitting node's countersignature.
	adm := good
	adm.Admission = &entry.Admission{Node: hex.EncodeToString(rig.nodeKey.Public().(ed25519.PublicKey)), Parents: []string{}, Nonce: "aa"}
	adm.Signatures = nil
	_ = entry.SignEd25519(&adm, adm.Signer, rig.k1.SignPriv)
	if err := v.Authorize(st, adm); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("admission without countersignature: %v", err)
	}
	_ = entry.SignEd25519(&adm, entry.Signer{Kind: entry.SignerNode, ID: adm.Admission.Node}, rig.nodeKey)
	if err := v.Authorize(st, adm); err != nil {
		t.Fatalf("countersigned: %v", err)
	}
	// Credential signers go to the assertion verifier; without one they are refused.
	byCred := good
	byCred.Signer = entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner"}
	h, _ := entry.Hash(byCred)
	byCred.Signatures = []entry.Signature{{Signer: byCred.Signer, Alg: "webauthn", Sig: []byte("assert:" + h)}}
	if err := v.Authorize(st, byCred); err != nil {
		t.Fatalf("credential: %v", err)
	}
	if err := api.NewSignatureVerifier(nil).Authorize(st, byCred); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("no assertion verifier: %v", err)
	}
}

func TestG2Committer_NeedsItsParts(t *testing.T) {
	rig := newCMRig(t, false)
	for name, cfg := range map[string]api.CommitterConfig{
		"no log":        {Verifier: api.NewSignatureVerifier(nil), Projection: rig.proj},
		"no verifier":   {Log: rig.log, Projection: rig.proj},
		"no projection": {Log: rig.log, Verifier: api.NewSignatureVerifier(nil)},
	} {
		if _, err := api.NewCommitter(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func cmStateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// G3-FX6: Authorize verifies every signature in the list, each against the
// key of its own signer kind over the entry hash, and refuses duplicates and
// unknown kinds. Synthetic keys and ids only.

func fx6Assert(t *testing.T, e entry.Entry, cred string) entry.Signature {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	return entry.Signature{Signer: entry.Signer{Kind: entry.SignerCredential, ID: cred}, Alg: "webauthn", Sig: []byte("assert:" + h)}
}

func fx6Entry(kind string, signer entry.Signer, body string) entry.Entry {
	return entry.Entry{V: 1, Kind: kind, Household: cmHousehold, Signer: signer, SignerSeq: 7, Parents: []string{"p"}, Body: json.RawMessage(body)}
}

func fx6Ed(t *testing.T, e entry.Entry, s entry.Signer, priv ed25519.PrivateKey) entry.Signature {
	t.Helper()
	x := e
	x.Signatures = nil
	if err := entry.SignEd25519(&x, s, priv); err != nil {
		t.Fatal(err)
	}
	return x.Signatures[0]
}

var fx6Owner = entry.Signer{Kind: entry.SignerCredential, ID: "cred-p1"}

func TestG3FX6_ForgedSecondPasskeyOnRotateRefused(t *testing.T) {
	rig := newCMRig(t, false)
	v := api.NewSignatureVerifier(cmAssertions{})
	e := fx6Entry(fold.KindSheetRotate, fx6Owner, "{}")
	good := e
	good.Signatures = []entry.Signature{fx6Assert(t, e, "cred-p1"), fx6Assert(t, e, "cred-p2")}
	if err := v.Authorize(rig.c.State(), good); err != nil {
		t.Fatalf("valid two-passkey rotation: %v", err)
	}
	forged := e
	forged.Signatures = []entry.Signature{fx6Assert(t, e, "cred-p1"), {Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-p2"}, Alg: "webauthn", Sig: []byte("forged")}}
	if err := v.Authorize(rig.c.State(), forged); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("forged second passkey: %v", err)
	}
}

func TestG3FX6_ForgedSheetCoSignOnRetireRefused(t *testing.T) {
	rig := newCMRig(t, false)
	v := api.NewSignatureVerifier(cmAssertions{})
	sheetSigner := entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(rig.k1.SignPub)}
	e := fx6Entry(fold.KindCoownerRetire, fx6Owner, `{"coowner":"co-1","credentials":["c1","c2"]}`)
	good := e
	good.Signatures = []entry.Signature{fx6Assert(t, e, "cred-p1"), fx6Ed(t, e, sheetSigner, rig.k1.SignPriv)}
	if err := v.Authorize(rig.c.State(), good); err != nil {
		t.Fatalf("valid sheet co-signature: %v", err)
	}
	forged := e
	forged.Signatures = []entry.Signature{fx6Assert(t, e, "cred-p1"), {Signer: sheetSigner, Alg: entry.AlgEd25519, Sig: bytes.Repeat([]byte{2}, 64)}}
	if err := v.Authorize(rig.c.State(), forged); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("forged sheet co-signature: %v", err)
	}
	// The right sheet key, but over another entry's hash.
	other := fx6Entry(fold.KindCoownerRetire, fx6Owner, `{"coowner":"co-2","credentials":["c1","c2"]}`)
	moved := e
	moved.Signatures = []entry.Signature{fx6Assert(t, e, "cred-p1"), fx6Ed(t, other, sheetSigner, rig.k1.SignPriv)}
	if err := v.Authorize(rig.c.State(), moved); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("sheet signature over a different preimage: %v", err)
	}
}

func TestG3FX6_ForgedReplaceCountersignRefused(t *testing.T) {
	rig := newCMRig(t, false)
	v := api.NewSignatureVerifier(cmAssertions{})
	newNode := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x6e}, ed25519.SeedSize))
	ns := entry.Signer{Kind: entry.SignerNode, ID: hex.EncodeToString(newNode.Public().(ed25519.PublicKey))}
	e := fx6Entry(fold.KindNodeReplace, fx6Owner, "{}")
	good := e
	good.Signatures = []entry.Signature{fx6Assert(t, e, "cred-p1"), fx6Ed(t, e, ns, newNode)}
	if err := v.Authorize(rig.c.State(), good); err != nil {
		t.Fatalf("valid new-node countersignature: %v", err)
	}
	forged := e
	forged.Signatures = []entry.Signature{fx6Assert(t, e, "cred-p1"), {Signer: ns, Alg: entry.AlgEd25519, Sig: bytes.Repeat([]byte{3}, 64)}}
	if err := v.Authorize(rig.c.State(), forged); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("forged new-node countersignature: %v", err)
	}
}

func TestG3FX6_RecoveryCodeVerified(t *testing.T) {
	rig := newCMRig(t, false)
	v := api.NewSignatureVerifier(cmAssertions{})
	code := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x7c}, ed25519.SeedSize))
	cs := entry.Signer{Kind: fold.SignerRecoveryCode, ID: hex.EncodeToString(code.Public().(ed25519.PublicKey))}
	e := fx6Entry(fold.KindRecoveryRegister, cs, `{"recovery_id":"rec-1"}`)
	good := e
	good.Signatures = []entry.Signature{fx6Ed(t, e, cs, code)}
	if err := v.Authorize(rig.c.State(), good); err != nil {
		t.Fatalf("valid recovery_code signature: %v", err)
	}
	forged := e
	forged.Signatures = []entry.Signature{{Signer: cs, Alg: entry.AlgEd25519, Sig: bytes.Repeat([]byte{4}, 64)}}
	if err := v.Authorize(rig.c.State(), forged); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("forged recovery_code: %v", err)
	}
	rival := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x7d}, ed25519.SeedSize))
	wrongKey := e
	wrongKey.Signatures = []entry.Signature{fx6Ed(t, e, cs, rival)}
	if err := v.Authorize(rig.c.State(), wrongKey); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("recovery_code signed by another key: %v", err)
	}
}

func TestG3FX6_DuplicateAndUnknownRefused(t *testing.T) {
	rig := newCMRig(t, false)
	v := api.NewSignatureVerifier(cmAssertions{})
	e := fx6Entry(fold.KindSheetRotate, fx6Owner, "{}")
	dup := e
	dup.Signatures = []entry.Signature{fx6Assert(t, e, "cred-p1"), fx6Assert(t, e, "cred-p1")}
	if err := v.Authorize(rig.c.State(), dup); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("duplicate signature: %v", err)
	}
	for _, kind := range []string{"bogus", entry.SignerSession, ""} {
		unk := e
		unk.Signatures = []entry.Signature{fx6Assert(t, e, "cred-p1"), {Signer: entry.Signer{Kind: kind, ID: "x"}, Alg: entry.AlgEd25519, Sig: []byte{1}}}
		if err := v.Authorize(rig.c.State(), unk); !errors.Is(err, entry.ErrBadSignature) {
			t.Errorf("unknown signer kind %q: %v", kind, err)
		}
	}
}

func TestG3FX6_ClientRecordStillVerified(t *testing.T) {
	rig := newCMRig(t, false)
	v := api.NewSignatureVerifier(cmAssertions{})
	dev := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x6d}, ed25519.SeedSize))
	fold.RegisterNodeKey("fx6-dev", dev.Public().(ed25519.PublicKey))
	e := fx6Entry(fold.KindPeerApprove, fx6Owner, `{"pending":"p"}`)
	good := e
	good.Signatures = []entry.Signature{fx6Assert(t, e, "cred-p1")}
	if err := fold.SignClientRecord(&good, fold.ClientRecord{ClientNode: "fx6-dev", Tier: "personal", Principal: "owner-1"}, dev); err != nil {
		t.Fatal(err)
	}
	if err := v.Authorize(rig.c.State(), good); err != nil {
		t.Fatalf("valid client record: %v", err)
	}
	forged := good
	forged.Signatures = append([]entry.Signature{}, good.Signatures...)
	last := forged.Signatures[1]
	sig := append([]byte{}, last.Sig...)
	sig[len(sig)-1] ^= 0xff
	last.Sig = sig
	forged.Signatures[1] = last
	if err := v.Authorize(rig.c.State(), forged); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("forged client record: %v", err)
	}
}
