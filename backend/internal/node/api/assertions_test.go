package api_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/wauthn"
)

const (
	pvRP     = "signer.example"
	pvOrigin = "https://signer.example"
	pvHH     = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
	pvCred   = "cred-pv-1"
)

// pvAuth is a synthetic authenticator answering navigator.credentials.get, byte by byte.
type pvAuth struct {
	priv  ed25519.PrivateKey
	rpID  string
	orig  string
	typ   string
	flags byte
}

func newPVAuth(tag byte) *pvAuth {
	return &pvAuth{priv: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, 32)), rpID: pvRP, orig: pvOrigin, typ: "webauthn.get",
		flags: wauthn.FlagUserPresent | wauthn.FlagUserVerified}
}

func (a *pvAuth) cose() []byte {
	return wauthn.MarshalKey(wauthn.Key{Alg: wauthn.AlgEdDSA, Pub: a.priv.Public().(ed25519.PublicKey)})
}

// sign answers the entry-sign challenge over hash with counter.
func (a *pvAuth) sign(t *testing.T, credID, hash string, counter uint32) entry.Signature {
	t.Helper()
	chal := wauthn.Challenge(wauthn.EntrySign, []byte(hash))
	cd := []byte(fmt.Sprintf("{\"type\":%q,\"challenge\":%q,\"origin\":%q,\"crossOrigin\":false}", a.typ, base64.RawURLEncoding.EncodeToString(chal), a.orig))
	rp := sha256.Sum256([]byte(a.rpID))
	ad := append(append([]byte{}, rp[:]...), a.flags, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(ad[33:], counter)
	h := sha256.Sum256(cd)
	sig := ed25519.Sign(a.priv, append(append([]byte{}, ad...), h[:]...))
	s, err := api.PasskeySignature(credID, cd, ad, sig)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newPV(t *testing.T) *api.PasskeyVerifier {
	t.Helper()
	v, err := api.NewPasskeyVerifier(wauthn.Config{RPID: pvRP, Origins: []string{pvOrigin}})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func pvState(a *pvAuth, status string, applied uint64) *fold.State {
	return &fold.State{Household: pvHH, Applied: applied, Credentials: map[string]*fold.Credential{
		pvCred: {ID: pvCred, Principal: "owner-1", PubCOSE: a.cose(), Alg: wauthn.AlgEdDSA, Status: status},
	}}
}

func pvEntry(n int) (entry.Entry, string) {
	e := entry.Entry{V: 1, Kind: "credential.add", Household: pvHH, Signer: entry.Signer{Kind: entry.SignerCredential, ID: pvCred},
		SignerSeq: uint64(n), Parents: []string{}, Body: []byte(fmt.Sprintf("{\"n\":%d}", n))}
	h, _ := entry.Hash(e)
	return e, h
}

func TestG2PasskeyVerifier_AcceptsAGoodAssertion(t *testing.T) {
	a := newPVAuth(1)
	v := newPV(t)
	e, h := pvEntry(1)
	if err := v.VerifyEntrySignatureAt(pvState(a, fold.CredActive, 3), e, h, a.sign(t, pvCred, h, 7)); err != nil {
		t.Fatal(err)
	}
	// Through the production fold verifier: the credential signer is checked with the fold state.
	e2, h2 := pvEntry(2)
	e2.Signatures = []entry.Signature{a.sign(t, pvCred, h2, 8)}
	if err := api.NewSignatureVerifier(v).Authorize(pvState(a, fold.CredActive, 4), e2); err != nil {
		t.Fatal(err)
	}
	if err := api.NewSignatureVerifier(v).Authorize(pvState(a, fold.CredActive, 5), e2); !errors.Is(err, entry.ErrBadSignature) {
		t.Fatalf("a replayed assertion (same counter) passed the fold verifier: %v", err)
	}
}

func TestG2PasskeyVerifier_EachCheckRefuses(t *testing.T) {
	e, h := pvEntry(1)
	_, other := pvEntry(2)
	good := newPVAuth(1)
	cases := map[string]func(t *testing.T) (*fold.State, entry.Signature){
		"signature": func(t *testing.T) (*fold.State, entry.Signature) {
			s := good.sign(t, pvCred, h, 1)
			s.Sig[0] ^= 1
			return pvState(good, fold.CredActive, 1), s
		},
		"signature by another key": func(t *testing.T) (*fold.State, entry.Signature) {
			return pvState(good, fold.CredActive, 1), newPVAuth(2).sign(t, pvCred, h, 1)
		},
		"rp id": func(t *testing.T) (*fold.State, entry.Signature) {
			a := newPVAuth(1)
			a.rpID = "other.example"
			return pvState(good, fold.CredActive, 1), a.sign(t, pvCred, h, 1)
		},
		"origin": func(t *testing.T) (*fold.State, entry.Signature) {
			a := newPVAuth(1)
			a.orig = "https://other.example"
			return pvState(good, fold.CredActive, 1), a.sign(t, pvCred, h, 1)
		},
		"challenge": func(t *testing.T) (*fold.State, entry.Signature) {
			return pvState(good, fold.CredActive, 1), good.sign(t, pvCred, other, 1)
		},
		"ceremony type": func(t *testing.T) (*fold.State, entry.Signature) {
			a := newPVAuth(1)
			a.typ = "webauthn.create"
			return pvState(good, fold.CredActive, 1), a.sign(t, pvCred, h, 1)
		},
		"user verification": func(t *testing.T) (*fold.State, entry.Signature) {
			a := newPVAuth(1)
			a.flags = wauthn.FlagUserPresent
			return pvState(good, fold.CredActive, 1), a.sign(t, pvCred, h, 1)
		},
		"user presence": func(t *testing.T) (*fold.State, entry.Signature) {
			a := newPVAuth(1)
			a.flags = wauthn.FlagUserVerified
			return pvState(good, fold.CredActive, 1), a.sign(t, pvCred, h, 1)
		},
		"pending credential": func(t *testing.T) (*fold.State, entry.Signature) {
			return pvState(good, fold.CredPending, 1), good.sign(t, pvCred, h, 1)
		},
		"revoked credential": func(t *testing.T) (*fold.State, entry.Signature) {
			return pvState(good, "revoked", 1), good.sign(t, pvCred, h, 1)
		},
		"unknown credential": func(t *testing.T) (*fold.State, entry.Signature) {
			return pvState(good, fold.CredActive, 1), good.sign(t, "cred-unknown", h, 1)
		},
		"no fold state": func(t *testing.T) (*fold.State, entry.Signature) {
			return nil, good.sign(t, pvCred, h, 1)
		},
		"alg": func(t *testing.T) (*fold.State, entry.Signature) {
			s := good.sign(t, pvCred, h, 1)
			s.Alg = entry.AlgEd25519
			return pvState(good, fold.CredActive, 1), s
		},
		"client record": func(t *testing.T) (*fold.State, entry.Signature) {
			s := good.sign(t, pvCred, h, 1)
			s.Client = []byte("{}")
			return pvState(good, fold.CredActive, 1), s
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			st, s := mk(t)
			if err := newPV(t).VerifyEntrySignatureAt(st, e, h, s); !errors.Is(err, entry.ErrBadSignature) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
	// Without a fold state only a genesis can be checked.
	if err := newPV(t).VerifyEntrySignature(e, h, good.sign(t, pvCred, h, 1)); !errors.Is(err, api.ErrPasskeyNoState) {
		t.Fatalf("stateless check of a non-genesis: %v", err)
	}
	if _, err := api.NewPasskeyVerifier(wauthn.Config{RPID: pvRP}); err == nil {
		t.Fatal("a verifier without origins was built")
	}
}

func TestG2PasskeyVerifier_CounterRule(t *testing.T) {
	a := newPVAuth(1)
	type step struct {
		pos     uint64
		counter uint32
		ok      bool
	}
	for name, steps := range map[string][]step{
		"increasing":                  {{1, 1, true}, {2, 2, true}, {3, 10, true}},
		"equal non-zero":              {{1, 5, true}, {2, 5, false}},
		"lower":                       {{1, 5, true}, {2, 4, false}},
		"zero after non-zero":         {{1, 5, true}, {2, 0, false}},
		"always zero (no counter)":    {{1, 0, true}, {2, 0, true}, {3, 0, true}},
		"counter appears after zeros": {{1, 0, true}, {2, 3, true}, {3, 0, false}},
	} {
		t.Run(name, func(t *testing.T) {
			v := newPV(t)
			for i, s := range steps {
				e, h := pvEntry(i + 1)
				err := v.VerifyEntrySignatureAt(pvState(a, fold.CredActive, s.pos), e, h, a.sign(t, pvCred, h, s.counter))
				if (err == nil) != s.ok || (err != nil && !errors.Is(err, api.ErrPasskeyCounter)) {
					t.Fatalf("step %d (pos %d, counter %d): %v", i, s.pos, s.counter, err)
				}
			}
		})
	}
}

// The counter depends only on the log order: the trial fold and the live fold of one entry, a refused entry and the
// next one at the same position, and a replay from the start all agree.
func TestG2PasskeyVerifier_CounterIsAFunctionOfTheLogOrder(t *testing.T) {
	a := newPVAuth(1)
	v := newPV(t)
	check := func(pos uint64, n int, counter uint32) error {
		e, h := pvEntry(n)
		return v.VerifyEntrySignatureAt(pvState(a, fold.CredActive, pos), e, h, a.sign(t, pvCred, h, counter))
	}
	// Trial fold then live fold of the same entry at position 1.
	if check(1, 1, 5) != nil || check(1, 1, 5) != nil {
		t.Fatal("the live fold disagreed with the trial fold")
	}
	// An entry at position 2 accepted by the verifier but refused later by the fold, then another at position 2.
	if check(2, 2, 9) != nil {
		t.Fatal("counter 9")
	}
	if err := check(2, 3, 6); err != nil {
		t.Fatalf("the refused entry's counter outlived it: %v", err)
	}
	if err := check(3, 4, 6); !errors.Is(err, api.ErrPasskeyCounter) {
		t.Fatalf("a repeated counter passed: %v", err)
	}
	// A replay from the start (a restart) rebuilds the same answers.
	for _, c := range []struct {
		pos uint64
		cnt uint32
		ok  bool
	}{{1, 5, true}, {2, 6, true}, {3, 6, false}, {3, 7, true}} {
		if err := check(c.pos, int(c.pos), c.cnt); (err == nil) != c.ok {
			t.Fatalf("replay at %d counter %d: %v", c.pos, c.cnt, err)
		}
	}
	// Another household's credential with the same id has its own counter.
	e, h := pvEntry(9)
	st := pvState(a, fold.CredActive, 4)
	st.Household = "hh-other"
	if err := v.VerifyEntrySignatureAt(st, e, h, a.sign(t, pvCred, h, 1)); err != nil {
		t.Fatal(err)
	}
}

func TestG2PasskeyVerifier_GenesisChecksTheOwnerCredentialInItsBody(t *testing.T) {
	a := newPVAuth(3)
	sheetKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x51}, 32))
	nodeKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x4e}, 32))
	nodeHex := hex.EncodeToString(nodeKey.Public().(ed25519.PublicKey))
	b := genesis.Body{
		Household: pvHH, Owner: genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: pvCred, PubCOSE: a.cose(), Alg: wauthn.AlgEdDSA},
		FirstNode:       genesis.NodeRef{Key: nodeHex, Tier: genesis.TierTrusted},
		Quorum:          []string{nodeHex}, Policy: genesis.DefaultPolicy(), Mode: genesis.ModeSolo,
		Sheet: genesis.SheetRef{Generation: 1, SignPub: sheetKey.Public().(ed25519.PublicKey), AgeRecipient: bytes.Repeat([]byte{9}, 32)},
	}
	g, err := genesis.Build(b)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := entry.Hash(g)
	good := g
	good.Signatures = []entry.Signature{a.sign(t, pvCred, h, 0)}
	if err := entry.SignEd25519(&good, genesis.SheetSigner(b), sheetKey); err != nil {
		t.Fatal(err)
	}
	if err := genesis.Verify(good, newPV(t)); err != nil {
		t.Fatalf("genesis: %v", err)
	}
	if err := api.NewSignatureVerifier(newPV(t)).Authorize(&fold.State{}, good); err != nil {
		t.Fatalf("genesis through the fold verifier: %v", err)
	}
	bad := g
	bad.Signatures = []entry.Signature{newPVAuth(4).sign(t, pvCred, h, 0)}
	if err := entry.SignEd25519(&bad, genesis.SheetSigner(b), sheetKey); err != nil {
		t.Fatal(err)
	}
	if err := genesis.Verify(bad, newPV(t)); err == nil {
		t.Fatal("a genesis signed by another passkey was accepted")
	}
}
