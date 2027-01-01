package recovery_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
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
	"skeinworks/shim/internal/node/readback"
	"skeinworks/shim/internal/node/recovery"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/wauthn"
)

const (
	bdRP        = "signer.example"
	bdOrigin    = "https://signer.example"
	bdPeer      = "device-never-seen"
	bdTab       = "tab-1"
	bdHousehold = "00112233445566778899aabbccddeeff"
	bdTTL       = 60_000
)

type bdClock struct{ now int64 }

func (c *bdClock) read() int64 { return c.now }

func bdRand(tag byte) *bytes.Reader { return bytes.NewReader(bytes.Repeat([]byte{tag}, 4096)) }

// bdSeq is a deterministic source that never repeats a block: every token it backs is distinct.
type bdSeq struct{ n uint32 }

func (s *bdSeq) Read(p []byte) (int, error) {
	for i := range p {
		s.n++
		p[i] = byte(s.n*2654435761>>24) ^ byte(s.n)
	}
	return len(p), nil
}

func newBoard(t *testing.T, clk *bdClock) (*recovery.TokenStore, *recovery.Board) {
	t.Helper()
	p := genesis.DefaultPolicy()
	p.SigningRequestTTLMs = bdTTL
	tokens, err := recovery.NewTokenStore(p, clk.read, &bdSeq{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := recovery.NewBoard(tokens, wauthn.Config{RPID: bdRP, Origins: []string{bdOrigin}})
	if err != nil {
		t.Fatal(err)
	}
	return tokens, b
}

func openOn(t *testing.T, tokens *recovery.TokenStore, b *recovery.Board, requestID string) string {
	t.Helper()
	tok, err := tokens.Issue(requestID)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Open(tok, recovery.CeremonyRequest{RequestID: requestID, Household: bdHousehold, Generation: 1}); err != nil {
		t.Fatal(err)
	}
	return tok
}

func registerOn(t *testing.T, b *recovery.Board, tok, node, tab, tag string, a *synthReg) (string, error) {
	t.Helper()
	chal, err := b.Challenge(tok, node, tab)
	if err != nil {
		return "", err
	}
	cd, att := a.make(chal)
	return b.Register(tok, node, tab, tag, cd, att)
}

func TestG2Board_RegistrationReachesTheWaitingTerminal(t *testing.T) {
	tokens, b := newBoard(t, &bdClock{now: 1000})
	tok := openOn(t, tokens, b, "req-1")
	chal, err := b.Challenge(tok, bdPeer, bdTab)
	if err != nil {
		t.Fatal(err)
	}
	if want := wauthn.Challenge(wauthn.SheetRecoverRegister, recovery.RegisterPayload("req-1", bdPeer, bdTab)); !bytes.Equal(chal, want) {
		t.Fatal("the challenge is not the typed sheet-recover-register challenge of this request, device and tab")
	}
	a := newSynthReg(0x41, bdRP, bdOrigin)
	code, err := registerOn(t, b, tok, bdPeer, bdTab, "personal", a)
	if err != nil {
		t.Fatal(err)
	}
	if code != readback.Code8(a.cose()) {
		t.Fatalf("the page code %q is not the passkey's code", code)
	}
	reg, err := b.Await(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reg.CredPub, a.cose()) || reg.CredentialID != base64.RawURLEncoding.EncodeToString(a.credID) ||
		reg.Alg != wauthn.AlgEdDSA || reg.Device != (fold.RecoveryDevice{Node: bdPeer, Tag: "personal", TailnetID: bdPeer}) {
		t.Fatalf("registration: %+v", reg)
	}
	// The token is spent: a second registration is refused, and the terminal keeps the first one.
	if _, err := registerOn(t, b, tok, bdPeer, bdTab, "personal", newSynthReg(0x42, bdRP, bdOrigin)); err == nil {
		t.Fatal("a second registration was accepted")
	}
	if again, err := b.Await(context.Background(), tok); err != nil || !bytes.Equal(again.CredPub, a.cose()) {
		t.Fatalf("await after a refused second registration: %v", err)
	}
}

func TestG2Board_AwaitIsCancelledByItsContext(t *testing.T) {
	tokens, b := newBoard(t, &bdClock{now: 1000})
	tok := openOn(t, tokens, b, "req-1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := b.Await(ctx, tok); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait: %v", err)
	}
	if _, err := b.Await(context.Background(), strings.Repeat("ab", 32)); !errors.Is(err, recovery.ErrTokenUnknown) {
		t.Fatalf("unknown token: %v", err)
	}
}

func TestG2Board_ABadRegistrationKillsTheCeremony(t *testing.T) {
	cases := map[string]func(b *recovery.Board, tok string) (string, error){
		"other device": func(b *recovery.Board, tok string) (string, error) {
			chal, _ := b.Challenge(tok, "device-other", bdTab)
			cd, att := newSynthReg(0x41, bdRP, bdOrigin).make(chal)
			return b.Register(tok, bdPeer, bdTab, "personal", cd, att)
		},
		"other tab": func(b *recovery.Board, tok string) (string, error) {
			chal, _ := b.Challenge(tok, bdPeer, "tab-2")
			cd, att := newSynthReg(0x41, bdRP, bdOrigin).make(chal)
			return b.Register(tok, bdPeer, bdTab, "personal", cd, att)
		},
		"other origin": func(b *recovery.Board, tok string) (string, error) {
			chal, _ := b.Challenge(tok, bdPeer, bdTab)
			cd, att := newSynthReg(0x41, bdRP, "https://gui.example").make(chal)
			return b.Register(tok, bdPeer, bdTab, "personal", cd, att)
		},
		"bad device tag": func(b *recovery.Board, tok string) (string, error) {
			chal, _ := b.Challenge(tok, bdPeer, bdTab)
			cd, att := newSynthReg(0x41, bdRP, bdOrigin).make(chal)
			return b.Register(tok, bdPeer, bdTab, "admin", cd, att)
		},
	}
	for name, run := range cases {
		tokens, b := newBoard(t, &bdClock{now: 1000})
		tok := openOn(t, tokens, b, "req-1")
		if _, err := run(b, tok); err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if _, err := b.Await(context.Background(), tok); err == nil {
			t.Errorf("%s: the terminal got a registration", name)
		}
		if _, err := registerOn(t, b, tok, bdPeer, bdTab, "personal", newSynthReg(0x41, bdRP, bdOrigin)); !errors.Is(err, recovery.ErrTokenUsed) {
			t.Errorf("%s: the token survived: %v", name, err)
		}
	}
}

func TestG2Board_ExpiryIsReadWhenThePageArrives(t *testing.T) {
	clk := &bdClock{now: 1000}
	tokens, b := newBoard(t, clk)
	tok := openOn(t, tokens, b, "req-1")
	clk.now += bdTTL
	if _, err := registerOn(t, b, tok, bdPeer, bdTab, "", newSynthReg(0x41, bdRP, bdOrigin)); !errors.Is(err, recovery.ErrTokenExpired) {
		t.Fatalf("expired registration: %v", err)
	}
	if _, err := b.Await(context.Background(), tok); !errors.Is(err, recovery.ErrTokenExpired) {
		t.Fatalf("the terminal was not told: %v", err)
	}
}

func TestG2Board_UnknownTokensAndOpenRules(t *testing.T) {
	tokens, b := newBoard(t, &bdClock{now: 1000})
	if _, err := b.Challenge(strings.Repeat("cd", 32), bdPeer, bdTab); !errors.Is(err, recovery.ErrTokenUnknown) {
		t.Fatalf("challenge for an unknown token: %v", err)
	}
	if _, err := b.Register(strings.Repeat("cd", 32), bdPeer, bdTab, "", []byte("{}"), []byte{0xa0}); !errors.Is(err, recovery.ErrTokenUnknown) {
		t.Fatalf("register for an unknown token: %v", err)
	}
	tok := openOn(t, tokens, b, "req-1")
	if err := b.Open(tok, recovery.CeremonyRequest{RequestID: "req-1", Household: bdHousehold, Generation: 1}); err == nil {
		t.Fatal("a token was opened twice")
	}
	if _, err := b.Challenge(tok, "", bdTab); err == nil {
		t.Fatal("a challenge without a device was given")
	}
}

// --- the node adapter over a real log, fold and projection ---

type adRig struct {
	log    *authlog.Log
	c      *api.LogCommitter
	k1     sheet.Keys
	g      entry.Entry
	tokens *recovery.TokenStore
	board  *recovery.Board
	ad     *recovery.NodeAdapter
}

type adAssertions struct{}

func (adAssertions) VerifyEntrySignature(_ entry.Entry, hash string, s entry.Signature) error {
	if string(s.Sig) != "assert:"+hash {
		return entry.ErrBadSignature
	}
	return nil
}

func newAdRig(t *testing.T, ctx context.Context) *adRig {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	seed, err := sheet.NewSeed(bdRand(0x11))
	if err != nil {
		t.Fatal(err)
	}
	rig := &adRig{}
	if rig.k1, err = sheet.Derive(seed, bdHousehold, 1); err != nil {
		t.Fatal(err)
	}
	nodeKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x4e}, 32))
	nodeHex := hex.EncodeToString(nodeKey.Public().(ed25519.PublicKey))
	b := genesis.Body{
		Household: bdHousehold, Owner: genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: "cred-owner", PubCOSE: bytes.Repeat([]byte{1}, 77), Alg: -7},
		FirstNode:       genesis.NodeRef{Key: nodeHex, Tier: genesis.TierTrusted},
		Quorum:          []string{nodeHex}, Policy: genesis.DefaultPolicy(), Mode: genesis.ModeSolo,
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
	if rig.log, err = authlog.OpenWithClock(dir, func() int64 { return 1000 }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rig.log.Close() })
	if _, err := rig.log.Append(g); err != nil {
		t.Fatal(err)
	}
	proj, err := projection.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proj.Close() })
	admitter := &authlog.Admitter{Log: rig.log, NodeKey: nodeKey, Node: nodeHex}
	if rig.c, err = api.NewCommitter(api.CommitterConfig{Log: rig.log, Verifier: api.NewSignatureVerifier(adAssertions{}), Projection: proj, Admitter: admitter}); err != nil {
		t.Fatal(err)
	}
	rig.tokens, rig.board = newBoard(t, &bdClock{now: 1000})
	if rig.ad, err = recovery.NewNodeAdapter(recovery.NodeAdapterConfig{
		Context: ctx, Log: rig.log, Committer: rig.c, Admitter: admitter,
		Tokens: rig.tokens, Board: rig.board, CeremonyBase: bdOrigin + "/recover/sheet/register",
	}); err != nil {
		t.Fatal(err)
	}
	return rig
}

func TestG2NodeAdapter_ActiveSheetIsTheNextSheetEnvelope(t *testing.T) {
	rig := newAdRig(t, context.Background())
	act, err := rig.ad.ActiveSheet()
	if err != nil {
		t.Fatal(err)
	}
	gh, _ := entry.Hash(rig.g)
	if act.Household != bdHousehold || act.Generation != 1 || !bytes.Equal(act.SignPub, rig.k1.SignPub) ||
		act.RecoveryHead != gh || act.SignerSeq != 1 || act.PrevSignerHash != "" ||
		len(act.Parents) != 1 || act.Parents[0] != gh || act.Admission == nil || len(act.Admission.Nonce) == 0 {
		t.Fatalf("active: %+v", act)
	}
	if pending, err := rig.ad.PendingNew(); err != nil || pending {
		t.Fatalf("pending: %v %v", pending, err)
	}
}

func TestG2NodeAdapter_CeremonyRegistrationAndSubmit(t *testing.T) {
	rig := newAdRig(t, context.Background())
	if _, err := rig.ad.OpenCeremony(recovery.CeremonyRequest{RequestID: "req-x", Household: "ff" + bdHousehold[2:], Generation: 1}); err == nil {
		t.Fatal("a ceremony for another household was opened")
	}
	if _, err := rig.ad.OpenCeremony(recovery.CeremonyRequest{RequestID: "req-y", Household: bdHousehold, Generation: 2}); err == nil {
		t.Fatal("a ceremony for another generation was opened")
	}
	cer, err := rig.ad.OpenCeremony(recovery.CeremonyRequest{RequestID: "req-1", Household: bdHousehold, Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := recovery.TokenFromURL(cer.URL); err != nil || tok != cer.Token || !strings.HasPrefix(cer.URL, bdOrigin+"/recover/sheet/register#") {
		t.Fatalf("ceremony address: %v", err)
	}
	a := newSynthReg(0x41, bdRP, bdOrigin)
	if _, err := registerOn(t, rig.board, cer.Token, bdPeer, bdTab, "personal", a); err != nil {
		t.Fatal(err)
	}
	reg, err := rig.ad.AwaitCredential(cer.Token)
	if err != nil || !bytes.Equal(reg.CredPub, a.cose()) {
		t.Fatalf("await: %v", err)
	}
	// Submit commits through the production committer and answers the fold position.
	act, _ := rig.ad.ActiveSheet()
	seed2, _ := sheet.NewSeed(bdRand(0x22))
	k2, _ := sheet.Derive(seed2, bdHousehold, 2)
	body, err := json.Marshal(fold.SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("ab", 16), PreviousRecoveryHash: act.RecoveryHead,
		Credential: fold.RecoveryCredential{ID: reg.CredentialID, PubCOSE: reg.CredPub, Alg: reg.Alg},
		Device:     reg.Device,
		NewSheet:   &fold.SheetSpec{Generation: 2, SignPub: k2.SignPub, AgeRecipient: k2.Recipient},
	})
	if err != nil {
		t.Fatal(err)
	}
	signer := entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(rig.k1.SignPub)}
	e := entry.Entry{V: 1, Kind: fold.KindSheetRecover, Household: bdHousehold, Signer: signer, SignerSeq: act.SignerSeq,
		PrevSignerHash: act.PrevSignerHash, Parents: act.Parents, Admission: act.Admission, Body: body}
	if err := entry.SignEd25519(&e, signer, rig.k1.SignPriv); err != nil {
		t.Fatal(err)
	}
	pos, err := rig.ad.Submit(e)
	if err != nil || pos != 2 {
		t.Fatalf("submit: %d %v", pos, err)
	}
	if st := rig.c.State(); st.Sheet.Generation != 2 || st.Credentials[reg.CredentialID] == nil {
		t.Fatal("the recovery did not fold")
	}
}

func TestG2NodeAdapter_AwaitStopsOnCtrlC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rig := newAdRig(t, ctx)
	cer, err := rig.ad.OpenCeremony(recovery.CeremonyRequest{RequestID: "req-1", Household: bdHousehold, Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := rig.ad.AwaitCredential(cer.Token); !errors.Is(err, context.Canceled) {
		t.Fatalf("await after Ctrl-C: %v", err)
	}
}

func TestG2NodeAdapter_NeedsItsParts(t *testing.T) {
	rig := newAdRig(t, context.Background())
	good := recovery.NodeAdapterConfig{Log: rig.log, Committer: rig.c, Tokens: rig.tokens, Board: rig.board, CeremonyBase: bdOrigin + "/recover/sheet/register"}
	if _, err := recovery.NewNodeAdapter(good); err != nil {
		t.Fatalf("no context and no admitter must be fine: %v", err)
	}
	for name, mut := range map[string]func(c *recovery.NodeAdapterConfig){
		"no log":       func(c *recovery.NodeAdapterConfig) { c.Log = nil },
		"no committer": func(c *recovery.NodeAdapterConfig) { c.Committer = nil },
		"no tokens":    func(c *recovery.NodeAdapterConfig) { c.Tokens = nil },
		"no board":     func(c *recovery.NodeAdapterConfig) { c.Board = nil },
		"http base":    func(c *recovery.NodeAdapterConfig) { c.CeremonyBase = "http://signer.example/recover/sheet/register" },
	} {
		c := good
		mut(&c)
		if _, err := recovery.NewNodeAdapter(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
