package recovery

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/readback"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/term"
)

// Synthetic fixtures only.
const (
	testHousehold  = "00112233445566778899aabbccddeeff"
	otherHousehold = "ffeeddccbbaa99887766554433221100"
	testNowMs      = int64(1781000000000)
	testBaseURL    = "https://sign.example.test/recover/sheet"
	altEnter       = "\x1b[?1049h"
	altLeave       = "\x1b[?1049l"
)

// detRand is a deterministic byte stream: SHA-256 over a tag and a counter.
type detRand struct {
	tag byte
	ctr uint64
	buf []byte
}

func newDetRand(tag byte) *detRand { return &detRand{tag: tag} }

func (r *detRand) Read(p []byte) (int, error) {
	for i := range p {
		if len(r.buf) == 0 {
			var b [9]byte
			b[0] = r.tag
			binary.BigEndian.PutUint64(b[1:], r.ctr)
			r.ctr++
			s := sha256.Sum256(b[:])
			r.buf = s[:]
		}
		p[i] = r.buf[0]
		r.buf = r.buf[1:]
	}
	return len(p), nil
}

func fixedClock() int64 { return testNowMs }

func seedOf(t *testing.T, fill byte) *sheet.Seed {
	t.Helper()
	s, err := sheet.NewSeed(bytes.NewReader(bytes.Repeat([]byte{fill}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func wordsOf(t *testing.T, fill byte, household string, gen uint32) []string {
	t.Helper()
	s := seedOf(t, fill)
	defer s.Zero()
	w := sheet.Encode(s, gen, sheet.HouseholdFingerprint(household))
	if len(w) != 34 {
		t.Fatalf("encode gave %d words", len(w))
	}
	return w
}

func keysOf(t *testing.T, fill byte, household string, gen uint32) sheet.Keys {
	t.Helper()
	s := seedOf(t, fill)
	defer s.Zero()
	k, err := sheet.Derive(s, household, gen)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyHex(tag byte) string {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize))
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

// owner is the person at the terminal: the Terminal the flow writes to and the
// input it reads, answering each prompt as it appears.
type owner struct {
	out      bytes.Buffer
	seen     int
	terminal bool
	typ      string

	echoOn      bool
	echoAtWords []bool

	words          []string
	code           string
	newWords       [][]string
	failEnter      bool
	wrongReadbacks int
	reads          int
}

func newOwner(words []string, code string) *owner {
	return &owner{terminal: true, typ: "xterm-256color", echoOn: true, words: words, code: code}
}

func (o *owner) Write(p []byte) (int, error) { return o.out.Write(p) }
func (o *owner) IsTerminal() bool            { return o.terminal }
func (o *owner) Type() string                { return o.typ }
func (o *owner) SetEcho(on bool) error       { o.echoOn = on; return nil }

var (
	shownWord    = regexp.MustCompile(`(?m)(\d+)\. (\S+)$`)
	readbackWord = regexp.MustCompile(`Word number (\d+): $`)
)

func (o *owner) Read(p []byte) (int, error) {
	o.reads++
	all := o.out.String()
	fresh := all[o.seen:]
	o.seen = len(all)
	var line string
	switch {
	case strings.Contains(fresh, promptWords):
		o.echoAtWords = append(o.echoAtWords, o.echoOn)
		line = strings.Join(o.words, " ")
	case strings.Contains(fresh, promptCode):
		line = o.code
	case strings.Contains(fresh, altEnter):
		alt := fresh[strings.Index(fresh, altEnter):]
		got := make([]string, 34)
		for _, m := range shownWord.FindAllStringSubmatch(alt, -1) {
			if i, err := strconv.Atoi(m[1]); err == nil && i >= 1 && i <= len(got) {
				got[i-1] = m[2]
			}
		}
		o.newWords = append(o.newWords, got)
		if o.failEnter {
			return 0, io.EOF
		}
		line = ""
	case readbackWord.MatchString(fresh):
		n, _ := strconv.Atoi(readbackWord.FindStringSubmatch(fresh)[1])
		cur := o.newWords[len(o.newWords)-1]
		line = cur[n-1]
		if o.wrongReadbacks > 0 {
			o.wrongReadbacks--
			line = "zzzz"
		}
	default:
		return 0, io.EOF
	}
	return copy(p, line+"\n"), nil
}

// outsideAlt is everything written outside the alternate screen.
func (o *owner) outsideAlt() string {
	s := o.out.String()
	var b strings.Builder
	for {
		i := strings.Index(s, altEnter)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		j := strings.Index(s[i:], altLeave)
		if j < 0 {
			return b.String()
		}
		s = s[i+j+len(altLeave):]
	}
}

// sigVerifier accepts the genesis and checks every sheet signature for real.
type sigVerifier struct{}

func (sigVerifier) Authorize(st *fold.State, e entry.Entry) error {
	if e.Signer.Kind != entry.SignerSheet {
		return nil
	}
	pub, err := hex.DecodeString(e.Signer.ID)
	if err != nil {
		return entry.ErrBadSignature
	}
	for _, s := range e.Signatures {
		if s.Signer == e.Signer && entry.VerifyEd25519(e, s, ed25519.PublicKey(pub)) == nil {
			return nil
		}
	}
	return entry.ErrBadSignature
}

// fakeNode answers from a real fold state and a real token store; the page
// side is simulated in AwaitCredential.
type fakeNode struct {
	t       *testing.T
	st      *fold.State
	head    string
	genesis string
	tokens  *TokenStore

	reqs      []CeremonyRequest
	issued    []string
	awaits    int
	submitted []entry.Entry
	actives   int

	page      Registration
	pending   bool
	openErr   error
	awaitErr  error
	submitErr error
	urlFn     func(token string) string
	mutate    func(call int, a *Active)
}

func newFakeNode(t *testing.T, sheetFill byte) *fakeNode {
	t.Helper()
	k := keysOf(t, sheetFill, testHousehold, 1)
	body := genesis.Body{
		Household:       testHousehold,
		Owner:           genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: "cred-owner-1", PubCOSE: bytes.Repeat([]byte{1}, 77), Alg: -7},
		FirstNode:       genesis.NodeRef{Key: keyHex(0x4e), Tier: genesis.TierTrusted},
		Quorum:          []string{keyHex(0x4e)},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: k.SignPub, AgeRecipient: k.Recipient},
	}
	g, err := genesis.Build(body)
	if err != nil {
		t.Fatal(err)
	}
	st := fold.NewState()
	if _, err := fold.Apply(st, g, sigVerifier{}); err != nil {
		t.Fatal(err)
	}
	gh, err := entry.Hash(g)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := NewTokenStore(genesis.DefaultPolicy(), fixedClock, newDetRand(0x70))
	if err != nil {
		t.Fatal(err)
	}
	return &fakeNode{t: t, st: st, head: gh, genesis: gh, tokens: ts, page: pageReg(0x21, "cred-recovered-1", "node-phone")}
}

func pageReg(fill byte, id, node string) Registration {
	return Registration{CredPub: bytes.Repeat([]byte{fill}, 77), CredentialID: id, Alg: -7, Device: fold.RecoveryDevice{Node: node}}
}

func (n *fakeNode) OpenCeremony(req CeremonyRequest) (Ceremony, error) {
	n.reqs = append(n.reqs, req)
	if n.openErr != nil {
		return Ceremony{}, n.openErr
	}
	tok, err := n.tokens.Issue(req.RequestID)
	if err != nil {
		return Ceremony{}, err
	}
	n.issued = append(n.issued, tok)
	u, err := CeremonyURL(testBaseURL, tok)
	if err != nil {
		return Ceremony{}, err
	}
	if n.urlFn != nil {
		u = n.urlFn(tok)
	}
	return Ceremony{Token: tok, URL: u}, nil
}

// AwaitCredential plays the page: it presents the token from the fragment and
// registers whatever credential the page holds.
func (n *fakeNode) AwaitCredential(token string) (Registration, error) {
	n.awaits++
	if n.awaitErr != nil {
		return Registration{}, n.awaitErr
	}
	if err := n.tokens.Redeem(token, n.reqs[len(n.reqs)-1].RequestID); err != nil {
		return Registration{}, err
	}
	return n.page, nil
}

func (n *fakeNode) Submit(e entry.Entry) (uint64, error) {
	n.submitted = append(n.submitted, e)
	if n.submitErr != nil {
		return 0, n.submitErr
	}
	if _, err := fold.Apply(n.st, e, sigVerifier{}); err != nil {
		return 0, err
	}
	h, err := entry.Hash(e)
	if err != nil {
		return 0, err
	}
	n.head = h
	return n.st.Applied, nil
}

func (n *fakeNode) ActiveSheet() (Active, error) {
	n.actives++
	a := Active{
		Household:    n.st.Household,
		Generation:   n.st.Sheet.Generation,
		SignPub:      append(ed25519.PublicKey{}, n.st.Sheet.SignPub...),
		RecoveryHead: fold.RecoveryChainHead(n.st),
		Parents:      []string{n.head},
		SignerSeq:    uint64(len(n.submitted) + 1),
	}
	if n.mutate != nil {
		n.mutate(n.actives, &a)
	}
	return a, nil
}

func (n *fakeNode) PendingNew() (bool, error) { return n.pending, nil }

// seedWatch records every seed the flow holds and every zeroing.
type seedWatch struct {
	held   []*sheet.Seed
	zeroed map[*sheet.Seed]int
}

func watchSeeds(t *testing.T) *seedWatch {
	t.Helper()
	w := &seedWatch{zeroed: map[*sheet.Seed]int{}}
	seedHooks.held = func(s *sheet.Seed) { w.held = append(w.held, s) }
	seedHooks.zeroed = func(s *sheet.Seed) { w.zeroed[s]++ }
	t.Cleanup(func() { seedHooks.held, seedHooks.zeroed = nil, nil })
	return w
}

func (w *seedWatch) requireAllZeroed(t *testing.T, wantHeld int) {
	t.Helper()
	if len(w.held) != wantHeld {
		t.Fatalf("flow held %d seeds, want %d", len(w.held), wantHeld)
	}
	for i, s := range w.held {
		if w.zeroed[s] == 0 {
			t.Fatalf("seed %d was never zeroed", i)
		}
		nonZero := false
		s.Use(func(b []byte) {
			for _, c := range b {
				if c != 0 {
					nonZero = true
				}
			}
		})
		if nonZero {
			t.Fatalf("seed %d still holds bytes", i)
		}
	}
}

func depsFor(o *owner, n NodeAPI) Deps {
	return Deps{In: bufio.NewReader(o), Out: o, Node: n, Rand: newDetRand(0x31), Clock: fixedClock}
}

const sheetFill = 0x11

func happyOwner(t *testing.T, n *fakeNode) *owner {
	t.Helper()
	return newOwner(wordsOf(t, sheetFill, testHousehold, 1), readback.Code8(n.page.CredPub))
}

func TestG2Recover_HappyPathUnregisteredDevice(t *testing.T) {
	w := watchSeeds(t)
	n := newFakeNode(t, sheetFill)
	if n.st.Devices["node-phone"] != nil {
		t.Fatal("fixture: the recovery device must start unregistered")
	}
	o := happyOwner(t, n)
	if err := RunTerminal(depsFor(o, n)); err != nil {
		t.Fatalf("RunTerminal: %v", err)
	}
	if len(n.reqs) != 1 || len(n.submitted) != 1 {
		t.Fatalf("ceremonies %d, submitted %d", len(n.reqs), len(n.submitted))
	}
	if n.st.Sheet.Generation != 2 {
		t.Fatalf("active generation %d after recovery", n.st.Sheet.Generation)
	}
	c := n.st.Credentials["cred-recovered-1"]
	if c == nil || c.Status != fold.CredActive || !c.SheetBound || !bytes.Equal(c.PubCOSE, n.page.CredPub) {
		t.Fatalf("recovered credential: %+v", c)
	}
	d := n.st.Devices["node-phone"]
	if d == nil || !d.Recovery || d.Principal != "owner-1" {
		t.Fatalf("recovery device: %+v", d)
	}
	if len(o.newWords) != 1 || len(o.newWords[0]) != 34 {
		t.Fatalf("new sheet shown %d times", len(o.newWords))
	}
	req := n.reqs[0]
	if len(req.RequestID) != 32 || req.Generation != 1 {
		t.Fatalf("ceremony request: %+v", req)
	}
	if !strings.Contains(o.outsideAlt(), n.issued[0]) {
		t.Fatal("the ceremony address was not printed")
	}
	w.requireAllZeroed(t, 2)
}

func TestG2Recover_EntryCarriesNextGenerationAndNewSheet(t *testing.T) {
	n := newFakeNode(t, sheetFill)
	o := happyOwner(t, n)
	if err := RunTerminal(depsFor(o, n)); err != nil {
		t.Fatalf("RunTerminal: %v", err)
	}
	e := n.submitted[0]
	old := keysOf(t, sheetFill, testHousehold, 1)
	if e.V != 1 || e.Kind != fold.KindSheetRecover || e.Household != testHousehold {
		t.Fatalf("envelope: v %d kind %q household %q", e.V, e.Kind, e.Household)
	}
	wantSigner := entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(old.SignPub)}
	if e.Signer != wantSigner || len(e.Signatures) != 1 || e.Signatures[0].Signer != wantSigner {
		t.Fatalf("signer %+v", e.Signer)
	}
	if err := entry.VerifyEd25519(e, e.Signatures[0], old.SignPub); err != nil {
		t.Fatalf("signature: %v", err)
	}
	var b fold.SheetRecoverBody
	dec := json.NewDecoder(bytes.NewReader(e.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		t.Fatal(err)
	}
	if b.Generation != 1 || b.NewSheet == nil || b.NewSheet.Generation != 2 {
		t.Fatalf("generations: body %d new %+v", b.Generation, b.NewSheet)
	}
	if b.PreviousRecoveryHash != n.genesis {
		t.Fatal("previous_recovery_hash is not the chain head")
	}
	if want := fmt.Sprintf("%016x", testNowMs); len(b.RecoveryNonce) != 32 || b.RecoveryNonce[:16] != want || strings.ToLower(b.RecoveryNonce) != b.RecoveryNonce {
		t.Fatalf("recovery nonce %q", b.RecoveryNonce)
	}
	if b.Credential.ID != "cred-recovered-1" || b.Credential.Alg != -7 || !bytes.Equal(b.Credential.PubCOSE, n.page.CredPub) {
		t.Fatalf("credential %+v", b.Credential)
	}
	if b.Device.Node != "node-phone" {
		t.Fatalf("device %+v", b.Device)
	}
	// The words shown are the new sheet: they decode to generation 2 of this
	// household and derive exactly the keys the entry names.
	p, err := sheet.Decode(o.newWords[0])
	if err != nil {
		t.Fatalf("shown words do not decode: %v", err)
	}
	defer p.Seed.Zero()
	if p.Generation != 2 || p.Fingerprint != sheet.HouseholdFingerprint(testHousehold) {
		t.Fatalf("new sheet generation %d", p.Generation)
	}
	nk, err := sheet.Derive(p.Seed, testHousehold, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(nk.SignPub, b.NewSheet.SignPub) || !bytes.Equal(nk.Recipient, b.NewSheet.AgeRecipient) {
		t.Fatal("the new sheet in the entry is not the sheet shown")
	}
	if bytes.Equal(nk.SignPub, old.SignPub) {
		t.Fatal("the new sheet reuses the old key")
	}
}

func TestG2Recover_SecondDeviceRegisteredFirstMismatchRefused(t *testing.T) {
	w := watchSeeds(t)
	n := newFakeNode(t, sheetFill)
	mine := pageReg(0x21, "cred-mine", "node-phone")
	// Someone else opened the link first: their credential is the one the node
	// holds. The owner types the code their own page shows.
	n.page = pageReg(0x66, "cred-other", "node-other")
	o := newOwner(wordsOf(t, sheetFill, testHousehold, 1), readback.Code8(mine.CredPub))
	before := n.st.Applied
	err := RunTerminal(depsFor(o, n))
	if !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("got %v, want ErrReadbackMismatch", err)
	}
	if len(n.submitted) != 0 || n.st.Applied != before || n.st.Sheet.Generation != 1 {
		t.Fatal("an entry was signed or appended after a mismatch")
	}
	if strings.Contains(o.out.String(), altEnter) {
		t.Fatal("a new sheet was shown after a mismatch")
	}
	w.requireAllZeroed(t, 1)
}

func TestG2Recover_WrongWordsRefusedBeforeCeremony(t *testing.T) {
	good := wordsOf(t, sheetFill, testHousehold, 1)
	other := wordsOf(t, 0x22, testHousehold, 1)
	swapped := append([]string{}, good...)
	for i := range swapped {
		if other[i] != good[i] {
			swapped[i] = other[i]
			break
		}
	}
	if _, err := sheet.Decode(swapped); !errors.Is(err, sheet.ErrChecksum) {
		t.Fatalf("fixture: swapped words should fail the checksum, got %v", err)
	}
	typo := append([]string{}, good...)
	typo[7] = "qqxyzzy"
	cases := map[string]struct {
		words []string
		want  error
	}{
		"checksum": {swapped, ErrBadWords},
		"unknown":  {typo, ErrBadWords},
		"short":    {good[:20], ErrWordsInput},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := watchSeeds(t)
			n := newFakeNode(t, sheetFill)
			o := newOwner(c.words, "")
			err := RunTerminal(depsFor(o, n))
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if len(n.reqs) != 0 || n.awaits != 0 || len(n.submitted) != 0 {
				t.Fatal("the ceremony opened for bad words")
			}
			if strings.Contains(err.Error(), "qqxyzzy") || strings.Contains(o.out.String(), "qqxyzzy") {
				t.Fatal("a typed word was repeated")
			}
			w.requireAllZeroed(t, 0)
		})
	}
}

func TestG2Recover_WrongGenerationRefusedBeforeCeremony(t *testing.T) {
	cases := map[string]struct {
		words []string
		want  error
	}{
		"newer generation": {wordsOf(t, sheetFill, testHousehold, 2), ErrWrongGeneration},
		"other sheet":      {wordsOf(t, 0x22, testHousehold, 1), ErrWrongGeneration},
		"other household":  {wordsOf(t, sheetFill, otherHousehold, 1), ErrWrongHousehold},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := watchSeeds(t)
			n := newFakeNode(t, sheetFill)
			o := newOwner(c.words, "")
			err := RunTerminal(depsFor(o, n))
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if len(n.reqs) != 0 || len(n.submitted) != 0 {
				t.Fatal("the ceremony opened for a sheet this node does not hold")
			}
			w.requireAllZeroed(t, 1)
		})
	}
}

func TestG2Recover_RevokedGenerationRefusedBeforeCeremony(t *testing.T) {
	n := newFakeNode(t, sheetFill)
	if err := RunTerminal(depsFor(happyOwner(t, n), n)); err != nil {
		t.Fatalf("first recovery: %v", err)
	}
	// The generation 1 sheet is now retired; using it again is refused.
	w := watchSeeds(t)
	o := newOwner(wordsOf(t, sheetFill, testHousehold, 1), readback.Code8(n.page.CredPub))
	err := RunTerminal(depsFor(o, n))
	if !errors.Is(err, ErrGenerationRevoked) {
		t.Fatalf("got %v, want ErrGenerationRevoked", err)
	}
	if len(n.reqs) != 1 || len(n.submitted) != 1 {
		t.Fatal("the ceremony opened for a revoked generation")
	}
	w.requireAllZeroed(t, 1)
}

func TestG2Recover_PendingNewSheetRefusedBeforeCeremony(t *testing.T) {
	w := watchSeeds(t)
	n := newFakeNode(t, sheetFill)
	n.pending = true
	err := RunTerminal(depsFor(happyOwner(t, n), n))
	if !errors.Is(err, ErrPendingNewSheet) || len(n.reqs) != 0 {
		t.Fatalf("got %v with %d ceremonies", err, len(n.reqs))
	}
	w.requireAllZeroed(t, 1)
}

func TestG2Recover_CeremonyTokenReuseRefused(t *testing.T) {
	n := newFakeNode(t, sheetFill)
	if err := RunTerminal(depsFor(happyOwner(t, n), n)); err != nil {
		t.Fatalf("RunTerminal: %v", err)
	}
	tok, rid := n.issued[0], n.reqs[0].RequestID
	if len(tok) != 64 {
		t.Fatalf("token is %d hex characters, want 64 (256 bits)", len(tok))
	}
	if err := n.tokens.Redeem(tok, rid); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("second presentation: %v", err)
	}
	if _, err := n.AwaitCredential(tok); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("second page: %v", err)
	}
}

func TestG2Recover_TokenStore(t *testing.T) {
	now := int64(1000)
	clock := func() int64 { return now }
	pol := genesis.DefaultPolicy()
	newStore := func(ttl int64) *TokenStore {
		p := pol
		p.SigningRequestTTLMs = ttl
		s, err := NewTokenStore(p, clock, newDetRand(0x71))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	t.Run("single use", func(t *testing.T) {
		now = 1000
		s := newStore(600000)
		tok, err := s.Issue("req-1")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Redeem(tok, "req-1"); err != nil {
			t.Fatal(err)
		}
		if err := s.Redeem(tok, "req-1"); !errors.Is(err, ErrTokenUsed) {
			t.Fatalf("reuse: %v", err)
		}
	})
	t.Run("bound to the request", func(t *testing.T) {
		now = 1000
		s := newStore(600000)
		tok, _ := s.Issue("req-1")
		if err := s.Redeem(tok, "req-2"); !errors.Is(err, ErrTokenRequest) {
			t.Fatalf("foreign request: %v", err)
		}
		if err := s.Redeem(tok, "req-1"); err == nil {
			t.Fatal("a token presented for another request stayed valid")
		}
		if _, err := s.Issue("req-1"); err == nil {
			t.Fatal("a second token was issued for the same request")
		}
	})
	t.Run("unknown", func(t *testing.T) {
		s := newStore(600000)
		if err := s.Redeem(strings.Repeat("ab", 32), "req-1"); !errors.Is(err, ErrTokenUnknown) {
			t.Fatalf("unknown: %v", err)
		}
	})
	t.Run("expiry removes power and never returns it", func(t *testing.T) {
		now = 1000
		s := newStore(600000)
		tok, _ := s.Issue("req-1")
		now = 1000 + 600000
		if err := s.Redeem(tok, "req-1"); !errors.Is(err, ErrTokenExpired) {
			t.Fatalf("at the limit: %v", err)
		}
		now = 1000
		if err := s.Redeem(tok, "req-1"); err == nil {
			t.Fatal("an expired token became valid again when the clock went back")
		}
	})
	t.Run("a later clock reading is never forgotten", func(t *testing.T) {
		now = 1000
		s := newStore(600000)
		tok, _ := s.Issue("req-1")
		other, _ := s.Issue("req-2")
		now = 1000 + 600000
		_ = s.Redeem(other, "req-2")
		now = 2000
		if err := s.Redeem(tok, "req-1"); !errors.Is(err, ErrTokenExpired) {
			t.Fatalf("after the clock went back: %v", err)
		}
	})
	t.Run("zero ttl has no time limit", func(t *testing.T) {
		now = 1000
		s := newStore(0)
		tok, _ := s.Issue("req-1")
		now = 1 << 50
		if err := s.Redeem(tok, "req-1"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("token is 256 bits and lives only in the fragment", func(t *testing.T) {
		s := newStore(600000)
		tok, _ := s.Issue("req-1")
		raw, err := hex.DecodeString(tok)
		if err != nil || len(raw) != 32 {
			t.Fatalf("token %d bytes", len(raw))
		}
		u, err := CeremonyURL(testBaseURL, tok)
		if err != nil {
			t.Fatal(err)
		}
		pu, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(pu.Path, tok) || strings.Contains(pu.RawQuery, tok) || !strings.Contains(pu.Fragment, tok) {
			t.Fatalf("token placement in %q", u)
		}
		got, err := TokenFromURL(u)
		if err != nil || got != tok {
			t.Fatalf("TokenFromURL: %v", err)
		}
		if _, err := CeremonyURL("http://sign.example.test/x", tok); err == nil {
			t.Fatal("a plain http address was accepted")
		}
		if _, err := CeremonyURL(testBaseURL+"#x", tok); err == nil {
			t.Fatal("a base with a fragment was accepted")
		}
	})
}

func TestG2Recover_CeremonyAddressMustKeepTokenInFragment(t *testing.T) {
	w := watchSeeds(t)
	n := newFakeNode(t, sheetFill)
	n.urlFn = func(tok string) string { return testBaseURL + "?t=" + tok }
	err := RunTerminal(depsFor(happyOwner(t, n), n))
	if !errors.Is(err, ErrCeremony) || n.awaits != 0 {
		t.Fatalf("got %v with %d awaits", err, n.awaits)
	}
	if strings.Contains(err.Error(), n.issued[0]) {
		t.Fatal("the token is in the error")
	}
	w.requireAllZeroed(t, 1)
}

func TestG2Recover_RefusesWhenNotATerminal(t *testing.T) {
	for name, set := range map[string]func(o *owner){
		"not a terminal": func(o *owner) { o.terminal = false },
		"unlisted type":  func(o *owner) { o.typ = "dumb" },
	} {
		t.Run(name, func(t *testing.T) {
			n := newFakeNode(t, sheetFill)
			o := happyOwner(t, n)
			set(o)
			err := RunTerminal(depsFor(o, n))
			if err == nil {
				t.Fatal("ran without a safe terminal")
			}
			if o.out.Len() != 0 || o.reads != 0 || n.actives != 0 || len(n.reqs) != 0 {
				t.Fatalf("something happened before the refusal: out %d reads %d", o.out.Len(), o.reads)
			}
		})
	}
	n := newFakeNode(t, sheetFill)
	o := happyOwner(t, n)
	o.terminal = false
	if err := RunTerminal(depsFor(o, n)); !errors.Is(err, ErrNotTerminal) || !errors.Is(err, term.ErrNotTerminal) {
		t.Fatalf("got %v, want ErrNotTerminal", err)
	}
}

func TestG2Recover_EchoOffWhileWordsAreTyped(t *testing.T) {
	for name, words := range map[string][]string{
		"success": wordsOf(t, sheetFill, testHousehold, 1),
		"failure": wordsOf(t, 0x22, testHousehold, 1),
	} {
		t.Run(name, func(t *testing.T) {
			n := newFakeNode(t, sheetFill)
			o := newOwner(words, readback.Code8(n.page.CredPub))
			_ = RunTerminal(depsFor(o, n))
			if len(o.echoAtWords) != 1 || o.echoAtWords[0] {
				t.Fatalf("echo while the words were typed: %v", o.echoAtWords)
			}
			if !o.echoOn {
				t.Fatal("echo was not restored")
			}
		})
	}
}

func TestG2Recover_MissingDependencies(t *testing.T) {
	n := newFakeNode(t, sheetFill)
	o := happyOwner(t, n)
	full := depsFor(o, n)
	for name, strip := range map[string]func(d *Deps){
		"in":    func(d *Deps) { d.In = nil },
		"out":   func(d *Deps) { d.Out = nil },
		"node":  func(d *Deps) { d.Node = nil },
		"rand":  func(d *Deps) { d.Rand = nil },
		"clock": func(d *Deps) { d.Clock = nil },
	} {
		d := full
		strip(&d)
		if err := RunTerminal(d); !errors.Is(err, ErrMissingDep) {
			t.Fatalf("%s: got %v", name, err)
		}
	}
	if o.out.Len() != 0 || o.reads != 0 {
		t.Fatal("a refused run touched the terminal")
	}
}

func TestG2Recover_NewSheetReadBackRetried(t *testing.T) {
	n := newFakeNode(t, sheetFill)
	o := happyOwner(t, n)
	o.wrongReadbacks = 1
	if err := RunTerminal(depsFor(o, n)); err != nil {
		t.Fatalf("RunTerminal: %v", err)
	}
	if len(o.newWords) != 2 {
		t.Fatalf("new sheet shown %d times, want 2", len(o.newWords))
	}
	if strings.Join(o.newWords[0], " ") != strings.Join(o.newWords[1], " ") {
		t.Fatal("the sheet shown again is not the same sheet")
	}
}

// failureCase drives one exit path of the flow.
type failureCase struct {
	name     string
	set      func(t *testing.T, o *owner, n *fakeNode)
	want     error
	seeds    int
	appended bool
}

var errNodeDown = errors.New("node down")

func exitPaths() []failureCase {
	return []failureCase{
		{name: "success", set: func(*testing.T, *owner, *fakeNode) {}, seeds: 2, appended: true},
		{name: "checksum", set: func(t *testing.T, o *owner, _ *fakeNode) {
			o.words = append([]string{}, o.words...)
			o.words[0], o.words[1] = o.words[1], o.words[0]
		}, want: ErrBadWords},
		{name: "other household", set: func(t *testing.T, o *owner, _ *fakeNode) {
			o.words = wordsOf(t, sheetFill, otherHousehold, 1)
		}, want: ErrWrongHousehold, seeds: 1},
		{name: "wrong generation", set: func(t *testing.T, o *owner, _ *fakeNode) {
			o.words = wordsOf(t, sheetFill, testHousehold, 3)
		}, want: ErrWrongGeneration, seeds: 1},
		{name: "revoked generation", set: func(t *testing.T, _ *owner, n *fakeNode) {
			n.mutate = func(_ int, a *Active) { a.Generation = 2; a.SignPub = keysOf(t, 0x33, testHousehold, 2).SignPub }
		}, want: ErrGenerationRevoked, seeds: 1},
		{name: "pending", set: func(_ *testing.T, _ *owner, n *fakeNode) { n.pending = true }, want: ErrPendingNewSheet, seeds: 1},
		{name: "open fails", set: func(_ *testing.T, _ *owner, n *fakeNode) { n.openErr = errNodeDown }, want: ErrCeremony, seeds: 1},
		{name: "await fails", set: func(_ *testing.T, _ *owner, n *fakeNode) { n.awaitErr = errNodeDown }, want: ErrNoCredential, seeds: 1},
		{name: "empty credential", set: func(_ *testing.T, o *owner, n *fakeNode) {
			n.page = Registration{}
			o.code = readback.Code8(nil)
		}, want: ErrNoCredential, seeds: 1},
		{name: "mismatch", set: func(_ *testing.T, o *owner, _ *fakeNode) { o.code = "AAAAAAAA" }, want: ErrReadbackMismatch, seeds: 1},
		{name: "sheet moved during the ceremony", set: func(t *testing.T, _ *owner, n *fakeNode) {
			n.mutate = func(call int, a *Active) {
				if call > 1 {
					a.Generation = 2
					a.SignPub = keysOf(t, 0x33, testHousehold, 2).SignPub
				}
			}
		}, want: ErrWrongGeneration, seeds: 1},
		{name: "submit fails", set: func(_ *testing.T, _ *owner, n *fakeNode) { n.submitErr = errNodeDown }, want: ErrSubmit, seeds: 2},
		{name: "show fails", set: func(_ *testing.T, o *owner, _ *fakeNode) { o.failEnter = true }, want: ErrNewSheetNotConfirmed, seeds: 2, appended: true},
		{name: "read-back keeps failing", set: func(_ *testing.T, o *owner, _ *fakeNode) { o.wrongReadbacks = 1000 }, want: ErrNewSheetNotConfirmed, seeds: 2, appended: true},
	}
}

func TestG2Recover_SeedsZeroedOnEveryExitPath(t *testing.T) {
	for _, c := range exitPaths() {
		t.Run(c.name, func(t *testing.T) {
			w := watchSeeds(t)
			n := newFakeNode(t, sheetFill)
			o := happyOwner(t, n)
			c.set(t, o, n)
			err := RunTerminal(depsFor(o, n))
			if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if appended := n.st.Sheet.Generation == 2 && len(n.submitted) == 1 && n.submitErr == nil; appended != c.appended {
				t.Fatalf("appended %v, want %v", appended, c.appended)
			}
			w.requireAllZeroed(t, c.seeds)
		})
	}
}

func TestG2Recover_NoWordTextInErrorsOrOutput(t *testing.T) {
	wordRe := regexp.MustCompile(`[A-Za-z]+`)
	for _, c := range exitPaths() {
		t.Run(c.name, func(t *testing.T) {
			n := newFakeNode(t, sheetFill)
			o := happyOwner(t, n)
			c.set(t, o, n)
			typed := map[string]bool{}
			for _, w := range o.words {
				typed[strings.ToLower(w)] = true
			}
			err := RunTerminal(depsFor(o, n))
			texts := map[string]string{"output outside the sheet screen": o.outsideAlt()}
			if err != nil {
				texts["error"] = err.Error()
			}
			for where, s := range texts {
				for _, tok := range wordRe.FindAllString(s, -1) {
					if typed[strings.ToLower(tok)] {
						t.Fatalf("%s repeats a typed sheet word", where)
					}
				}
			}
			// The old words never reach the sheet screen either.
			for _, shown := range o.newWords {
				if strings.Join(shown, " ") == strings.Join(o.words, " ") {
					t.Fatal("the old sheet was shown")
				}
			}
		})
	}
}

// G2-54b, terminal path: the id comes from the registration the node recorded for the page's connection. The
// terminal relays it into the entry as it is; it neither invents nor edits one.
func TestG2Recover_TerminalBindsTheRegisteredDevicesTailnetId(t *testing.T) {
	n := newFakeNode(t, sheetFill)
	n.page.Device.TailnetID = "node-phone"
	o := happyOwner(t, n)
	if err := RunTerminal(depsFor(o, n)); err != nil {
		t.Fatalf("RunTerminal: %v", err)
	}
	var b fold.SheetRecoverBody
	if err := json.Unmarshal(n.submitted[0].Body, &b); err != nil {
		t.Fatal(err)
	}
	if b.Device.TailnetID != "node-phone" {
		t.Fatalf("device %+v", b.Device)
	}
	if d, ok := n.st.DeviceByTailnet("node-phone"); !ok || d.ID != "node-phone" {
		t.Fatalf("the recovered device must resolve by its tailnet id: %+v %v", d, ok)
	}
}

func TestG2Recover_TerminalLeavesAnAbsentIdUnbound(t *testing.T) {
	n := newFakeNode(t, sheetFill)
	o := happyOwner(t, n)
	if err := RunTerminal(depsFor(o, n)); err != nil {
		t.Fatalf("RunTerminal: %v", err)
	}
	var b fold.SheetRecoverBody
	if err := json.Unmarshal(n.submitted[0].Body, &b); err != nil {
		t.Fatal(err)
	}
	if b.Device.TailnetID != "" {
		t.Fatalf("the terminal must not make an id up: %+v", b.Device)
	}
	if d := n.st.Devices["node-phone"]; d == nil || d.TailnetID != "" {
		t.Fatalf("unbound device expected: %+v", d)
	}
}

func TestG2Recover_TerminalRefusesAMalformedIdBeforeUsingTheSheet(t *testing.T) {
	n := newFakeNode(t, sheetFill)
	n.page.Device.TailnetID = "not valid"
	o := happyOwner(t, n)
	if err := RunTerminal(depsFor(o, n)); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("want ErrNoCredential, got %v", err)
	}
	if len(n.submitted) != 0 {
		t.Fatal("an entry the fold would refuse was submitted")
	}
}
