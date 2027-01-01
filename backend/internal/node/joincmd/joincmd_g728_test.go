package joincmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// g728Hash hashes an entry or fails the test.
func g728Hash(t *testing.T, e entry.Entry) string {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatalf("entry.Hash: %v", err)
	}
	return h
}

// g728Genesis builds a synthetic genesis entry with the given household body.
func g728Genesis(t *testing.T, household, owner string, quorum []string, multi bool) entry.Entry {
	t.Helper()
	body, err := json.Marshal(GenesisBody{Household: household, Owner: owner, Quorum: quorum, Multi: multi})
	if err != nil {
		t.Fatalf("marshal genesis body: %v", err)
	}
	return entry.Entry{
		V:          1,
		Kind:       "household.genesis",
		Household:  household,
		Signer:     entry.Signer{Kind: entry.SignerNode, ID: "node-a"},
		SignerSeq:  1,
		Parents:    []string{},
		Body:       body,
		Signatures: []entry.Signature{},
	}
}

// g728Want turns a hex genesis hash into the [32]byte ParseGenesis accepts.
func g728Want(t *testing.T, hexHash string) [32]byte {
	t.Helper()
	var want [32]byte
	if _, err := hex.Decode(want[:], []byte(hexHash)); err != nil {
		t.Fatalf("decode genesis hash: %v", err)
	}
	return want
}

// g728Peer is an in-process fake peer.
type g728Peer struct {
	heads    []string
	headsErr error
	entries  map[string]entry.Entry
	entryErr error
}

func (p *g728Peer) Heads(_ context.Context) ([]string, error) {
	return p.heads, p.headsErr
}

func (p *g728Peer) Entry(_ context.Context, hash string) (entry.Entry, error) {
	if p.entryErr != nil {
		return entry.Entry{}, p.entryErr
	}
	e, ok := p.entries[hash]
	if !ok {
		return entry.Entry{}, errors.New("peer: no such entry")
	}
	return e, nil
}

// g728Node is an in-process fake embedded signing node. identity is what
// Identity() reports (an existing node); upID is what Up() returns when the
// node has to be brought up from scratch.
type g728Node struct {
	identity     []byte
	upID         []byte
	upErr        error
	startErr     error
	upCalls      int
	startCalls   int
	closeCalls   int
	promptCalled bool
	promptedKey  string
}

func (n *g728Node) Identity() ([]byte, bool) {
	return n.identity, len(n.identity) > 0
}

func (n *g728Node) Up(promptAuthKey func() (string, error)) ([]byte, error) {
	n.upCalls++
	if promptAuthKey != nil {
		n.promptCalled = true
		key, err := promptAuthKey()
		if err != nil {
			return nil, err
		}
		n.promptedKey = key
	}
	if n.upErr != nil {
		return nil, n.upErr
	}
	if n.upID != nil {
		return n.upID, nil
	}
	return n.identity, nil
}

func (n *g728Node) Start(_ context.Context) error {
	n.startCalls++
	return n.startErr
}

func (n *g728Node) Close() error {
	n.closeCalls++
	return nil
}

// g728Enrol is an in-process fake enroller.
type g728Enrol struct {
	ticket EnrolTicket
	err    error
	calls  int
	req    EnrolRequest
}

func (e *g728Enrol) OpenEnrolment(_ context.Context, req EnrolRequest) (EnrolTicket, error) {
	e.calls++
	e.req = req
	if e.err != nil {
		return EnrolTicket{}, e.err
	}
	t := e.ticket
	if t.EntryHash == "" {
		t.EntryHash = req.EntryHash
	}
	return t, nil
}

// g728Verifier is an in-process fake assertion verifier.
type g728Verifier struct {
	err   error
	calls int
}

func (v *g728Verifier) VerifyEntrySignature(_ entry.Entry, _ string, _ entry.Signature) error {
	v.calls++
	return v.err
}

func TestG728_ParseGenesis(t *testing.T) {
	var raw [32]byte
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	text := GenesisText(raw)
	if len(text) != 52 {
		t.Fatalf("GenesisText length = %d, want 52", len(text))
	}
	good := []struct {
		name string
		in   string
	}{
		{"bare", text},
		{"lower case", strings.ToLower(text)},
		{"padded", text + "===="},
		{"qr payload", QRPrefix + text},
		{"qr payload lower padded", QRPrefix + " " + strings.ToLower(text) + "===="},
		{"inner spaces", text[:10] + " " + text[10:]},
		{"surrounding space", "  " + text + "  "},
	}
	for _, c := range good {
		got, err := ParseGenesis(c.in)
		if err != nil {
			t.Errorf("ParseGenesis(%q): %v", c.name, err)
			continue
		}
		if got != raw {
			t.Errorf("ParseGenesis(%q) = %x, want %x", c.name, got, raw)
		}
	}
	bad := []string{
		"",
		"   ",
		QRPrefix,
		QRPrefix + "   ",
		"not!base32",
		text[:51],
		strings.Repeat("A", 64),
	}
	for _, in := range bad {
		got, err := ParseGenesis(in)
		if !errors.Is(err, ErrBadGenesis) {
			t.Errorf("ParseGenesis(%q) error = %v, want ErrBadGenesis", in, err)
		}
		if got != ([32]byte{}) {
			t.Errorf("ParseGenesis(%q) returned non-zero bytes on error", in)
		}
	}
}

func TestG728_GenesisTextRoundTrip(t *testing.T) {
	var raw [32]byte
	for i := range raw {
		raw[i] = byte(255 - i)
	}
	got, err := ParseGenesis(GenesisText(raw))
	if err != nil {
		t.Fatalf("ParseGenesis(GenesisText): %v", err)
	}
	if got != raw {
		t.Fatalf("round trip = %x, want %x", got, raw)
	}
}

func TestG728_Fetch(t *testing.T) {
	ctx := context.Background()
	if _, err := Fetch(ctx, nil); !errors.Is(err, ErrPeer) {
		t.Fatalf("Fetch(nil peer) = %v, want ErrPeer", err)
	}

	gen := g728Genesis(t, "household-example", "owner-1", []string{"node-a"}, false)
	gh := g728Hash(t, gen)
	child := entry.Entry{
		V:          1,
		Kind:       KindNodeEnrol,
		Household:  "household-example",
		Signer:     entry.Signer{Kind: entry.SignerNode, ID: "node-b"},
		SignerSeq:  1,
		Parents:    []string{gh},
		Body:       []byte(`{}`),
		Signatures: []entry.Signature{},
	}
	ch := g728Hash(t, child)

	t.Run("walks parents from the head", func(t *testing.T) {
		p := &g728Peer{heads: []string{ch}, entries: map[string]entry.Entry{gh: gen, ch: child}}
		got, err := Fetch(ctx, p)
		if err != nil {
			t.Fatalf("Fetch: %v", err)
		}
		if len(got) != 2 {
			t.Fatalf("Fetch returned %d entries, want 2", len(got))
		}
		if g728Hash(t, got[0]) != gh || g728Hash(t, got[1]) != ch {
			t.Fatalf("Fetch order wrong: %s then %s", g728Hash(t, got[0]), g728Hash(t, got[1]))
		}
	})

	t.Run("heads error", func(t *testing.T) {
		p := &g728Peer{headsErr: errors.New("peer down")}
		_, err := Fetch(ctx, p)
		if !errors.Is(err, ErrPeer) {
			t.Fatalf("Fetch = %v, want ErrPeer", err)
		}
	})

	t.Run("no heads", func(t *testing.T) {
		p := &g728Peer{}
		_, err := Fetch(ctx, p)
		if !errors.Is(err, ErrNoGenesis) {
			t.Fatalf("Fetch = %v, want ErrNoGenesis", err)
		}
	})

	t.Run("entry error", func(t *testing.T) {
		p := &g728Peer{heads: []string{gh}, entryErr: errors.New("peer gone")}
		_, err := Fetch(ctx, p)
		if !errors.Is(err, ErrPeer) {
			t.Fatalf("Fetch = %v, want ErrPeer", err)
		}
	})

	t.Run("hash mismatch", func(t *testing.T) {
		p := &g728Peer{heads: []string{gh}, entries: map[string]entry.Entry{gh: child}}
		_, err := Fetch(ctx, p)
		if !errors.Is(err, ErrLogBroken) {
			t.Fatalf("Fetch = %v, want ErrLogBroken", err)
		}
	})
}

func TestG728_HouseholdOf(t *testing.T) {
	if _, err := HouseholdOf(nil); !errors.Is(err, ErrNoGenesis) {
		t.Fatalf("HouseholdOf(nil) = %v, want ErrNoGenesis", err)
	}

	gen := g728Genesis(t, "household-example", "owner-1", []string{"node-a", "node-c"}, true)
	hh, err := HouseholdOf([]entry.Entry{gen})
	if err != nil {
		t.Fatalf("HouseholdOf: %v", err)
	}
	if hh.ID != "household-example" || hh.Owner != "owner-1" || !hh.Multi || hh.Entries != 1 {
		t.Fatalf("HouseholdOf = %+v", hh)
	}
	if len(hh.Quorum) != 2 || hh.Quorum[0] != "node-a" || hh.Quorum[1] != "node-c" {
		t.Fatalf("quorum = %v", hh.Quorum)
	}
	if hh.Genesis != g728Hash(t, gen) {
		t.Fatalf("genesis = %s", hh.Genesis)
	}
	if hh.Solo() {
		t.Fatalf("multi-user household reported solo")
	}

	t.Run("bad body", func(t *testing.T) {
		// A body that is valid JSON (so entry.Hash accepts it) but does not
		// unmarshal into GenesisBody must be refused as a broken log.
		bad := gen
		bad.Body = []byte(`{"household": 5}`)
		if _, err := HouseholdOf([]entry.Entry{bad}); !errors.Is(err, ErrLogBroken) {
			t.Fatalf("HouseholdOf = %v, want ErrLogBroken", err)
		}
	})

	t.Run("node keys from signatures", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		signed := g728Genesis(t, "household-example", "owner-1", nil, false)
		id := hex.EncodeToString(pub)
		signed.Signer.ID = id
		if err := entry.SignEd25519(&signed, entry.Signer{Kind: entry.SignerNode, ID: id}, priv); err != nil {
			t.Fatalf("sign: %v", err)
		}
		hh, err := HouseholdOf([]entry.Entry{signed})
		if err != nil {
			t.Fatalf("HouseholdOf: %v", err)
		}
		key, ok := hh.NodeKeys[id]
		if !ok {
			t.Fatalf("node key %s not collected: %v", id, hh.NodeKeys)
		}
		if !bytes.Equal(key, pub) {
			t.Fatalf("node key mismatch")
		}
		if !hh.Solo() {
			t.Fatalf("single-node household not reported solo")
		}
	})
}

func TestG728_VerifyGenesis(t *testing.T) {
	gen := g728Genesis(t, "household-example", "owner-1", nil, false)
	gh := g728Hash(t, gen)
	want := g728Want(t, gh)

	if err := VerifyGenesis(nil, want); !errors.Is(err, ErrNoGenesis) {
		t.Fatalf("VerifyGenesis(nil) = %v, want ErrNoGenesis", err)
	}

	withParents := gen
	withParents.Parents = []string{"aabb"}
	if err := VerifyGenesis([]entry.Entry{withParents}, want); !errors.Is(err, ErrNoGenesis) {
		t.Fatalf("VerifyGenesis(genesis with parents) = %v, want ErrNoGenesis", err)
	}

	var other [32]byte
	other[0] = 0xff
	if err := VerifyGenesis([]entry.Entry{gen}, other); !errors.Is(err, ErrWrongGenesis) {
		t.Fatalf("VerifyGenesis(wrong want) = %v, want ErrWrongGenesis", err)
	}

	if err := VerifyGenesis([]entry.Entry{gen, gen}, want); !errors.Is(err, ErrLogBroken) {
		t.Fatalf("VerifyGenesis(duplicate) = %v, want ErrLogBroken", err)
	}

	missingParent := entry.Entry{
		V: 1, Kind: KindNodeEnrol, Household: "household-example",
		Signer: entry.Signer{Kind: entry.SignerNode, ID: "node-c"}, SignerSeq: 1,
		Parents: []string{"deadbeef"}, Body: []byte(`{}`), Signatures: []entry.Signature{},
	}
	if err := VerifyGenesis([]entry.Entry{gen, missingParent}, want); !errors.Is(err, ErrLogBroken) {
		t.Fatalf("VerifyGenesis(missing parent) = %v, want ErrLogBroken", err)
	}

	brokenSeq := entry.Entry{
		V: 1, Kind: KindNodeEnrol, Household: "household-example",
		Signer: entry.Signer{Kind: entry.SignerNode, ID: "node-a"}, SignerSeq: 3,
		PrevSignerHash: gh, Parents: []string{gh}, Body: []byte(`{}`), Signatures: []entry.Signature{},
	}
	if err := VerifyGenesis([]entry.Entry{gen, brokenSeq}, want); !errors.Is(err, ErrLogBroken) {
		t.Fatalf("VerifyGenesis(broken seq) = %v, want ErrLogBroken", err)
	}

	notFirst := entry.Entry{
		V: 1, Kind: KindNodeEnrol, Household: "household-example",
		Signer: entry.Signer{Kind: entry.SignerNode, ID: "node-d"}, SignerSeq: 1,
		PrevSignerHash: "aabb", Parents: []string{}, Body: []byte(`{}`), Signatures: []entry.Signature{},
	}
	if err := VerifyGenesis([]entry.Entry{gen, notFirst}, want); !errors.Is(err, ErrLogBroken) {
		t.Fatalf("VerifyGenesis(chain not starting) = %v, want ErrLogBroken", err)
	}

	goodChild := entry.Entry{
		V: 1, Kind: KindNodeEnrol, Household: "household-example",
		Signer: entry.Signer{Kind: entry.SignerNode, ID: "node-a"}, SignerSeq: 2,
		PrevSignerHash: gh, Parents: []string{gh}, Body: []byte(`{}`), Signatures: []entry.Signature{},
	}
	if err := VerifyGenesis([]entry.Entry{gen, goodChild}, want); err != nil {
		t.Fatalf("VerifyGenesis(valid chain) = %v", err)
	}
}

func TestG728_VerifySignatures(t *testing.T) {
	gen := g728Genesis(t, "household-example", "owner-1", nil, false)

	if err := VerifySignatures([]entry.Entry{gen}, nil, nil); err != nil {
		t.Fatalf("VerifySignatures(no signatures) = %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signed := gen
	id := hex.EncodeToString(pub)
	signed.Signer.ID = id
	if err := entry.SignEd25519(&signed, entry.Signer{Kind: entry.SignerNode, ID: id}, priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	keys := map[string]ed25519.PublicKey{id: pub}
	if err := VerifySignatures([]entry.Entry{signed}, nil, keys); err != nil {
		t.Fatalf("VerifySignatures(valid) = %v", err)
	}

	if err := VerifySignatures([]entry.Entry{signed}, nil, map[string]ed25519.PublicKey{}); !errors.Is(err, ErrLogBroken) {
		t.Fatalf("VerifySignatures(missing key) = %v, want ErrLogBroken", err)
	}

	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if err := VerifySignatures([]entry.Entry{signed}, nil, map[string]ed25519.PublicKey{id: otherPub}); !errors.Is(err, ErrLogBroken) {
		t.Fatalf("VerifySignatures(wrong key) = %v, want ErrLogBroken", err)
	}

	// A non-Ed25519 signature goes to the household verifier.
	other := signed
	other.Signatures = append([]entry.Signature(nil), signed.Signatures...)
	other.Signatures[0].Alg = "test-alg"
	if err := VerifySignatures([]entry.Entry{other}, nil, keys); err != nil {
		t.Fatalf("VerifySignatures(nil verifier skips) = %v", err)
	}
	ok := &g728Verifier{}
	if err := VerifySignatures([]entry.Entry{other}, ok, keys); err != nil {
		t.Fatalf("VerifySignatures(ok verifier) = %v", err)
	}
	if ok.calls != 1 {
		t.Fatalf("verifier calls = %d, want 1", ok.calls)
	}
	bad := &g728Verifier{err: errors.New("bad")}
	if err := VerifySignatures([]entry.Entry{other}, bad, keys); !errors.Is(err, ErrLogBroken) {
		t.Fatalf("VerifySignatures(failing verifier) = %v, want ErrLogBroken", err)
	}
}

func TestG728_EnrolEntry(t *testing.T) {
	if _, err := EnrolEntry(EnrolEntryOptions{Household: "household-example"}); err == nil {
		t.Fatalf("EnrolEntry without a node succeeded")
	}
	if _, err := EnrolEntry(EnrolEntryOptions{Node: "node-b"}); err == nil {
		t.Fatalf("EnrolEntry without a household succeeded")
	}

	e, err := EnrolEntry(EnrolEntryOptions{
		Household: "household-example",
		Node:      "node-b",
		Tier:      "trusted",
		Parents:   []string{"aabb"},
		Owner:     "owner-1",
	})
	if err != nil {
		t.Fatalf("EnrolEntry: %v", err)
	}
	if e.Kind != KindNodeEnrol || e.Household != "household-example" {
		t.Fatalf("entry = %+v", e)
	}
	if e.Signer.Kind != entry.SignerNode || e.Signer.ID != "node-b" || e.SignerSeq != 1 {
		t.Fatalf("signer = %+v", e.Signer)
	}
	if len(e.Parents) != 1 || e.Parents[0] != "aabb" {
		t.Fatalf("parents = %v", e.Parents)
	}
	if e.Admission == nil || e.Admission.Node != "node-b" {
		t.Fatalf("admission = %+v", e.Admission)
	}
	if len(e.Signatures) != 0 {
		t.Fatalf("entry must be unsigned, got %d signatures", len(e.Signatures))
	}
	var body EnrolEntryBody
	if err := json.Unmarshal(e.Body, &body); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	if body.Node != "node-b" || body.Tier != "trusted" || body.EnrolledBy != "owner-1" || body.Genesis != "aabb" {
		t.Fatalf("body = %+v", body)
	}

	minor, err := EnrolEntry(EnrolEntryOptions{Household: "household-example", Node: "node-b", MinorUsed: true})
	if err != nil {
		t.Fatalf("EnrolEntry(minor): %v", err)
	}
	if minor.Parents == nil || len(minor.Parents) != 0 {
		t.Fatalf("parents = %v, want empty non-nil", minor.Parents)
	}
	var minorBody EnrolEntryBody
	if err := json.Unmarshal(minor.Body, &minorBody); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	if !minorBody.MinorUsed || minorBody.Tier != "" || minorBody.Genesis != "" {
		t.Fatalf("minor body = %+v", minorBody)
	}
}

func TestG728_Run(t *testing.T) {
	gen := g728Genesis(t, "household-example", "owner-1", []string{"node-a", "node-c"}, false)
	gh := g728Hash(t, gen)
	want := g728Want(t, gh)
	identity := []byte{0xaa, 0xbb}

	newDeps := func() (Deps, *g728Peer, *g728Node, *g728Enrol) {
		p := &g728Peer{heads: []string{gh}, entries: map[string]entry.Entry{gh: gen}}
		n := &g728Node{identity: identity}
		e := &g728Enrol{ticket: EnrolTicket{Pending: true, Popup: true, SigningURL: "https://sign.example/enrol"}}
		d := Deps{
			Options: Options{
				Genesis:       GenesisText(want),
				Peer:          "node-a.example",
				Node:          "node-b",
				Tier:          "trusted",
				SigningHost:   "sign.example",
				SigningScheme: "https",
			},
			Context: context.Background(),
			Peer:    p,
			Node:    n,
			Enrol:   e,
			Stdout:  &bytes.Buffer{},
			Stderr:  &bytes.Buffer{},
		}
		return d, p, n, e
	}

	t.Run("happy path", func(t *testing.T) {
		d, _, n, e := newDeps()
		d.Context = nil // Run must default to a background context.
		res, err := Run(d)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if res.Genesis != want || res.GenesisText != GenesisText(want) {
			t.Fatalf("genesis = %x / %s", res.Genesis, res.GenesisText)
		}
		if res.Household != "household-example" || res.Owner != "owner-1" || res.Entries != 1 {
			t.Fatalf("res = %+v", res)
		}
		if res.Node != "aabb" {
			t.Fatalf("node = %s", res.Node)
		}
		if res.AuthKeyUsed {
			t.Fatalf("resumed node must not use an auth key")
		}
		if !res.Pending || !res.Popup || res.SigningURL != "https://sign.example/enrol" {
			t.Fatalf("ticket fields = %+v", res)
		}
		if res.QuorumWarning != "" {
			t.Fatalf("unexpected quorum warning %q", res.QuorumWarning)
		}
		if n.upCalls != 0 || n.startCalls != 1 {
			t.Fatalf("node calls: up=%d start=%d", n.upCalls, n.startCalls)
		}
		if e.calls != 1 {
			t.Fatalf("enrol calls = %d", e.calls)
		}
		if e.req.Genesis != gh || e.req.Household != "household-example" || e.req.Node != "aabb" ||
			e.req.Tier != "trusted" || e.req.Solo || e.req.EntryHash == "" ||
			len(e.req.Parents) != 1 || e.req.Parents[0] != gh {
			t.Fatalf("enrol request = %+v", e.req)
		}
		if !strings.Contains(d.Stdout.(*bytes.Buffer).String(), "joined aabb") {
			t.Fatalf("stdout = %q", d.Stdout.(*bytes.Buffer).String())
		}
	})

	t.Run("bad genesis", func(t *testing.T) {
		d, _, _, e := newDeps()
		d.Options.Genesis = ""
		if _, err := Run(d); !errors.Is(err, ErrBadGenesis) {
			t.Fatalf("Run = %v, want ErrBadGenesis", err)
		}
		if e.calls != 0 {
			t.Fatalf("enrol must not be opened")
		}
	})

	t.Run("peer unreachable", func(t *testing.T) {
		d, _, _, _ := newDeps()
		d.Peer = &g728Peer{headsErr: errors.New("peer down")}
		if _, err := Run(d); !errors.Is(err, ErrPeer) {
			t.Fatalf("Run = %v, want ErrPeer", err)
		}
	})

	t.Run("peer log empty", func(t *testing.T) {
		d, _, _, _ := newDeps()
		d.Peer = &g728Peer{}
		if _, err := Run(d); !errors.Is(err, ErrNoGenesis) {
			t.Fatalf("Run = %v, want ErrNoGenesis", err)
		}
	})

	t.Run("wrong genesis", func(t *testing.T) {
		d, _, _, _ := newDeps()
		other := g728Genesis(t, "other-household", "owner-2", nil, false)
		d.Options.Genesis = GenesisText(g728Want(t, g728Hash(t, other)))
		if _, err := Run(d); !errors.Is(err, ErrWrongGenesis) {
			t.Fatalf("Run = %v, want ErrWrongGenesis", err)
		}
	})

	t.Run("no owner", func(t *testing.T) {
		d, _, _, e := newDeps()
		ownerless := g728Genesis(t, "household-example", "", nil, false)
		d.Peer = &g728Peer{heads: []string{g728Hash(t, ownerless)}, entries: map[string]entry.Entry{g728Hash(t, ownerless): ownerless}}
		d.Options.Genesis = GenesisText(g728Want(t, g728Hash(t, ownerless)))
		if _, err := Run(d); !errors.Is(err, ErrNoOwner) {
			t.Fatalf("Run = %v, want ErrNoOwner", err)
		}
		if e.calls != 0 {
			t.Fatalf("enrol must not be opened without an owner")
		}
	})

	t.Run("no node", func(t *testing.T) {
		d, _, _, _ := newDeps()
		d.Node = nil
		if _, err := Run(d); !errors.Is(err, ErrEnrolment) {
			t.Fatalf("Run = %v, want ErrEnrolment", err)
		}
	})

	t.Run("no enroller", func(t *testing.T) {
		d, _, _, _ := newDeps()
		d.Enrol = nil
		if _, err := Run(d); !errors.Is(err, ErrEnrolment) {
			t.Fatalf("Run = %v, want ErrEnrolment", err)
		}
	})

	t.Run("enrolment refused", func(t *testing.T) {
		d, _, _, e := newDeps()
		e.err = errors.New("page closed")
		if _, err := Run(d); err == nil || !strings.Contains(err.Error(), "page closed") {
			t.Fatalf("Run = %v, want the enroller error", err)
		}
	})

	t.Run("auth key given", func(t *testing.T) {
		d, _, _, _ := newDeps()
		// A node with no identity is brought up and asked for the key.
		d.Node = &g728Node{upID: []byte{0x01}}
		d.AuthKey = "synthetic-auth-key"
		res, err := Run(d)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !res.AuthKeyUsed || res.Node != "01" {
			t.Fatalf("res = %+v", res)
		}
		node := d.Node.(*g728Node)
		if node.upCalls != 1 || !node.promptCalled || node.promptedKey != "synthetic-auth-key" {
			t.Fatalf("node = %+v", node)
		}
	})

	t.Run("auth key from stdin", func(t *testing.T) {
		d, _, _, _ := newDeps()
		d.Node = &g728Node{upID: []byte{0x01}}
		d.Stdin = strings.NewReader("stdin-key\n")
		res, err := Run(d)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		node := d.Node.(*g728Node)
		if node.promptedKey != "stdin-key" {
			t.Fatalf("prompted key = %q", node.promptedKey)
		}
		// NOTE: AuthKeyUsed stays false when the key came from stdin even though
		// the key was used. This looks like a bug in bringUp (it reports
		// needsKey && d.AuthKey != "" instead of whether a key was actually
		// consumed); the owning slice should decide. The test pins current
		// behaviour.
		if res.AuthKeyUsed {
			t.Fatalf("AuthKeyUsed = %v, want false (current behaviour)", res.AuthKeyUsed)
		}
		if !strings.Contains(d.Stderr.(*bytes.Buffer).String(), AuthKeyText) {
			t.Fatalf("stderr = %q, want the auth key prompt", d.Stderr.(*bytes.Buffer).String())
		}
	})

	t.Run("minor used needs no key", func(t *testing.T) {
		d, _, _, e := newDeps()
		d.Node = &g728Node{upID: []byte{0x01}}
		d.Options.MinorUsed = true
		d.Options.Tier = "trusted"
		res, err := Run(d)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		node := d.Node.(*g728Node)
		if node.promptCalled {
			t.Fatalf("a minor-used node must not be asked for an auth key")
		}
		if res.AuthKeyUsed {
			t.Fatalf("AuthKeyUsed = true for a minor-used node")
		}
		if e.req.Tier != "" || !e.req.MinorUsed {
			t.Fatalf("enrol request = %+v", e.req)
		}
	})

	t.Run("no auth key anywhere", func(t *testing.T) {
		d, _, _, _ := newDeps()
		// No identity, no AuthKey, no stdin: the prompt must refuse.
		d.Node = &g728Node{}
		d.Stdin = nil
		_, err := Run(d)
		if !errors.Is(err, ErrAuthKeyMissing) {
			t.Fatalf("Run = %v, want ErrAuthKeyMissing", err)
		}
	})

	t.Run("empty stdin line", func(t *testing.T) {
		d, _, _, _ := newDeps()
		d.Node = &g728Node{}
		d.Stdin = strings.NewReader("\n")
		if _, err := Run(d); !errors.Is(err, ErrAuthKeyMissing) {
			t.Fatalf("Run = %v, want ErrAuthKeyMissing", err)
		}
	})

	t.Run("embedded node refuses the key", func(t *testing.T) {
		d, _, _, _ := newDeps()
		d.Node = &g728Node{upErr: errors.New("key rejected")}
		d.AuthKey = "synthetic-auth-key"
		if _, err := Run(d); !errors.Is(err, ErrAuthKeyRefused) {
			t.Fatalf("Run = %v, want ErrAuthKeyRefused", err)
		}
	})

	t.Run("start fails after up", func(t *testing.T) {
		d, _, _, _ := newDeps()
		d.Node = &g728Node{identity: []byte{0x01}, startErr: errors.New("listen failed")}
		if _, err := Run(d); err == nil || !strings.Contains(err.Error(), "listen failed") {
			t.Fatalf("Run = %v, want the start error", err)
		}
	})

	t.Run("start fails on resume", func(t *testing.T) {
		d, _, _, _ := newDeps()
		d.Node = &g728Node{identity: identity, startErr: errors.New("listen failed")}
		if _, err := Run(d); err == nil || !strings.Contains(err.Error(), "listen failed") {
			t.Fatalf("Run = %v, want the start error", err)
		}
	})

	t.Run("even quorum warning", func(t *testing.T) {
		d, _, _, _ := newDeps()
		small := g728Genesis(t, "household-example", "owner-1", []string{"node-a"}, false)
		smallHash := g728Hash(t, small)
		d.Peer = &g728Peer{heads: []string{smallHash}, entries: map[string]entry.Entry{smallHash: small}}
		d.Options.Genesis = GenesisText(g728Want(t, smallHash))
		res, err := Run(d)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !strings.Contains(res.QuorumWarning, "even quorum of 2") {
			t.Fatalf("QuorumWarning = %q", res.QuorumWarning)
		}
		if !strings.Contains(d.Stderr.(*bytes.Buffer).String(), "even quorum") {
			t.Fatalf("stderr = %q", d.Stderr.(*bytes.Buffer).String())
		}
	})
}
