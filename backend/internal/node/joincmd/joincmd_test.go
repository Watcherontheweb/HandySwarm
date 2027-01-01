package joincmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/keystore"
)

// testPriv is the household's one node key in these tests; testNode is its id (the public key, hex).
var testPriv = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))

var testNode = hex.EncodeToString(testPriv.Public().(ed25519.PublicKey))

type fakePeer struct {
	entries []entry.Entry
	fail    bool
}

func (p *fakePeer) Heads(context.Context) ([]string, error) {
	if p.fail {
		return nil, errors.New("peer is down")
	}
	if len(p.entries) == 0 {
		return nil, nil
	}
	h, err := entry.Hash(p.entries[len(p.entries)-1])
	if err != nil {
		return nil, err
	}
	return []string{h}, nil
}

func (p *fakePeer) Entry(_ context.Context, hash string) (entry.Entry, error) {
	if p.fail {
		return entry.Entry{}, errors.New("peer is down")
	}
	for _, e := range p.entries {
		h, err := entry.Hash(e)
		if err != nil {
			return entry.Entry{}, err
		}
		if h == hash {
			return e, nil
		}
	}
	return entry.Entry{}, errors.New("no such entry")
}

type fakeNode struct {
	dir         string
	identity    []byte
	upCalls     int
	promptCalls int
	startCalls  int
	closed      bool
	refuse      bool
}

func (n *fakeNode) Identity() ([]byte, bool) {
	if n.identity == nil {
		return nil, false
	}
	return n.identity, true
}

func (n *fakeNode) Up(prompt func() (string, error)) ([]byte, error) {
	n.upCalls++
	if prompt != nil {
		if _, err := prompt(); err != nil {
			return nil, err
		}
		n.promptCalls++
	}
	if n.refuse {
		return nil, errors.New("the tailnet refused the key")
	}
	if n.identity == nil {
		n.identity = []byte("fake-tailnet-identity")
	}
	if n.dir != "" {
		// The node persists its identity, never the auth key.
		if err := os.MkdirAll(filepath.Join(n.dir, "tailnet"), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(n.dir, "tailnet", "identity"), n.identity, 0o600); err != nil {
			return nil, err
		}
	}
	return n.identity, nil
}

func (n *fakeNode) Start(context.Context) error { n.startCalls++; return nil }
func (n *fakeNode) Close() error                { n.closed = true; return nil }

type fakeEnroller struct {
	reqs   []EnrolRequest
	ticket EnrolTicket
	err    error
}

func (e *fakeEnroller) OpenEnrolment(_ context.Context, req EnrolRequest) (EnrolTicket, error) {
	e.reqs = append(e.reqs, req)
	if e.err != nil {
		return EnrolTicket{}, e.err
	}
	return e.ticket, nil
}

// buildLog builds a genesis entry plus the extra entries given, signed by the
// household's node key, and returns the log and its genesis hash.
func buildLog(t *testing.T, quorum []string, multi bool, extra ...entry.Entry) ([]entry.Entry, [32]byte) {
	t.Helper()
	priv := testPriv
	body, err := json.Marshal(GenesisBody{Household: "household-1", Owner: "owner-1", Quorum: quorum, Multi: multi})
	if err != nil {
		t.Fatalf("body: %v", err)
	}
	gen := entry.Entry{
		V:         1,
		Kind:      "household.genesis",
		Household: "household-1",
		Signer:    entry.Signer{Kind: entry.SignerNode, ID: testNode},
		Parents:   []string{},
		Body:      body,
	}
	if err := entry.SignEd25519(&gen, entry.Signer{Kind: entry.SignerNode, ID: testNode}, priv); err != nil {
		t.Fatalf("sign genesis: %v", err)
	}
	gh, err := entry.Hash(gen)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	log := []entry.Entry{gen}
	for _, e := range extra {
		e.Parents = []string{gh}
		if err := entry.SignEd25519(&e, entry.Signer{Kind: entry.SignerNode, ID: testNode}, priv); err != nil {
			t.Fatalf("sign: %v", err)
		}
		log = append(log, e)
	}
	raw, err := hex.DecodeString(gh)
	if err != nil {
		t.Fatalf("genesis hex: %v", err)
	}
	var want [32]byte
	copy(want[:], raw)
	return log, want
}

func enrolEntry(t *testing.T, node string) entry.Entry {
	t.Helper()
	e, err := EnrolEntry(EnrolEntryOptions{Household: "household-1", Node: node, Tier: "trusted", Parents: []string{"genesis"}, Owner: "owner-1"})
	if err != nil {
		t.Fatalf("enrol entry: %v", err)
	}
	return e
}

func runDeps(t *testing.T, p Peer, n Node, e Enroller, o Options) (Deps, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	out := &bytes.Buffer{}
	errOut := &bytes.Buffer{}
	d := Deps{
		Options: o,
		Context: context.Background(),
		Stdin:   strings.NewReader(""),
		Stdout:  out,
		Stderr:  errOut,
		Peer:    p,
		Node:    n,
		Enrol:   e,
	}
	return d, out, errOut
}

func TestG3Join_WrongGenesisRefused(t *testing.T) {
	log, want := buildLog(t, []string{testNode}, false)
	other := [32]byte{}
	for i := range other {
		other[i] = byte(i + 1)
	}
	if GenesisText(other) == GenesisText(want) {
		t.Fatal("the test genesis collided")
	}
	d, _, _ := runDeps(t, &fakePeer{entries: log}, &fakeNode{}, &fakeEnroller{}, Options{Genesis: GenesisText(other), Node: "node-b"})
	if _, err := Run(d); !errors.Is(err, ErrWrongGenesis) {
		t.Fatalf("want ErrWrongGenesis, got %v", err)
	}
	// A malformed genesis is refused too, and is not the same refusal.
	d2, _, _ := runDeps(t, &fakePeer{entries: log}, &fakeNode{}, &fakeEnroller{}, Options{Genesis: "not base32 at all", Node: "node-b"})
	if _, err := Run(d2); !errors.Is(err, ErrBadGenesis) {
		t.Fatalf("want ErrBadGenesis, got %v", err)
	}
	// An empty log is not a wrong genesis, it is no genesis at all.
	d3, _, _ := runDeps(t, &fakePeer{}, &fakeNode{}, &fakeEnroller{}, Options{Genesis: GenesisText(want), Node: "node-b"})
	if _, err := Run(d3); !errors.Is(err, ErrNoGenesis) {
		t.Fatalf("want ErrNoGenesis, got %v", err)
	}
}

func TestG3Join_VerifiesFromGenesis(t *testing.T) {
	extra := enrolEntry(t, "node-b")
	log, want := buildLog(t, []string{testNode, "node-b"}, true, extra)
	d, _, _ := runDeps(t, &fakePeer{entries: log}, &fakeNode{}, &fakeEnroller{ticket: EnrolTicket{EntryHash: "abc", Pending: true}}, Options{Genesis: QRPrefix + GenesisText(want), Node: "node-c"})
	d.AuthKey = "a-one-time-tagged-key"
	res, err := Run(d)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if res.Entries != len(log) {
		t.Fatalf("want %d entries, got %d", len(log), res.Entries)
	}
	if res.GenesisText != GenesisText(want) {
		t.Fatal("genesis text mismatch")
	}
	// A log whose chain is broken does not verify.
	broken := append([]entry.Entry(nil), log...)
	broken[1].PrevSignerHash = strings.Repeat("ab", 32)
	d2, _, _ := runDeps(t, &fakePeer{entries: broken}, &fakeNode{}, &fakeEnroller{}, Options{Genesis: GenesisText(want), Node: "node-c"})
	if _, err := Run(d2); !errors.Is(err, ErrLogBroken) {
		t.Fatalf("want ErrLogBroken, got %v", err)
	}
}

func TestG3Join_MinorUsedNeedsNoAuthKey(t *testing.T) {
	log, want := buildLog(t, []string{testNode}, false)
	n := &fakeNode{}
	e := &fakeEnroller{ticket: EnrolTicket{EntryHash: "abc", Applied: true}}
	d, _, errOut := runDeps(t, &fakePeer{entries: log}, n, e, Options{Genesis: GenesisText(want), Node: "node-b", MinorUsed: true})
	d.AuthKey = "a-one-time-tagged-key"
	if _, err := Run(d); err != nil {
		t.Fatalf("join: %v", err)
	}
	if n.promptCalls != 0 {
		t.Fatal("a minor-used node must not be asked for an auth key")
	}
	if strings.Contains(errOut.String(), AuthKeyText) {
		t.Fatal("the auth key prompt was shown for a minor-used node")
	}
	// A trusted node is asked, and a missing key is a refusal.
	n2 := &fakeNode{}
	d2, _, _ := runDeps(t, &fakePeer{entries: log}, n2, &fakeEnroller{}, Options{Genesis: GenesisText(want), Node: "node-b", Tier: "trusted"})
	if _, err := Run(d2); !errors.Is(err, ErrAuthKeyMissing) {
		t.Fatalf("want ErrAuthKeyMissing, got %v", err)
	}
	if n2.promptCalls != 0 {
		t.Fatal("the prompt must not have been answered")
	}
}

func TestG3Join_AuthKeyNeverOnDisk(t *testing.T) {
	dir := t.TempDir()
	log, want := buildLog(t, []string{testNode}, false)
	key := "tskey-auth-synthetic-never-on-disk"
	n := &fakeNode{dir: dir}
	e := &fakeEnroller{ticket: EnrolTicket{EntryHash: "abc", Pending: true}}
	d, _, _ := runDeps(t, &fakePeer{entries: log}, n, e, Options{Genesis: GenesisText(want), Node: "node-b", Tier: "trusted"})
	d.AuthKey = key
	if _, err := Run(d); err != nil {
		t.Fatalf("join: %v", err)
	}
	if n.promptCalls != 1 {
		t.Fatalf("the auth key was not used once, got %d", n.promptCalls)
	}
	found, err := keystore.FindSecret(dir, [][]byte{[]byte(key)})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("the auth key reached the state directory: %v", found)
	}
	// The whole tree is scanned as well, in case the key landed under a name
	// the needle scan does not know.
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		if bytes.Contains(b, []byte(key)) {
			t.Fatalf("the auth key is in %s", filepath.Base(p))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
}

func TestG3Join_EnrolmentPendingInMulti(t *testing.T) {
	log, want := buildLog(t, []string{testNode, "node-b"}, true)
	e := &fakeEnroller{ticket: EnrolTicket{EntryHash: "abc", Pending: true, Popup: true}}
	d, _, _ := runDeps(t, &fakePeer{entries: log}, &fakeNode{}, e, Options{Genesis: GenesisText(want), Node: "node-c", Tier: "trusted", FromGUI: true})
	d.AuthKey = "a-one-time-tagged-key"
	res, err := Run(d)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if !res.Pending {
		t.Fatal("a multi-user enrolment must stay pending")
	}
	if len(e.reqs) != 1 {
		t.Fatalf("want one signing request, got %d", len(e.reqs))
	}
	if e.reqs[0].Solo {
		t.Fatal("a multi-user household is not solo")
	}
	if e.reqs[0].Entry.Kind != KindNodeEnrol {
		t.Fatalf("want a %s entry, got %s", KindNodeEnrol, e.reqs[0].Entry.Kind)
	}
	if !res.Popup {
		t.Fatal("a GUI join opens the FX9 popup")
	}
}

func TestG3Join_SoloOwnerApplies(t *testing.T) {
	log, want := buildLog(t, []string{testNode}, false)
	e := &fakeEnroller{ticket: EnrolTicket{EntryHash: "abc", Applied: true}}
	d, _, _ := runDeps(t, &fakePeer{entries: log}, &fakeNode{}, e, Options{Genesis: GenesisText(want), Node: "node-b", Tier: "trusted"})
	d.AuthKey = "a-one-time-tagged-key"
	res, err := Run(d)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if !res.Applied || res.Pending {
		t.Fatalf("the owner alone must settle the enrolment: %+v", res)
	}
	if !e.reqs[0].Solo {
		t.Fatal("the enrolment must be marked solo")
	}
	if res.Popup {
		t.Fatal("a terminal join has no popup")
	}
}

func TestG3Join_EvenQuorumWarning(t *testing.T) {
	log, want := buildLog(t, []string{testNode}, true)
	d, _, errOut := runDeps(t, &fakePeer{entries: log}, &fakeNode{}, &fakeEnroller{ticket: EnrolTicket{Pending: true}}, Options{Genesis: GenesisText(want), Node: "node-c", Tier: "trusted"})
	d.AuthKey = "a-one-time-tagged-key"
	res, err := Run(d)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if res.QuorumWarning == "" {
		t.Fatal("an even quorum must warn")
	}
	if !strings.Contains(errOut.String(), "even quorum") {
		t.Fatal("the warning was not printed")
	}
	// An odd resulting set does not warn.
	log2, want2 := buildLog(t, []string{testNode, "node-b"}, true, enrolEntry(t, "node-c"))
	d2, _, errOut2 := runDeps(t, &fakePeer{entries: log2}, &fakeNode{}, &fakeEnroller{ticket: EnrolTicket{Pending: true}}, Options{Genesis: GenesisText(want2), Node: "node-d", Tier: "trusted"})
	d2.AuthKey = "a-one-time-tagged-key"
	res2, err := Run(d2)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if res2.QuorumWarning != "" {
		t.Fatalf("an odd quorum must not warn: %s", res2.QuorumWarning)
	}
	if strings.Contains(errOut2.String(), "even quorum") {
		t.Fatal("a warning was printed for an odd quorum")
	}
}

func TestG3Join_RestartAsksNoNewAuthKey(t *testing.T) {
	log, want := buildLog(t, []string{testNode}, false)
	n := &fakeNode{identity: []byte("already-joined")}
	e := &fakeEnroller{ticket: EnrolTicket{Pending: true}}
	d, _, errOut := runDeps(t, &fakePeer{entries: log}, n, e, Options{Genesis: GenesisText(want), Node: "node-b", Tier: "trusted"})
	d.AuthKey = "a-second-key-that-must-not-be-asked-for"
	res, err := Run(d)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if n.upCalls != 0 {
		t.Fatal("a node with an identity must not be brought up again")
	}
	if n.startCalls != 1 {
		t.Fatal("the node must still be started")
	}
	if res.AuthKeyUsed {
		t.Fatal("a restart must not use a new auth key")
	}
	if strings.Contains(errOut.String(), AuthKeyText) {
		t.Fatal("a restart must not ask for an auth key")
	}
}

func TestG3Join_EnrolEntryShape(t *testing.T) {
	e, err := EnrolEntry(EnrolEntryOptions{Household: "household-1", Node: "node-b", Tier: "trusted", Parents: []string{"genesis"}, Owner: "owner-1"})
	if err != nil {
		t.Fatalf("enrol entry: %v", err)
	}
	if e.Kind != KindNodeEnrol || e.Signer.Kind != entry.SignerNode || e.Signer.ID != "node-b" {
		t.Fatalf("unexpected entry: %+v", e)
	}
	if len(e.Signatures) != 0 {
		t.Fatal("the enrolment entry must be unsigned before the owner signs it")
	}
	var b EnrolEntryBody
	if err := json.Unmarshal(e.Body, &b); err != nil {
		t.Fatalf("body: %v", err)
	}
	if b.Node != "node-b" || b.Tier != "trusted" || b.Genesis != "genesis" {
		t.Fatalf("unexpected body: %+v", b)
	}
	if _, err := EnrolEntry(EnrolEntryOptions{Household: "", Node: "node-b"}); err == nil {
		t.Fatal("an enrolment without a household must be refused")
	}
}
