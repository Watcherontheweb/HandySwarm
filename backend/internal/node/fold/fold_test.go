package fold_test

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

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fold/foldtest"
	"skeinworks/shim/internal/node/genesis"
)

// allowAll is the test Verifier: every signature is taken as valid, so the
// tests exercise the structural rules of the fold only.
type allowAll struct{}

func (allowAll) Authorize(*State, entry.Entry) error { return nil }

// refuseSome refuses the listed entry hashes.
type refuseSome map[string]bool

var errFakeSig = errors.New("fake signature refused")

func (r refuseSome) Authorize(_ *State, e entry.Entry) error {
	h, _ := entry.Hash(e)
	if r[h] {
		return errFakeSig
	}
	return nil
}

const (
	household = "00112233445566778899aabbccddeeff"
	ownerID   = "owner-1"
	ownerCred = "cred-owner-1"
)

func keyHex(tag byte) string {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize))
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

func genesisEntry(t *testing.T) entry.Entry {
	t.Helper()
	sheet := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	body := genesis.Body{
		Household:       household,
		Owner:           genesis.Principal{ID: ownerID},
		OwnerCredential: genesis.Credential{ID: ownerCred, PubCOSE: bytes.Repeat([]byte{1}, 77), Alg: -7},
		FirstNode:       genesis.NodeRef{Key: keyHex(0x4e), Tier: genesis.TierTrusted},
		Quorum:          []string{keyHex(0x4e)},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: sheet, AgeRecipient: bytes.Repeat([]byte{7}, 32)},
	}
	e, err := genesis.Build(body)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func h(t *testing.T, e entry.Entry) string {
	t.Helper()
	s, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// signed builds an entry of kind signed by a credential.
func signed(t *testing.T, cred string, seq uint64, kind string, body any, parents ...entry.Entry) entry.Entry {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var ps []string
	for _, p := range parents {
		ps = append(ps, h(t, p))
	}
	return entry.Entry{
		V:         1,
		Kind:      kind,
		Household: household,
		Signer:    entry.Signer{Kind: entry.SignerCredential, ID: cred},
		SignerSeq: seq,
		Parents:   ps,
		Body:      raw,
	}
}

func create(t *testing.T, seq uint64, id, typ, rank string, parents ...entry.Entry) entry.Entry {
	t.Helper()
	return signed(t, ownerCred, seq, KindPrincipalCreate,
		PrincipalCreateBody{ID: id, AccountType: typ, Rank: rank, DisplayNameOpaque: "opaque-" + id}, parents...)
}

func enrol(t *testing.T, seq uint64, tag byte, tier string, parents ...entry.Entry) entry.Entry {
	t.Helper()
	return signed(t, ownerCred, seq, KindNodeEnrol, NodeEnrolBody{Key: keyHex(tag), Tier: tier}, parents...)
}

// sampleLog is genesis, five principals and two nodes, with some concurrency.
func sampleLog(t *testing.T) []entry.Entry {
	t.Helper()
	g := genesisEntry(t)
	p1 := create(t, 2, "agent-1", AccountAgent, RankAgent, g)
	p2 := create(t, 3, "human-1", AccountHuman, RankAdult, g)
	p3 := create(t, 4, "human-2", AccountHuman, RankAdmin, p1, p2)
	n1 := enrol(t, 5, 0x61, TierShared, g)
	p4 := create(t, 6, "agent-2", AccountAgent, RankAgent, p3)
	n2 := enrol(t, 7, 0x62, TierTrusted, p4, n1)
	p5 := create(t, 8, "agent-3", AccountAgent, RankAgent, n2)
	return []entry.Entry{g, p1, p2, p3, n1, p4, n2, p5}
}

func newFolder() *Folder { return NewFolder(allowAll{}) }

func TestG2Fold_DeterminismHarness(t *testing.T) {
	entries := sampleLog(t)
	foldtest.Determinism(t, entries, newFolder)
	st, err := Fold(entries, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Principals) != 6 || len(st.Nodes) != 3 {
		t.Fatalf("principals %d nodes %d", len(st.Principals), len(st.Nodes))
	}
	if st.Applied != uint64(len(entries)) {
		t.Fatalf("applied %d", st.Applied)
	}
}

func TestG2Fold_StateHashStable(t *testing.T) {
	entries := sampleLog(t)
	a, err := Fold(entries, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	ha, err := a.Hash()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		b, _ := Fold(entries, allowAll{})
		if hb, _ := b.Hash(); hb != ha {
			t.Fatal("state hash is not stable")
		}
	}
	c, _ := Fold(entries[:len(entries)-1], allowAll{})
	if hc, _ := c.Hash(); hc == ha {
		t.Fatal("state hash does not depend on the state")
	}
	if len(ha) != 64 {
		t.Fatalf("hash %q", ha)
	}
}

func TestG2Fold_GenesisApplied(t *testing.T) {
	g := genesisEntry(t)
	st := NewState()
	ev, err := Apply(st, g, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	if st.Household != household || st.Genesis != h(t, g) || st.Owner != ownerID {
		t.Fatalf("genesis state: %+v", st)
	}
	p := st.Principals[ownerID]
	if p == nil || p.AccountType != AccountHuman || p.Rank != RankOwner {
		t.Fatalf("owner principal: %+v", p)
	}
	c := st.Credentials[ownerCred]
	if c == nil || c.Status != CredActive || c.Principal != ownerID {
		t.Fatalf("genesis credential must be active, never pending: %+v", c)
	}
	n := st.Nodes[keyHex(0x4e)]
	if n == nil || n.Tier != TierTrusted {
		t.Fatalf("first node: %+v", n)
	}
	if st.Policy.PendingCap != 20 {
		t.Fatalf("policy: %+v", st.Policy)
	}
	if len(ev) == 0 || ev[0].Pos != 1 {
		t.Fatalf("events: %+v", ev)
	}
}

func TestG2Fold_SecondRootRefused(t *testing.T) {
	st := NewState()
	g := genesisEntry(t)
	if _, err := Apply(st, g, allowAll{}); err != nil {
		t.Fatal(err)
	}
	g2 := g
	g2.Household = "ffeeddccbbaa99887766554433221100"
	if _, err := Apply(st, g2, allowAll{}); !errors.Is(err, ErrSecondRoot) {
		t.Fatalf("second genesis: want ErrSecondRoot, got %v", err)
	}
	orphan := create(t, 2, "agent-1", AccountAgent, RankAgent)
	if _, err := Apply(st, orphan, allowAll{}); !errors.Is(err, ErrSecondRoot) {
		t.Fatalf("parentless entry: want ErrSecondRoot, got %v", err)
	}
	if st.Applied != 1 {
		t.Fatalf("a refused root was applied: %d", st.Applied)
	}
}

func TestG2Fold_GenesisMustBeFirst(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "agent-1", AccountAgent, RankAgent, g)
	st := NewState()
	if _, err := Apply(st, p, allowAll{}); !errors.Is(err, ErrNoGenesis) {
		t.Fatalf("want ErrNoGenesis, got %v", err)
	}
}

func TestG2Fold_GenesisBodyChecked(t *testing.T) {
	g := genesisEntry(t)
	var b map[string]any
	if err := json.Unmarshal(g.Body, &b); err != nil {
		t.Fatal(err)
	}
	b["mode"] = "multi"
	g.Body, _ = json.Marshal(b)
	if _, err := Apply(NewState(), g, allowAll{}); err == nil {
		t.Fatal("a non-solo genesis was applied")
	}
}

func TestG2Fold_UnknownKindRefused(t *testing.T) {
	g := genesisEntry(t)
	st := NewState()
	if _, err := Apply(st, g, allowAll{}); err != nil {
		t.Fatal(err)
	}
	x := signed(t, ownerCred, 2, "principal.teleport", map[string]string{"a": "b"}, g)
	if _, err := Apply(st, x, allowAll{}); !errors.Is(err, ErrUnknownKind) {
		t.Fatalf("want ErrUnknownKind, got %v", err)
	}
	if st.Applied != 1 {
		t.Fatal("an unknown kind was applied")
	}
}

func TestG2Fold_VerifierRefusalBlocks(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "agent-1", AccountAgent, RankAgent, g)
	st := NewState()
	v := refuseSome{h(t, p): true}
	if _, err := Apply(st, g, v); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(st, p, v); !errors.Is(err, errFakeSig) {
		t.Fatalf("want the verifier's error, got %v", err)
	}
	if st.Principals["agent-1"] != nil {
		t.Fatal("a refused entry took effect")
	}
}

func TestG2Fold_WrongHouseholdRefused(t *testing.T) {
	g := genesisEntry(t)
	st := NewState()
	if _, err := Apply(st, g, allowAll{}); err != nil {
		t.Fatal(err)
	}
	p := create(t, 2, "agent-1", AccountAgent, RankAgent, g)
	p.Household = "ffeeddccbbaa99887766554433221100"
	if _, err := Apply(st, p, allowAll{}); !errors.Is(err, ErrWrongHousehold) {
		t.Fatalf("want ErrWrongHousehold, got %v", err)
	}
}

// stateWithAgentCredential folds genesis and an agent, then gives the agent a
// credential directly (the credential kinds arrive in a later slice).
func stateWithAgentCredential(t *testing.T) (*State, entry.Entry) {
	t.Helper()
	g := genesisEntry(t)
	a := create(t, 2, "agent-1", AccountAgent, RankAgent, g)
	st := NewState()
	for _, e := range []entry.Entry{g, a} {
		if _, err := Apply(st, e, allowAll{}); err != nil {
			t.Fatal(err)
		}
	}
	st.Credentials["cred-agent-1"] = &Credential{ID: "cred-agent-1", Principal: "agent-1", Status: CredActive, AddedBy: h(t, a), ActivatedBy: h(t, a)}
	return st, a
}

func TestG2Fold_AgentCannotAuthorPrincipalCreate(t *testing.T) {
	st, a := stateWithAgentCredential(t)
	for _, typ := range []struct{ typ, rank string }{{AccountAgent, RankAgent}, {AccountHuman, RankAdult}} {
		x := signed(t, "cred-agent-1", 1, KindPrincipalCreate,
			PrincipalCreateBody{ID: "made-by-agent-" + typ.typ, AccountType: typ.typ, Rank: typ.rank}, a)
		if _, err := Apply(st, x, allowAll{}); !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("agent creating %s: want ErrNotAuthorized, got %v", typ.typ, err)
		}
	}
	if len(st.Principals) != 2 {
		t.Fatal("an agent created a principal")
	}
}

func TestG2Fold_AgentNeverApprover(t *testing.T) {
	st, _ := stateWithAgentCredential(t)
	st.Principals["agent-1"].Rank = RankOwner // even a forged top rank does not help an agent
	if st.CanApprove("agent-1") {
		t.Fatal("an agent can approve")
	}
	for _, id := range st.Approvers() {
		if st.Principals[id].AccountType == AccountAgent {
			t.Fatalf("agent %s listed as an approver", id)
		}
	}
	if !st.CanApprove(ownerID) {
		t.Fatal("the owner with an active passkey cannot approve")
	}
	full, err := Fold(sampleLog(t), allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range full.Approvers() {
		if full.Principals[id].AccountType != AccountHuman {
			t.Fatalf("non-human approver %s", id)
		}
	}
}

func TestG2Fold_CreationLinksRecorded(t *testing.T) {
	st, err := Fold(sampleLog(t), allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"agent-1", "agent-2", "agent-3", "human-1", "human-2"} {
		if st.CreatedBy[id] != ownerID {
			t.Fatalf("creation link for %s: %q", id, st.CreatedBy[id])
		}
		if st.Principals[id].CreatedBy != ownerID {
			t.Fatalf("principal %s does not name its creator", id)
		}
	}
	if _, ok := st.CreatedBy[ownerID]; ok {
		t.Fatal("the owner has a creator")
	}
}

func TestG2Fold_PrincipalCreateRules(t *testing.T) {
	g := genesisEntry(t)
	base := func() *State {
		st := NewState()
		if _, err := Apply(st, g, allowAll{}); err != nil {
			t.Fatal(err)
		}
		return st
	}
	cases := []struct {
		name string
		body PrincipalCreateBody
		want error
	}{
		{"owner rank", PrincipalCreateBody{ID: "x", AccountType: AccountHuman, Rank: RankOwner}, ErrNotInGate2},
		{"co-owner", PrincipalCreateBody{ID: "x", AccountType: AccountHuman, Rank: RankCoOwner}, ErrNotInGate2},
		{"minor", PrincipalCreateBody{ID: "x", AccountType: AccountHuman, Rank: RankMinor}, ErrNotInGate2},
		{"bad type", PrincipalCreateBody{ID: "x", AccountType: "robot", Rank: RankAgent}, ErrInvalidBody},
		{"agent with human rank", PrincipalCreateBody{ID: "x", AccountType: AccountAgent, Rank: RankAdult}, ErrInvalidBody},
		{"human with agent rank", PrincipalCreateBody{ID: "x", AccountType: AccountHuman, Rank: RankAgent}, ErrInvalidBody},
		{"empty id", PrincipalCreateBody{ID: "", AccountType: AccountAgent, Rank: RankAgent}, ErrInvalidBody},
		{"existing id", PrincipalCreateBody{ID: ownerID, AccountType: AccountAgent, Rank: RankAgent}, ErrConflict},
	}
	for _, c := range cases {
		st := base()
		x := signed(t, ownerCred, 2, KindPrincipalCreate, c.body, g)
		if _, err := Apply(st, x, allowAll{}); !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", c.name, c.want, err)
		}
	}
	st := base()
	unknown := signed(t, ownerCred, 2, KindPrincipalCreate, map[string]any{"id": "x", "account_type": "agent", "rank": "agent", "display_name_opaque": "", "extra": 1}, g)
	if _, err := Apply(st, unknown, allowAll{}); !errors.Is(err, ErrInvalidBody) {
		t.Errorf("unknown body field: %v", err)
	}
	notCred := create(t, 2, "y", AccountAgent, RankAgent, g)
	notCred.Signer = entry.Signer{Kind: entry.SignerNode, ID: keyHex(0x4e)}
	if _, err := Apply(st, notCred, allowAll{}); !errors.Is(err, ErrNotAuthorized) {
		t.Errorf("node-signed principal.create: %v", err)
	}
	ghost := create(t, 2, "y", AccountAgent, RankAgent, g)
	ghost.Signer.ID = "cred-nobody"
	if _, err := Apply(st, ghost, allowAll{}); !errors.Is(err, ErrNotAuthorized) {
		t.Errorf("unknown credential: %v", err)
	}
}

func TestG2Fold_AdultHumanCreateAppliesAtOnceWithNotice(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	st := NewState()
	if _, err := Apply(st, g, allowAll{}); err != nil {
		t.Fatal(err)
	}
	ev, err := Apply(st, p, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	if st.Principals["human-1"] == nil {
		t.Fatal("the solo path did not apply the creation")
	}
	var notice, created bool
	for _, e := range ev {
		switch e.Kind {
		case EventSoloApplied:
			notice = e.Subject == "human-1" && e.Principal == ownerID
		case EventPrincipalCreated:
			created = true
		}
	}
	if !notice || !created {
		t.Fatalf("events: %+v", ev)
	}
	if len(st.Pending) != 0 {
		t.Fatal("the solo path left a pending change")
	}
	// An agent is not a pending change and carries no solo notice.
	a := create(t, 3, "agent-1", AccountAgent, RankAgent, p)
	ev, err = Apply(st, a, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ev {
		if e.Kind == EventSoloApplied {
			t.Fatal("an agent creation raised a pending-change notice")
		}
	}
}

func TestG2Fold_NonOwnerAdultCreateIsMultiUser(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdmin, g)
	st := NewState()
	for _, e := range []entry.Entry{g, p} {
		if _, err := Apply(st, e, allowAll{}); err != nil {
			t.Fatal(err)
		}
	}
	st.Credentials["cred-human-1"] = &Credential{ID: "cred-human-1", Principal: "human-1", Status: CredActive, AddedBy: h(t, p), ActivatedBy: h(t, p)}
	adult := signed(t, "cred-human-1", 1, KindPrincipalCreate, PrincipalCreateBody{ID: "human-2", AccountType: AccountHuman, Rank: RankAdult}, p)
	if _, err := Apply(st, adult, allowAll{}); !errors.Is(err, ErrNotInGate2) {
		t.Fatalf("a non-owner creating an adult needs peer approval: %v", err)
	}
	agent := signed(t, "cred-human-1", 1, KindPrincipalCreate, PrincipalCreateBody{ID: "agent-9", AccountType: AccountAgent, Rank: RankAgent}, p)
	if _, err := Apply(st, agent, allowAll{}); err != nil {
		t.Fatalf("an admin may create an agent: %v", err)
	}
	if st.CreatedBy["agent-9"] != "human-1" {
		t.Fatal("creation link missing")
	}
}

func TestG2Fold_PendingOrRevokedCredentialCannotCreate(t *testing.T) {
	for _, status := range []string{CredPending, CredRevoked} {
		st, _ := stateWithAgentCredential(t)
		st.Credentials[ownerCred].Status = status
		g := genesisEntry(t)
		x := create(t, 2, "agent-2", AccountAgent, RankAgent, g)
		if _, err := Apply(st, x, allowAll{}); !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("%s owner credential: want ErrNotAuthorized, got %v", status, err)
		}
	}
}

func TestG2Fold_AuthorityMustBeInAncestors(t *testing.T) {
	// human-1 is created and given a credential by entry p; a creation signed by
	// that credential but concurrent with p (not descending from it) is refused.
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdmin, g)
	side := enrol(t, 3, 0x70, TierShared, g)
	st := NewState()
	for _, e := range []entry.Entry{g, p, side} {
		if _, err := Apply(st, e, allowAll{}); err != nil {
			t.Fatal(err)
		}
	}
	st.Credentials["cred-human-1"] = &Credential{ID: "cred-human-1", Principal: "human-1", Status: CredActive, AddedBy: h(t, p), ActivatedBy: h(t, p)}
	concurrent := signed(t, "cred-human-1", 1, KindPrincipalCreate, PrincipalCreateBody{ID: "agent-c", AccountType: AccountAgent, Rank: RankAgent}, side)
	if _, err := Apply(st, concurrent, allowAll{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("authority not in the causal past: %v", err)
	}
	after := signed(t, "cred-human-1", 1, KindPrincipalCreate, PrincipalCreateBody{ID: "agent-d", AccountType: AccountAgent, Rank: RankAgent}, side, p)
	if _, err := Apply(st, after, allowAll{}); err != nil {
		t.Fatalf("authority in the causal past: %v", err)
	}
}

func TestG2Fold_NodeEnrolRules(t *testing.T) {
	g := genesisEntry(t)
	st := NewState()
	if _, err := Apply(st, g, allowAll{}); err != nil {
		t.Fatal(err)
	}
	n := enrol(t, 2, 0x61, TierTrusted, g)
	ev, err := Apply(st, n, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	if st.Nodes[keyHex(0x61)] == nil || st.Nodes[keyHex(0x61)].Tier != TierTrusted {
		t.Fatal("node not enrolled")
	}
	notice := false
	for _, e := range ev {
		if e.Kind == EventSoloApplied {
			notice = true
		}
	}
	if !notice {
		t.Fatal("trusted enrolment carries no solo notice")
	}
	again := enrol(t, 3, 0x61, TierShared, n)
	if _, err := Apply(st, again, allowAll{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("re-enrol of a known key: %v", err)
	}
	bad := signed(t, ownerCred, 3, KindNodeEnrol, NodeEnrolBody{Key: "XYZ", Tier: TierShared}, n)
	if _, err := Apply(st, bad, allowAll{}); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("bad key: %v", err)
	}
	badTier := signed(t, ownerCred, 3, KindNodeEnrol, NodeEnrolBody{Key: keyHex(0x63), Tier: "minor-used"}, n)
	if _, err := Apply(st, badTier, allowAll{}); err == nil {
		t.Fatal("a household tier was accepted in Gate 2")
	}
}

func TestG2Fold_PosIncrementsAndIsReturned(t *testing.T) {
	// A single node admits each entry with the current heads as parents, so
	// every new entry descends from all earlier ones: a linear log.
	g := genesisEntry(t)
	entries := []entry.Entry{g}
	for i := 0; i < 6; i++ {
		prev := entries[len(entries)-1]
		if i%2 == 0 {
			entries = append(entries, create(t, uint64(i+2), "agent-"+string(rune('a'+i)), AccountAgent, RankAgent, prev))
		} else {
			entries = append(entries, enrol(t, uint64(i+2), byte(0x61+i), TierShared, prev))
		}
	}
	f := newFolder()
	for i, e := range entries {
		ev, err := f.Add(e)
		if err != nil {
			t.Fatalf("add %d: %v", i, err)
		}
		if f.Pos() != uint64(i+1) {
			t.Fatalf("after %d entries Pos is %d", i+1, f.Pos())
		}
		if len(ev) == 0 {
			t.Fatalf("entry %d produced no event", i)
		}
		for _, x := range ev {
			if x.Pos != uint64(i+1) || x.Entry != h(t, e) {
				t.Fatalf("event %+v does not carry the position after entry %d", x, i)
			}
		}
		if p, ok := f.PosOf(h(t, e)); !ok || p != uint64(i+1) {
			t.Fatalf("PosOf: %d %v", p, ok)
		}
	}
	// A refused entry does not move the position.
	bad := signed(t, ownerCred, 99, "principal.teleport", map[string]int{}, entries[len(entries)-1])
	if _, err := f.Add(bad); err != nil {
		t.Fatalf("Add of a refused entry must not fail the folder: %v", err)
	}
	if f.Pos() != uint64(len(entries)) {
		t.Fatal("a refused entry moved the position")
	}
	if _, ok := f.PosOf(h(t, bad)); ok {
		t.Fatal("a refused entry has a position")
	}
	if f.State().Rejected[h(t, bad)] == "" {
		t.Fatal("the refusal is not recorded")
	}
}

func TestG2Fold_ApplyEventPos(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "agent-1", AccountAgent, RankAgent, g)
	st := NewState()
	Apply(st, g, allowAll{})
	ev, err := Apply(st, p, allowAll{})
	if err != nil || len(ev) == 0 || ev[0].Pos != 2 || st.Applied != 2 {
		t.Fatalf("events %+v err %v applied %d", ev, err, st.Applied)
	}
}

func TestG2Fold_ChildBeforeParentIsHeld(t *testing.T) {
	g := genesisEntry(t)
	p1 := create(t, 2, "agent-1", AccountAgent, RankAgent, g)
	p2 := create(t, 3, "agent-2", AccountAgent, RankAgent, p1)
	f := newFolder()
	if _, err := f.Add(g); err != nil {
		t.Fatal(err)
	}
	ev, err := f.Add(p2)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev) != 0 || f.Pos() != 1 || f.Waiting() != 1 {
		t.Fatalf("a child was applied before its parent: events %+v pos %d waiting %d", ev, f.Pos(), f.Waiting())
	}
	if f.State().Principals["agent-2"] != nil {
		t.Fatal("agent-2 exists before its parent arrived")
	}
	ev, err = f.Add(p1)
	if err != nil {
		t.Fatal(err)
	}
	if f.Pos() != 3 || f.Waiting() != 0 {
		t.Fatalf("pos %d waiting %d", f.Pos(), f.Waiting())
	}
	if len(ev) < 2 || ev[0].Entry != h(t, p1) || ev[len(ev)-1].Entry != h(t, p2) {
		t.Fatalf("parent then child expected: %+v", ev)
	}
}

func TestG2Fold_FoldReportsMissingParents(t *testing.T) {
	g := genesisEntry(t)
	p1 := create(t, 2, "agent-1", AccountAgent, RankAgent, g)
	p2 := create(t, 3, "agent-2", AccountAgent, RankAgent, p1)
	st, err := Fold([]entry.Entry{g, p2}, allowAll{})
	if !errors.Is(err, ErrMissingParents) {
		t.Fatalf("want ErrMissingParents, got %v", err)
	}
	if st == nil || st.Applied != 1 || st.Principals["agent-2"] != nil {
		t.Fatal("an entry with a missing parent was applied")
	}
}

func TestG2Fold_DuplicateAddIsIgnored(t *testing.T) {
	entries := sampleLog(t)
	f := newFolder()
	for _, e := range entries {
		f.Add(e)
	}
	before, _ := f.State().Hash()
	for _, e := range entries {
		if ev, err := f.Add(e); err != nil || len(ev) != 0 {
			t.Fatalf("re-add: %v %v", ev, err)
		}
	}
	after, _ := f.State().Hash()
	if before != after || f.Pos() != uint64(len(entries)) {
		t.Fatal("re-adding entries changed the state")
	}
}

func TestG2Fold_ConcurrentConflictIsOrderIndependent(t *testing.T) {
	// Two concurrent creations of one id: exactly one wins, the same one in
	// every arrival order (ties broken by entry hash).
	g := genesisEntry(t)
	a := create(t, 2, "same-id", AccountAgent, RankAgent, g)
	b := signed(t, ownerCred, 3, KindPrincipalCreate, PrincipalCreateBody{ID: "same-id", AccountType: AccountAgent, Rank: RankAgent, DisplayNameOpaque: "other"}, g)
	entries := []entry.Entry{g, a, b}
	foldtest.Determinism(t, entries, newFolder)
	st, _ := Fold(entries, allowAll{})
	if len(st.Rejected) != 1 || st.Applied != 2 {
		t.Fatalf("rejected %v applied %d", st.Rejected, st.Applied)
	}
	winner := h(t, a)
	if h(t, b) < winner {
		winner = h(t, b)
	}
	if st.Principals["same-id"].CreatedIn != winner {
		t.Fatal("the lower hash did not win the tie")
	}
	// Arrival with the larger hash first still ends with the lower hash.
	f := newFolder()
	first, second := a, b
	if h(t, a) < h(t, b) {
		first, second = b, a
	}
	f.Add(g)
	f.Add(first)
	f.Add(second)
	if f.State().Principals["same-id"].CreatedIn != winner {
		t.Fatal("incremental arrival order changed the winner")
	}
}

func TestG2Fold_NoWallClockAccess(t *testing.T) {
	needle := "time." + "Now"
	files, _ := filepath.Glob("*.go")
	more, _ := filepath.Glob(filepath.Join("foldtest", "*.go"))
	files = append(files, more...)
	if len(files) < 4 {
		t.Fatalf("found only %d source files", len(files))
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), needle) {
			t.Fatalf("%s reads the wall clock", f)
		}
		if strings.Contains(string(src), "\""+"time"+"\"") {
			t.Fatalf("%s imports the time package", f)
		}
	}
}
