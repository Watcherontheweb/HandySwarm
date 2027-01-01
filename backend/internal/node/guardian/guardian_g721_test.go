// guardian_g721_test.go raises the statement coverage of
// internal/node/guardian by exercising the exported checks in check.go:
// the per-recipient slot self-check, the signed mismatch notice, the rule
// that a notice alone triggers nothing, the guardian-signed re-wrap entry,
// the guardian-link re-wrap a new guardian is carried in, the decrypted-list
// versus joins comparison and the recipient-side write policy with its drop
// report.
//
// Every test here is pure: no clock, no network, no store, no sleeps and no
// skips. Keys are generated in-process and are synthetic; every name is an
// example name from the shared test vocabulary.
package guardian

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

// g721Priv generates one in-process signing key.
func g721Priv(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return priv
}

// g721Keyset generates one in-process signing key per name.
func g721Keyset(t *testing.T, names ...string) map[string]ed25519.PrivateKey {
	t.Helper()
	out := map[string]ed25519.PrivateKey{}
	for _, n := range names {
		out[n] = g721Priv(t)
	}
	return out
}

// g721PubOf returns the public half of priv.
func g721PubOf(priv ed25519.PrivateKey) ed25519.PublicKey {
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		panic("guardian: test key is not ed25519")
	}
	return pub
}

// g721View is a minor's conversation view with two listed guardians.
func g721View(priv map[string]ed25519.PrivateKey) View {
	return View{
		Conversation: "conv-a",
		Epoch:        3,
		Minor:        "minor-1",
		Guardians:    []string{"guardian-1", "guardian-2"},
		Key: func(guardian string) (ed25519.PublicKey, bool) {
			p, ok := priv[guardian]
			if !ok {
				return nil, false
			}
			return g721PubOf(p), true
		},
	}
}

// g721MismatchNotice is a signed notice for a mismatching slot. The guardians
// are handed over in reverse order so the sort in the preimage is exercised.
func g721MismatchNotice(t *testing.T, priv ed25519.PrivateKey) MismatchNotice {
	t.Helper()
	slot := SlotCheck{
		Conversation: "conv-a",
		Epoch:        2,
		Recipient:    "minor-1",
		Node:         "node-a",
		Commitment:   "112233",
	}
	n, ok, err := SelfCheck(slot, "aabbcc", []string{"guardian-2", "guardian-1"}, priv)
	if err != nil {
		t.Fatalf("SelfCheck: %v", err)
	}
	if !ok {
		t.Fatalf("SelfCheck: a mismatching slot must report a mismatch")
	}
	return n
}

func TestG3Guardian_SelfCheckMatchingSlot(t *testing.T) {
	priv := g721Keyset(t, "node-a")
	slot := SlotCheck{
		Conversation: "conv-a",
		Epoch:        2,
		Recipient:    "adult-1",
		Node:         "node-a",
		Commitment:   "00aabb",
	}
	n, ok, err := SelfCheck(slot, "00AABB", []string{"guardian-1"}, priv["node-a"])
	if err != nil {
		t.Fatalf("SelfCheck: %v", err)
	}
	if ok {
		t.Fatalf("SelfCheck: a matching slot must not report a mismatch")
	}
	if n.Conversation != "" || n.Recipient != "" || n.Node != "" || n.SignedBy != "" {
		t.Fatalf("SelfCheck: a matching slot must yield a zero notice, got %+v", n)
	}
	if n.Epoch != 0 || n.Published != "" || n.Observed != "" {
		t.Fatalf("SelfCheck: a matching slot must yield a zero notice, got %+v", n)
	}
	if len(n.Guardians) != 0 || len(n.Signature) != 0 {
		t.Fatalf("SelfCheck: a matching slot must yield a zero notice, got %+v", n)
	}
}

func TestG3Guardian_SelfCheckMismatchIsSigned(t *testing.T) {
	priv := g721Keyset(t, "node-a")
	slot := SlotCheck{
		Conversation: "conv-a",
		Epoch:        2,
		Recipient:    "minor-1",
		Node:         "node-a",
		Commitment:   "112233",
	}
	n, ok, err := SelfCheck(slot, "00AABB", []string{"guardian-2", "guardian-1"}, priv["node-a"])
	if err != nil {
		t.Fatalf("SelfCheck: %v", err)
	}
	if !ok {
		t.Fatalf("SelfCheck: a mismatching slot must report a mismatch")
	}
	if n.Version != CheckVersion {
		t.Fatalf("SelfCheck: version is %d, want %d", n.Version, CheckVersion)
	}
	if n.Kind != KindMismatchNotice {
		t.Fatalf("SelfCheck: kind is %q, want %q", n.Kind, KindMismatchNotice)
	}
	if n.Conversation != "conv-a" || n.Epoch != 2 || n.Recipient != "minor-1" || n.Node != "node-a" {
		t.Fatalf("SelfCheck: the notice does not name the slot: %+v", n)
	}
	if n.Published != "00aabb" || n.Observed != "112233" {
		t.Fatalf("SelfCheck: the notice does not carry the normalised commitments: %+v", n)
	}
	if len(n.Guardians) != 2 || n.Guardians[0] != "guardian-1" || n.Guardians[1] != "guardian-2" {
		t.Fatalf("SelfCheck: the guardians are not sorted: %v", n.Guardians)
	}
	if n.SignedBy != "node-a" {
		t.Fatalf("SelfCheck: SignedBy is %q, want node-a", n.SignedBy)
	}
	if err := VerifyMismatchNotice(n, g721PubOf(priv["node-a"])); err != nil {
		t.Fatalf("VerifyMismatchNotice: %v", err)
	}
}

func TestG3Guardian_SelfCheckIsOrderIndependent(t *testing.T) {
	priv := g721Keyset(t, "node-a")
	slot := SlotCheck{
		Conversation: "conv-a",
		Epoch:        2,
		Recipient:    "minor-1",
		Node:         "node-a",
		Commitment:   "112233",
	}
	first, ok, err := SelfCheck(slot, "00aabb", []string{"guardian-1", "guardian-2"}, priv["node-a"])
	if err != nil || !ok {
		t.Fatalf("SelfCheck: ok=%v err=%v", ok, err)
	}
	second, ok, err := SelfCheck(slot, "00aabb", []string{"guardian-2", "guardian-1"}, priv["node-a"])
	if err != nil || !ok {
		t.Fatalf("SelfCheck: ok=%v err=%v", ok, err)
	}
	if string(first.Signature) != string(second.Signature) {
		t.Fatalf("SelfCheck: the same slot signed in two orders gave two notices")
	}
}

func TestG3Guardian_SelfCheckRefusals(t *testing.T) {
	priv := g721Keyset(t, "node-a")
	good := SlotCheck{
		Conversation: "conv-a",
		Epoch:        2,
		Recipient:    "adult-1",
		Node:         "node-a",
		Commitment:   "112233",
	}
	cases := []struct {
		name       string
		slot       SlotCheck
		commitment string
		key        ed25519.PrivateKey
		want       error
	}{
		{"no conversation", SlotCheck{Epoch: 2, Recipient: "adult-1", Node: "node-a", Commitment: "11"}, "00", priv["node-a"], ErrIncompleteSlot},
		{"no recipient", SlotCheck{Conversation: "conv-a", Epoch: 2, Node: "node-a", Commitment: "11"}, "00", priv["node-a"], ErrIncompleteSlot},
		{"no node", SlotCheck{Conversation: "conv-a", Epoch: 2, Recipient: "adult-1", Commitment: "11"}, "00", priv["node-a"], ErrIncompleteSlot},
		{"no observed commitment", SlotCheck{Conversation: "conv-a", Epoch: 2, Recipient: "adult-1", Node: "node-a"}, "00", priv["node-a"], ErrIncompleteSlot},
		{"no epoch", SlotCheck{Conversation: "conv-a", Recipient: "adult-1", Node: "node-a", Commitment: "11"}, "00", priv["node-a"], ErrNoEpoch},
		{"no published commitment", good, "", priv["node-a"], ErrNoCommitment},
		{"published commitment is not hex", good, "zz", priv["node-a"], ErrBadCommitment},
		{"observed commitment is not hex", SlotCheck{Conversation: "conv-a", Epoch: 2, Recipient: "adult-1", Node: "node-a", Commitment: "zz"}, "00", priv["node-a"], ErrBadCommitment},
		{"bad signing key", good, "00", ed25519.PrivateKey{1, 2, 3}, ErrBadKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n, ok, err := SelfCheck(c.slot, c.commitment, []string{"guardian-1"}, c.key)
			if !errors.Is(err, c.want) {
				t.Fatalf("SelfCheck error is %v, want %v", err, c.want)
			}
			if ok {
				t.Fatalf("SelfCheck reported a mismatch on a refused slot")
			}
			if n.Conversation != "" || len(n.Signature) != 0 {
				t.Fatalf("SelfCheck returned a notice on a refused slot: %+v", n)
			}
		})
	}
}

func TestG3Guardian_VerifyMismatchNoticeSortsGuardians(t *testing.T) {
	priv := g721Keyset(t, "node-a")
	n := g721MismatchNotice(t, priv["node-a"])
	reordered := n
	reordered.Guardians = []string{"guardian-1", "guardian-2"}
	if err := VerifyMismatchNotice(reordered, g721PubOf(priv["node-a"])); err != nil {
		t.Fatalf("VerifyMismatchNotice: %v", err)
	}
}

func TestG3Guardian_VerifyMismatchNoticeRefusals(t *testing.T) {
	priv := g721Keyset(t, "node-a", "node-b")
	pub := g721PubOf(priv["node-a"])
	good := g721MismatchNotice(t, priv["node-a"])
	cases := []struct {
		name   string
		mutate func(*MismatchNotice)
		want   error
	}{
		{"bad version", func(n *MismatchNotice) { n.Version = CheckVersion + 1 }, ErrBadVersion},
		{"bad kind", func(n *MismatchNotice) { n.Kind = KindRewrapEntry }, ErrBadKind},
		{"no conversation", func(n *MismatchNotice) { n.Conversation = "" }, ErrIncompleteSlot},
		{"no recipient", func(n *MismatchNotice) { n.Recipient = "" }, ErrIncompleteSlot},
		{"no node", func(n *MismatchNotice) { n.Node = "" }, ErrIncompleteSlot},
		{"no signer", func(n *MismatchNotice) { n.SignedBy = "" }, ErrIncompleteSlot},
		{"no epoch", func(n *MismatchNotice) { n.Epoch = 0 }, ErrNoEpoch},
		{"no published commitment", func(n *MismatchNotice) { n.Published = "" }, ErrIncompleteSlot},
		{"no observed commitment", func(n *MismatchNotice) { n.Observed = "" }, ErrIncompleteSlot},
		{"notice reports a matching slot", func(n *MismatchNotice) { n.Observed = n.Published }, ErrIncompleteSlot},
		{"no signature", func(n *MismatchNotice) { n.Signature = nil }, ErrBadSignature},
		{"tampered conversation", func(n *MismatchNotice) { n.Conversation = "conv-b" }, ErrBadSignature},
		{"tampered observed commitment", func(n *MismatchNotice) { n.Observed = "999999" }, ErrBadSignature},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := good
			c.mutate(&n)
			if err := VerifyMismatchNotice(n, pub); !errors.Is(err, c.want) {
				t.Fatalf("VerifyMismatchNotice error is %v, want %v", err, c.want)
			}
		})
	}
	t.Run("signed by another node", func(t *testing.T) {
		if err := VerifyMismatchNotice(good, g721PubOf(priv["node-b"])); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("VerifyMismatchNotice error is %v, want %v", err, ErrBadSignature)
		}
	})
	t.Run("short public key", func(t *testing.T) {
		if err := VerifyMismatchNotice(good, ed25519.PublicKey{1, 2, 3}); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("VerifyMismatchNotice error is %v, want %v", err, ErrBadSignature)
		}
	})
}

func TestG3Guardian_NoticeAloneTriggersNothing(t *testing.T) {
	priv := g721Keyset(t, "node-a")
	n := g721MismatchNotice(t, priv["node-a"])
	if NoticeAloneTriggers(n) {
		t.Fatalf("a mismatch notice alone must not trigger a re-wrap")
	}
	if NoticeAloneTriggers(MismatchNotice{}) {
		t.Fatalf("an empty notice must not trigger a re-wrap")
	}
}

func TestG3Guardian_ViewListedAndGuardianOf(t *testing.T) {
	priv := g721Keyset(t, "guardian-1", "guardian-2")
	v := g721View(priv)
	if !v.Listed("guardian-1") || !v.Listed("guardian-2") {
		t.Fatalf("Listed refused a listed guardian")
	}
	if v.Listed("") {
		t.Fatalf("Listed accepted the empty guardian")
	}
	if v.Listed("adult-1") {
		t.Fatalf("Listed accepted a principal that is not a guardian")
	}
	if v.Adult() {
		t.Fatalf("a conversation with guardians is not an adult conversation")
	}
	if got := v.GuardianOf("node-a"); got != "guardian-1" {
		t.Fatalf("GuardianOf is %q, want guardian-1", got)
	}
	mapped := v
	mapped.GuardianFor = func(node string) (string, bool) {
		if node == "node-b" {
			return "guardian-2", true
		}
		return "", false
	}
	if got := mapped.GuardianOf("node-b"); got != "guardian-2" {
		t.Fatalf("GuardianOf is %q, want guardian-2", got)
	}
	if got := mapped.GuardianOf("node-a"); got != "guardian-1" {
		t.Fatalf("GuardianOf fell back wrongly: %q", got)
	}
	adult := View{Conversation: "conv-a", Epoch: 1}
	if !adult.Adult() {
		t.Fatalf("a conversation with no guardians is an adult conversation")
	}
	if got := adult.GuardianOf("node-a"); got != "" {
		t.Fatalf("GuardianOf on an adult conversation is %q, want empty", got)
	}
}

func TestG3Guardian_RewrapEntryIsSignedByAGuardian(t *testing.T) {
	priv := g721Keyset(t, "guardian-1", "guardian-2")
	v := g721View(priv)
	e, err := NewRewrapEntry(v, "00AABB", "node-a", priv["guardian-1"])
	if err != nil {
		t.Fatalf("NewRewrapEntry: %v", err)
	}
	if e.Version != CheckVersion || e.Kind != KindRewrapEntry {
		t.Fatalf("NewRewrapEntry: version %d kind %q", e.Version, e.Kind)
	}
	if e.Conversation != "conv-a" || e.Epoch != 3 {
		t.Fatalf("NewRewrapEntry: %+v", e)
	}
	if e.Mismatch != "00aabb" {
		t.Fatalf("NewRewrapEntry: mismatch is %q, want 00aabb", e.Mismatch)
	}
	if e.Guardian != "guardian-1" || e.Node != "node-a" {
		t.Fatalf("NewRewrapEntry: %+v", e)
	}
	if len(e.Signature) == 0 {
		t.Fatalf("NewRewrapEntry: the entry is not signed")
	}
	if !RewrapTrigger(v, e) {
		t.Fatalf("RewrapTrigger refused a listed guardian's entry")
	}
	ok, why := RewrapTriggerWhy(v, e)
	if !ok || why != "" {
		t.Fatalf("RewrapTriggerWhy: ok=%v why=%q", ok, why)
	}
}

func TestG3Guardian_RewrapEntryUsesTheMappedGuardian(t *testing.T) {
	priv := g721Keyset(t, "guardian-1", "guardian-2")
	v := g721View(priv)
	v.GuardianFor = func(node string) (string, bool) {
		if node == "node-b" {
			return "guardian-2", true
		}
		return "", false
	}
	e, err := NewRewrapEntry(v, "00aabb", "node-b", priv["guardian-2"])
	if err != nil {
		t.Fatalf("NewRewrapEntry: %v", err)
	}
	if e.Guardian != "guardian-2" {
		t.Fatalf("NewRewrapEntry: guardian is %q, want guardian-2", e.Guardian)
	}
	if !RewrapTrigger(v, e) {
		t.Fatalf("RewrapTrigger refused the mapped guardian's entry")
	}
}

func TestG3Guardian_RewrapEntryRefusals(t *testing.T) {
	priv := g721Keyset(t, "guardian-1", "guardian-2")
	v := g721View(priv)
	cases := []struct {
		name     string
		view     View
		mismatch string
		node     string
		key      ed25519.PrivateKey
		want     error
	}{
		{"no conversation", View{Epoch: 3, Guardians: []string{"guardian-1"}}, "00", "node-a", priv["guardian-1"], ErrConversationDiff},
		{"no epoch", View{Conversation: "conv-a", Guardians: []string{"guardian-1"}}, "00", "node-a", priv["guardian-1"], ErrNoEpoch},
		{"no guardians listed", View{Conversation: "conv-a", Epoch: 3}, "00", "node-a", priv["guardian-1"], ErrNotListed},
		{"signer is not a listed guardian", View{Conversation: "conv-a", Epoch: 3, Guardians: []string{"guardian-1"}, GuardianFor: func(string) (string, bool) { return "adult-1", true }}, "00", "node-a", priv["guardian-1"], ErrNotListed},
		{"mismatch is not hex", v, "zz", "node-a", priv["guardian-1"], ErrBadCommitment},
		{"no mismatch", v, "", "node-a", priv["guardian-1"], ErrNoMismatch},
		{"no node", v, "00", "", priv["guardian-1"], ErrIncompleteSlot},
		{"bad signing key", v, "00", "node-a", ed25519.PrivateKey{1, 2, 3}, ErrBadKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, err := NewRewrapEntry(c.view, c.mismatch, c.node, c.key)
			if !errors.Is(err, c.want) {
				t.Fatalf("NewRewrapEntry error is %v, want %v", err, c.want)
			}
			if e.Conversation != "" || len(e.Signature) != 0 {
				t.Fatalf("NewRewrapEntry returned an entry on a refused slot: %+v", e)
			}
		})
	}
}

func TestG3Guardian_RewrapTriggerWhy(t *testing.T) {
	priv := g721Keyset(t, "guardian-1", "guardian-2")
	v := g721View(priv)
	good, err := NewRewrapEntry(v, "00aabb", "node-a", priv["guardian-1"])
	if err != nil {
		t.Fatalf("NewRewrapEntry: %v", err)
	}
	noKey := v
	noKey.Key = nil
	unknownKey := v
	unknownKey.Key = func(string) (ed25519.PublicKey, bool) { return nil, false }
	emptyView := View{}
	noEpochView := View{Conversation: "conv-a"}
	tampered := good
	sig := append([]byte(nil), good.Signature...)
	sig[0] ^= 0x01
	tampered.Signature = sig
	cases := []struct {
		name string
		view View
		e    RewrapEntry
		want string
	}{
		{"bad version", v, func() RewrapEntry { e := good; e.Version = CheckVersion + 1; return e }(), ErrBadVersion.Error()},
		{"bad kind", v, func() RewrapEntry { e := good; e.Kind = KindMismatchNotice; return e }(), ErrBadKind.Error()},
		{"another conversation", v, func() RewrapEntry { e := good; e.Conversation = "conv-b"; return e }(), ErrConversationDiff.Error()},
		{"view names no conversation", emptyView, good, ErrConversationDiff.Error()},
		{"view names no epoch", noEpochView, good, ErrNoEpoch.Error()},
		{"stale epoch", v, func() RewrapEntry { e := good; e.Epoch = good.Epoch + 1; return e }(), ErrEpochMismatch.Error()},
		{"no mismatch", v, func() RewrapEntry { e := good; e.Mismatch = ""; return e }(), ErrNoMismatch.Error()},
		{"no node", v, func() RewrapEntry { e := good; e.Node = ""; return e }(), ErrIncompleteSlot.Error()},
		{"unlisted guardian", v, func() RewrapEntry { e := good; e.Guardian = "adult-1"; return e }(), ErrNotListed.Error()},
		{"view carries no keys", noKey, good, ErrNoSignerKey.Error()},
		{"view knows no key for the guardian", unknownKey, good, ErrNoSignerKey.Error()},
		{"tampered entry", v, tampered, ErrBadSignature.Error()},
		{"no signature", v, func() RewrapEntry { e := good; e.Signature = nil; return e }(), ErrBadSignature.Error()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, why := RewrapTriggerWhy(c.view, c.e)
			if ok {
				t.Fatalf("RewrapTrigger accepted an entry it should refuse")
			}
			if why != c.want {
				t.Fatalf("RewrapTriggerWhy is %q, want %q", why, c.want)
			}
			if RewrapTrigger(c.view, c.e) {
				t.Fatalf("RewrapTrigger accepted an entry it should refuse")
			}
		})
	}
}

func TestG3Guardian_LinkSourceMayCarry(t *testing.T) {
	src := LinkSource{Guardians: []string{"guardian-1", "guardian-2"}, Owner: "owner-1"}
	if !src.MayCarry("owner-1") {
		t.Fatalf("the owner may carry the re-wrap")
	}
	if !src.MayCarry("guardian-1") || !src.MayCarry("guardian-2") {
		t.Fatalf("a listed guardian may carry the re-wrap")
	}
	if src.MayCarry("") {
		t.Fatalf("the empty principal may not carry the re-wrap")
	}
	if src.MayCarry("adult-1") {
		t.Fatalf("a principal that is neither owner nor guardian may not carry the re-wrap")
	}
	if src.MayCarry("guardian-3") {
		t.Fatalf("an unlisted guardian may not carry the re-wrap")
	}
}

func TestG3Guardian_GuardianRewrapIsSignedByItsCarrier(t *testing.T) {
	priv := g721Keyset(t, "owner-1", "guardian-1")
	src := LinkSource{Guardians: []string{"guardian-1"}, Owner: "owner-1"}
	r, err := NewGuardianRewrap(src, "minor-1", "guardian-2", "owner-1", "node-a", []string{"conv-b", "conv-a"}, []uint64{5, 2}, priv["owner-1"])
	if err != nil {
		t.Fatalf("NewGuardianRewrap: %v", err)
	}
	if r.Version != CheckVersion || r.Kind != KindGuardianRewrap {
		t.Fatalf("NewGuardianRewrap: version %d kind %q", r.Version, r.Kind)
	}
	if r.Minor != "minor-1" || r.NewGuardian != "guardian-2" || r.CarriedBy != "owner-1" || r.FromNode != "node-a" {
		t.Fatalf("NewGuardianRewrap: %+v", r)
	}
	if len(r.Conversations) != 2 || r.Conversations[0] != "conv-a" || r.Conversations[1] != "conv-b" {
		t.Fatalf("NewGuardianRewrap: conversations are not sorted: %v", r.Conversations)
	}
	if len(r.Epochs) != 2 || r.Epochs[0] != 5 || r.Epochs[1] != 2 {
		t.Fatalf("NewGuardianRewrap: the caller's epochs were reordered: %v", r.Epochs)
	}
	if err := VerifyGuardianRewrap(r, src, g721PubOf(priv["owner-1"])); err != nil {
		t.Fatalf("VerifyGuardianRewrap: %v", err)
	}
	byGuardian, err := NewGuardianRewrap(src, "minor-1", "guardian-2", "guardian-1", "node-a", []string{"conv-a"}, []uint64{2}, priv["guardian-1"])
	if err != nil {
		t.Fatalf("NewGuardianRewrap: %v", err)
	}
	if err := VerifyGuardianRewrap(byGuardian, src, g721PubOf(priv["guardian-1"])); err != nil {
		t.Fatalf("VerifyGuardianRewrap: %v", err)
	}
}

func TestG3Guardian_GuardianRewrapRefusals(t *testing.T) {
	priv := g721Keyset(t, "owner-1", "guardian-1")
	src := LinkSource{Guardians: []string{"guardian-1"}, Owner: "owner-1"}
	cases := []struct {
		name        string
		minor       string
		newGuardian string
		carriedBy   string
		fromNode    string
		key         ed25519.PrivateKey
		want        error
	}{
		{"no minor", "", "guardian-2", "owner-1", "node-a", priv["owner-1"], ErrBadMinor},
		{"no new guardian", "minor-1", "", "owner-1", "node-a", priv["owner-1"], ErrBadNewGuardian},
		{"no node", "minor-1", "guardian-2", "owner-1", "", priv["owner-1"], ErrIncompleteSlot},
		{"carrier is not a guardian", "minor-1", "guardian-2", "adult-1", "node-a", priv["owner-1"], ErrNotGuardianSource},
		{"carrier is empty", "minor-1", "guardian-2", "", "node-a", priv["owner-1"], ErrNotGuardianSource},
		{"new guardian is already listed", "minor-1", "guardian-1", "owner-1", "node-a", priv["owner-1"], ErrAlreadyGuardian},
		{"bad signing key", "minor-1", "guardian-2", "owner-1", "node-a", ed25519.PrivateKey{1, 2, 3}, ErrBadKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := NewGuardianRewrap(src, c.minor, c.newGuardian, c.carriedBy, c.fromNode, []string{"conv-a"}, []uint64{1}, c.key)
			if !errors.Is(err, c.want) {
				t.Fatalf("NewGuardianRewrap error is %v, want %v", err, c.want)
			}
			if r.Minor != "" || len(r.Signature) != 0 {
				t.Fatalf("NewGuardianRewrap returned a re-wrap on a refused slot: %+v", r)
			}
		})
	}
}

func TestG3Guardian_VerifyGuardianRewrapRefusals(t *testing.T) {
	priv := g721Keyset(t, "owner-1", "guardian-1", "guardian-2")
	src := LinkSource{Guardians: []string{"guardian-1"}, Owner: "owner-1"}
	good, err := NewGuardianRewrap(src, "minor-1", "guardian-2", "owner-1", "node-a", []string{"conv-a"}, []uint64{2}, priv["owner-1"])
	if err != nil {
		t.Fatalf("NewGuardianRewrap: %v", err)
	}
	pub := g721PubOf(priv["owner-1"])
	cases := []struct {
		name   string
		mutate func(*GuardianRewrap)
		want   error
	}{
		{"bad version", func(r *GuardianRewrap) { r.Version = CheckVersion + 1 }, ErrBadVersion},
		{"bad kind", func(r *GuardianRewrap) { r.Kind = KindRewrapEntry }, ErrBadKind},
		{"no minor", func(r *GuardianRewrap) { r.Minor = "" }, ErrIncompleteSlot},
		{"no new guardian", func(r *GuardianRewrap) { r.NewGuardian = "" }, ErrIncompleteSlot},
		{"no carrier", func(r *GuardianRewrap) { r.CarriedBy = "" }, ErrIncompleteSlot},
		{"no node", func(r *GuardianRewrap) { r.FromNode = "" }, ErrIncompleteSlot},
		{"no signature", func(r *GuardianRewrap) { r.Signature = nil }, ErrBadSignature},
		{"tampered minor", func(r *GuardianRewrap) { r.Minor = "minor-2" }, ErrBadSignature},
		{"tampered new guardian", func(r *GuardianRewrap) { r.NewGuardian = "guardian-3" }, ErrBadSignature},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := good
			c.mutate(&r)
			if err := VerifyGuardianRewrap(r, src, pub); !errors.Is(err, c.want) {
				t.Fatalf("VerifyGuardianRewrap error is %v, want %v", err, c.want)
			}
		})
	}
	t.Run("carrier may not carry", func(t *testing.T) {
		narrow := LinkSource{Guardians: []string{"guardian-1"}}
		if err := VerifyGuardianRewrap(good, narrow, pub); !errors.Is(err, ErrNotGuardianSource) {
			t.Fatalf("VerifyGuardianRewrap error is %v, want %v", err, ErrNotGuardianSource)
		}
	})
	t.Run("signed by another key", func(t *testing.T) {
		if err := VerifyGuardianRewrap(good, src, g721PubOf(priv["guardian-2"])); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("VerifyGuardianRewrap error is %v, want %v", err, ErrBadSignature)
		}
	})
}

func TestG3Guardian_GuardianRewrapCovers(t *testing.T) {
	priv := g721Keyset(t, "owner-1")
	src := LinkSource{Guardians: []string{"guardian-1"}, Owner: "owner-1"}
	r, err := NewGuardianRewrap(src, "minor-1", "guardian-2", "owner-1", "node-a", []string{"conv-a", "conv-b"}, []uint64{2, 5}, priv["owner-1"])
	if err != nil {
		t.Fatalf("NewGuardianRewrap: %v", err)
	}
	if !r.Covers("conv-a", 2) || !r.Covers("conv-b", 5) {
		t.Fatalf("Covers refused a conversation the re-wrap names")
	}
	if r.Covers("conv-a", 9) {
		t.Fatalf("Covers accepted an epoch the re-wrap does not name")
	}
	if r.Covers("conv-c", 2) {
		t.Fatalf("Covers accepted a conversation the re-wrap does not name")
	}
	all, err := NewGuardianRewrap(src, "minor-1", "guardian-2", "owner-1", "node-a", []string{"conv-a"}, nil, priv["owner-1"])
	if err != nil {
		t.Fatalf("NewGuardianRewrap: %v", err)
	}
	if !all.Covers("conv-a", 7) {
		t.Fatalf("a re-wrap with no epochs covers every epoch of its conversations")
	}
	if all.Covers("conv-b", 7) {
		t.Fatalf("Covers accepted a conversation the re-wrap does not name")
	}
}

func TestG3Guardian_ListVsJoinsMatching(t *testing.T) {
	priv := g721Keyset(t, "guardian-1")
	row := SlotRow{Conversation: "conv-a", Epoch: 1, Member: "adult-1"}
	c := JoinCheck{
		Conversation: "conv-a",
		Guardian:     "guardian-1",
		Node:         "node-a",
		List:         []SlotRow{row},
		Joins:        []SlotRow{row},
		Authors:      []SlotRow{row},
	}
	m, ok, err := ListVsJoins(c, priv["guardian-1"])
	if err != nil {
		t.Fatalf("ListVsJoins: %v", err)
	}
	if ok {
		t.Fatalf("ListVsJoins: a list that matches its joins must not report a mismatch")
	}
	if m.Conversation != "" || m.Guardian != "" || m.Node != "" {
		t.Fatalf("ListVsJoins: a matching list must yield a zero report, got %+v", m)
	}
	if len(m.Missing) != 0 || len(m.Extra) != 0 || len(m.Unknown) != 0 || len(m.Signature) != 0 {
		t.Fatalf("ListVsJoins: a matching list must yield a zero report, got %+v", m)
	}
}

func TestG3Guardian_ListVsJoinsReportsMissingExtraUnknown(t *testing.T) {
	priv := g721Keyset(t, "guardian-1")
	c := JoinCheck{
		Conversation: "conv-a",
		Guardian:     "guardian-1",
		Node:         "node-a",
		List: []SlotRow{
			{Conversation: "conv-a", Epoch: 1, Member: "adult-1"},
			{Conversation: "conv-a", Epoch: 1, Member: "adult-2"},
		},
		Joins: []SlotRow{
			{Conversation: "conv-a", Epoch: 1, Member: "adult-1"},
			{Conversation: "conv-a", Epoch: 1, Member: "adult-3"},
		},
		Authors: []SlotRow{
			{Conversation: "conv-a", Epoch: 1, Member: "adult-1"},
			{Conversation: "conv-a", Epoch: 1, Member: "adult-4"},
		},
	}
	m, ok, err := ListVsJoins(c, priv["guardian-1"])
	if err != nil {
		t.Fatalf("ListVsJoins: %v", err)
	}
	if !ok {
		t.Fatalf("ListVsJoins: a list that does not match must report a mismatch")
	}
	if m.Version != CheckVersion || m.Kind != KindListMismatch {
		t.Fatalf("ListVsJoins: version %d kind %q", m.Version, m.Kind)
	}
	if m.Conversation != "conv-a" || m.Guardian != "guardian-1" || m.Node != "node-a" {
		t.Fatalf("ListVsJoins: %+v", m)
	}
	// Missing is a row the decrypted list holds but no join entry covers.
	if len(m.Missing) != 1 || m.Missing[0] != (SlotRow{Conversation: "conv-a", Epoch: 1, Member: "adult-2"}) {
		t.Fatalf("ListVsJoins: missing rows are %v", m.Missing)
	}
	// Extra is a join entry the decrypted list does not hold.
	if len(m.Extra) != 1 || m.Extra[0] != (SlotRow{Conversation: "conv-a", Epoch: 1, Member: "adult-3"}) {
		t.Fatalf("ListVsJoins: extra rows are %v", m.Extra)
	}
	if len(m.Unknown) != 1 || m.Unknown[0] != (SlotRow{Conversation: "conv-a", Epoch: 1, Member: "adult-4"}) {
		t.Fatalf("ListVsJoins: unknown authors are %v", m.Unknown)
	}
	if err := VerifyListMismatch(m, g721PubOf(priv["guardian-1"])); err != nil {
		t.Fatalf("VerifyListMismatch: %v", err)
	}
}

func TestG3Guardian_ListVsJoinsRefusals(t *testing.T) {
	priv := g721Keyset(t, "guardian-1")
	good := JoinCheck{
		Conversation: "conv-a",
		Guardian:     "guardian-1",
		Node:         "node-a",
		List:         []SlotRow{{Conversation: "conv-a", Epoch: 1, Member: "adult-1"}},
		Joins:        []SlotRow{},
	}
	cases := []struct {
		name string
		c    JoinCheck
		key  ed25519.PrivateKey
		want error
	}{
		{"no conversation", JoinCheck{Guardian: "guardian-1", Node: "node-a"}, priv["guardian-1"], ErrIncompleteSlot},
		{"no guardian", JoinCheck{Conversation: "conv-a", Node: "node-a"}, priv["guardian-1"], ErrIncompleteSlot},
		{"no node", JoinCheck{Conversation: "conv-a", Guardian: "guardian-1"}, priv["guardian-1"], ErrIncompleteSlot},
		{"list row with no conversation", JoinCheck{Conversation: "conv-a", Guardian: "guardian-1", Node: "node-a", List: []SlotRow{{Epoch: 1, Member: "adult-1"}}}, priv["guardian-1"], ErrIncompleteSlot},
		{"list row with no member", JoinCheck{Conversation: "conv-a", Guardian: "guardian-1", Node: "node-a", List: []SlotRow{{Conversation: "conv-a", Epoch: 1}}}, priv["guardian-1"], ErrIncompleteSlot},
		{"join row with no conversation", JoinCheck{Conversation: "conv-a", Guardian: "guardian-1", Node: "node-a", Joins: []SlotRow{{Epoch: 1, Member: "adult-1"}}}, priv["guardian-1"], ErrIncompleteSlot},
		{"join row with no member", JoinCheck{Conversation: "conv-a", Guardian: "guardian-1", Node: "node-a", Joins: []SlotRow{{Conversation: "conv-a", Epoch: 1}}}, priv["guardian-1"], ErrIncompleteSlot},
		{"author row with no member", JoinCheck{Conversation: "conv-a", Guardian: "guardian-1", Node: "node-a", Authors: []SlotRow{{Conversation: "conv-a", Epoch: 1}}}, priv["guardian-1"], ErrIncompleteSlot},
		{"bad signing key", good, ed25519.PrivateKey{1, 2, 3}, ErrBadKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, ok, err := ListVsJoins(c.c, c.key)
			if !errors.Is(err, c.want) {
				t.Fatalf("ListVsJoins error is %v, want %v", err, c.want)
			}
			if ok {
				t.Fatalf("ListVsJoins reported a mismatch on a refused check")
			}
			if m.Conversation != "" || len(m.Signature) != 0 {
				t.Fatalf("ListVsJoins returned a report on a refused check: %+v", m)
			}
		})
	}
}

func TestG3Guardian_VerifyListMismatchRefusals(t *testing.T) {
	priv := g721Keyset(t, "guardian-1", "guardian-2")
	c := JoinCheck{
		Conversation: "conv-a",
		Guardian:     "guardian-1",
		Node:         "node-a",
		List:         []SlotRow{{Conversation: "conv-a", Epoch: 1, Member: "adult-1"}},
	}
	good, ok, err := ListVsJoins(c, priv["guardian-1"])
	if err != nil || !ok {
		t.Fatalf("ListVsJoins: ok=%v err=%v", ok, err)
	}
	pub := g721PubOf(priv["guardian-1"])
	cases := []struct {
		name   string
		mutate func(*ListMismatch)
		want   error
	}{
		{"bad version", func(m *ListMismatch) { m.Version = CheckVersion + 1 }, ErrBadVersion},
		{"bad kind", func(m *ListMismatch) { m.Kind = KindDropReport }, ErrBadKind},
		{"no conversation", func(m *ListMismatch) { m.Conversation = "" }, ErrIncompleteSlot},
		{"no guardian", func(m *ListMismatch) { m.Guardian = "" }, ErrIncompleteSlot},
		{"no node", func(m *ListMismatch) { m.Node = "" }, ErrIncompleteSlot},
		{"report names nothing", func(m *ListMismatch) { m.Missing = nil; m.Extra = nil; m.Unknown = nil }, ErrIncompleteSlot},
		{"no signature", func(m *ListMismatch) { m.Signature = nil }, ErrBadSignature},
		{"tampered missing row", func(m *ListMismatch) { m.Missing[0].Member = "adult-9" }, ErrBadSignature},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := good
			c.mutate(&m)
			if err := VerifyListMismatch(m, pub); !errors.Is(err, c.want) {
				t.Fatalf("VerifyListMismatch error is %v, want %v", err, c.want)
			}
		})
	}
	t.Run("signed by another key", func(t *testing.T) {
		if err := VerifyListMismatch(good, g721PubOf(priv["guardian-2"])); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("VerifyListMismatch error is %v, want %v", err, ErrBadSignature)
		}
	})
}

func TestG3Guardian_RotateAllowed(t *testing.T) {
	p := Policy{
		Conversation: "conv-a",
		Epoch:        3,
		Minor:        "minor-1",
		Guardians:    []string{"guardian-1"},
	}
	if !RotateAllowed(p, PolicyEntry{Conversation: "conv-a", Author: "minor-1"}) {
		t.Fatalf("the minor may rotate its own conversation")
	}
	if !RotateAllowed(p, PolicyEntry{Conversation: "conv-a", Author: "guardian-1"}) {
		t.Fatalf("a listed guardian may rotate the epoch")
	}
	if RotateAllowed(p, PolicyEntry{Conversation: "conv-a", Author: "adult-1"}) {
		t.Fatalf("a participant that is not the minor or a guardian may not rotate")
	}
	if RotateAllowed(p, PolicyEntry{Conversation: "conv-b", Author: "minor-1"}) {
		t.Fatalf("an entry for another conversation may not rotate")
	}
	if RotateAllowed(p, PolicyEntry{Conversation: "conv-a", Author: ""}) {
		t.Fatalf("an entry with no author may not rotate")
	}
	if RotateAllowed(Policy{Conversation: ""}, PolicyEntry{Conversation: "", Author: "adult-1"}) {
		t.Fatalf("a policy with no conversation may not rotate")
	}
	adult := Policy{Conversation: "conv-a", Epoch: 3}
	if !RotateAllowed(adult, PolicyEntry{Conversation: "conv-a", Author: "adult-1"}) {
		t.Fatalf("in an adult conversation any participant may rotate")
	}
	if RotateAllowed(adult, PolicyEntry{Conversation: "conv-a", Author: ""}) {
		t.Fatalf("an entry with no author may not rotate")
	}
}

func TestG3Guardian_Enforce(t *testing.T) {
	p := Policy{
		Conversation: "conv-a",
		Epoch:        3,
		Minor:        "minor-1",
		Guardians:    []string{"guardian-1"},
		Allowed:      []string{"adult-1"},
	}
	accepted := Enforcement{Accept: true}
	if got := Enforce(p, PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "adult-1", Hash: "h-1"}); got != accepted {
		t.Fatalf("Enforce on an allowed author is %+v, want %+v", got, accepted)
	}
	if got := Enforce(p, PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "guardian-1", Hash: "h-2"}); got != accepted {
		t.Fatalf("Enforce on a listed guardian is %+v, want %+v", got, accepted)
	}
	if got := Enforce(p, PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "minor-1", Hash: "h-3"}); got != accepted {
		t.Fatalf("Enforce on the minor is %+v, want %+v", got, accepted)
	}
	dropped := Enforce(p, PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "adult-2", Hash: "h-4"})
	if !dropped.Drop || !dropped.Report || !dropped.Refuse || dropped.Accept {
		t.Fatalf("Enforce on a disallowed author is %+v", dropped)
	}
	if dropped.Reason != ReasonDisallowed {
		t.Fatalf("Enforce reason is %q, want %q", dropped.Reason, ReasonDisallowed)
	}
	foreign := Enforce(p, PolicyEntry{Conversation: "conv-b", Epoch: 3, Author: "adult-1", Hash: "h-5"})
	if !foreign.Drop || !foreign.Report || !foreign.Refuse || foreign.Reason != ReasonForeign {
		t.Fatalf("Enforce on another conversation is %+v", foreign)
	}
	noEpoch := Enforce(Policy{Conversation: "conv-a"}, PolicyEntry{Conversation: "conv-a", Author: "adult-1", Hash: "h-6"})
	if !noEpoch.Drop || !noEpoch.Report || !noEpoch.Refuse || noEpoch.Reason != ReasonNoEpoch {
		t.Fatalf("Enforce with no epoch is %+v", noEpoch)
	}
	stale := Enforce(p, PolicyEntry{Conversation: "conv-a", Epoch: 2, Author: "adult-1", Hash: "h-7"})
	if !stale.Drop || !stale.Report || !stale.Refuse || stale.Reason != ReasonStaleEpoch {
		t.Fatalf("Enforce on a stale epoch is %+v", stale)
	}
	if got := Enforce(Policy{}, PolicyEntry{Conversation: "conv-a", Author: "adult-1"}); got.Reason != ReasonForeign {
		t.Fatalf("Enforce with no policy conversation is %+v", got)
	}
}

func TestG3Guardian_DropReportIsSigned(t *testing.T) {
	priv := g721Keyset(t, "node-a", "node-b")
	p := Policy{
		Conversation: "conv-a",
		Epoch:        3,
		Minor:        "minor-1",
		Guardians:    []string{"guardian-1"},
		Allowed:      []string{"adult-1"},
	}
	e := PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "adult-2", Hash: "h-1"}
	en := Enforce(p, e)
	r, err := NewDropReport("node-a", p, e, en, priv["node-a"])
	if err != nil {
		t.Fatalf("NewDropReport: %v", err)
	}
	if r.Version != CheckVersion || r.Kind != KindDropReport {
		t.Fatalf("NewDropReport: version %d kind %q", r.Version, r.Kind)
	}
	if r.Conversation != "conv-a" || r.Epoch != 3 || r.Entry != "h-1" {
		t.Fatalf("NewDropReport: %+v", r)
	}
	if r.Author != "adult-2" || r.Reason != ReasonDisallowed || r.Node != "node-a" {
		t.Fatalf("NewDropReport: %+v", r)
	}
	if err := VerifyDropReport(r, g721PubOf(priv["node-a"])); err != nil {
		t.Fatalf("VerifyDropReport: %v", err)
	}
	foreign := Enforce(p, PolicyEntry{Conversation: "conv-b", Epoch: 3, Author: "adult-1", Hash: "h-2"})
	fr, err := NewDropReport("node-a", p, PolicyEntry{Conversation: "conv-b", Epoch: 3, Author: "adult-1", Hash: "h-2"}, foreign, priv["node-a"])
	if err != nil {
		t.Fatalf("NewDropReport: %v", err)
	}
	if fr.Reason != ReasonForeign {
		t.Fatalf("NewDropReport reason is %q, want %q", fr.Reason, ReasonForeign)
	}
	if err := VerifyDropReport(fr, g721PubOf(priv["node-a"])); err != nil {
		t.Fatalf("VerifyDropReport: %v", err)
	}
}

func TestG3Guardian_DropReportRefusals(t *testing.T) {
	priv := g721Keyset(t, "node-a")
	// A minor's conversation with a listed guardian, so an entry by a
	// participant outside the minor, the guardians and the allowed list is
	// genuinely dropped and the report path is exercised.
	p := Policy{
		Conversation: "conv-a",
		Epoch:        3,
		Minor:        "minor-1",
		Guardians:    []string{"guardian-1"},
		Allowed:      []string{"adult-1"},
	}
	e := PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "adult-2", Hash: "h-1"}
	dropped := Enforce(p, e)
	if !dropped.Drop {
		t.Fatalf("the fixture entry must be dropped, got %+v", dropped)
	}
	accepted := Enforce(p, PolicyEntry{Conversation: "conv-a", Epoch: 3, Author: "adult-1", Hash: "h-0"})
	if !accepted.Accept {
		t.Fatalf("the fixture allowed entry must be accepted, got %+v", accepted)
	}
	cases := []struct {
		name string
		node string
		p    Policy
		e    PolicyEntry
		en   Enforcement
		key  ed25519.PrivateKey
		want error
	}{
		{"no node", "", p, e, dropped, priv["node-a"], ErrIncompleteSlot},
		{"nothing was dropped", "node-a", p, e, accepted, priv["node-a"], ErrIncompleteSlot},
		{"bad signing key", "node-a", p, e, dropped, ed25519.PrivateKey{1, 2, 3}, ErrBadKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := NewDropReport(c.node, c.p, c.e, c.en, c.key)
			if !errors.Is(err, c.want) {
				t.Fatalf("NewDropReport error is %v, want %v", err, c.want)
			}
			if r.Node != "" || len(r.Signature) != 0 {
				t.Fatalf("NewDropReport returned a report on a refused slot: %+v", r)
			}
		})
	}
	good, err := NewDropReport("node-a", p, e, dropped, priv["node-a"])
	if err != nil {
		t.Fatalf("NewDropReport: %v", err)
	}
	pub := g721PubOf(priv["node-a"])
	cases2 := []struct {
		name   string
		mutate func(*DropReport)
		want   error
	}{
		{"bad version", func(r *DropReport) { r.Version = CheckVersion + 1 }, ErrBadVersion},
		{"bad kind", func(r *DropReport) { r.Kind = KindMismatchNotice }, ErrBadKind},
		{"no node", func(r *DropReport) { r.Node = "" }, ErrIncompleteSlot},
		{"no reason", func(r *DropReport) { r.Reason = "" }, ErrIncompleteSlot},
		{"no signature", func(r *DropReport) { r.Signature = nil }, ErrBadSignature},
		{"tampered entry", func(r *DropReport) { r.Entry = "h-9" }, ErrBadSignature},
		{"tampered reason", func(r *DropReport) { r.Reason = ReasonForeign }, ErrBadSignature},
	}
	for _, c := range cases2 {
		t.Run(c.name, func(t *testing.T) {
			r := good
			c.mutate(&r)
			if err := VerifyDropReport(r, pub); !errors.Is(err, c.want) {
				t.Fatalf("VerifyDropReport error is %v, want %v", err, c.want)
			}
		})
	}
	t.Run("signed by another node", func(t *testing.T) {
		other := g721Priv(t)
		if err := VerifyDropReport(good, g721PubOf(other)); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("VerifyDropReport error is %v, want %v", err, ErrBadSignature)
		}
	})
}
