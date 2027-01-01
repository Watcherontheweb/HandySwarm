package convlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/contentcrypto"
	"skeinworks/shim/internal/node/netsim"
)

// Synthetic identities only (CONTRACTS 6 and 11).

func innerTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed")
	}
	return priv
}

func innerTestPub(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

func innerTestNonce(t *testing.T) [contentcrypto.NonceSize]byte {
	t.Helper()
	var n [contentcrypto.NonceSize]byte
	if _, err := rand.Read(n[:]); err != nil {
		t.Fatalf("nonce generation failed")
	}
	return n
}

func innerTestKeyBytes(t *testing.T) [contentcrypto.KeySize]byte {
	t.Helper()
	var k [contentcrypto.KeySize]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatalf("key generation failed")
	}
	return k
}

func innerTestInner(author string, sessionPub ed25519.PublicKey, seq uint64) Inner {
	return Inner{
		V:          InnerVersion,
		Author:     author,
		SessionPub: sessionPub,
		ClaimedMs:  int64(seq),
		Body:       faultInnerBody(author, seq),
	}
}

func innerTestCert(author string, sessionPub ed25519.PublicKey) InnerCert {
	return InnerCert{Principal: author, SessionPub: sessionPub}
}

func innerTestAuthority(certs ...InnerCert) InnerAuthority {
	by := map[string]InnerCert{}
	for _, c := range certs {
		by[c.Principal] = c
	}
	return InnerAuthorityFunc(func(principal string) (InnerCert, bool) {
		c, ok := by[principal]
		return c, ok
	})
}

// innerTestEntry builds a projection entry whose inner signature the author's
// session key really made.
func innerTestEntry(t *testing.T, sessionPriv ed25519.PrivateKey, author, epochKey string, seq uint64, parents ...string) FaultEntry {
	t.Helper()
	pub := innerTestPub(sessionPriv)
	in := innerTestInner(author, pub, seq)
	sig, err := SignInner(in, sessionPriv)
	if err != nil {
		t.Fatalf("inner signature failed")
	}
	e, err := SealFaultEntry(FaultEntry{
		Seq:        seq,
		EpochKey:   epochKey,
		Parents:    parents,
		Author:     author,
		SessionPub: pub,
		InnerSig:   sig,
	})
	if err != nil {
		t.Fatalf("sealing the entry failed")
	}
	return e
}

// innerTestForgedEntry builds a projection entry whose inner signature was made
// by a key that is not the author's session key: the node forged the author.
func innerTestForgedEntry(t *testing.T, forgerPriv ed25519.PrivateKey, author, epochKey string, seq uint64, parents ...string) FaultEntry {
	t.Helper()
	claimed := innerTestPub(innerTestKey(t))
	in := innerTestInner(author, claimed, seq)
	sig, err := SignInner(in, forgerPriv)
	if err != nil {
		t.Fatalf("inner signature failed")
	}
	e, err := SealFaultEntry(FaultEntry{
		Seq:        seq,
		EpochKey:   epochKey,
		Parents:    parents,
		Author:     author,
		SessionPub: claimed,
		InnerSig:   sig,
	})
	if err != nil {
		t.Fatalf("sealing the entry failed")
	}
	return e
}

func innerTestNotice(t *testing.T, key [contentcrypto.KeySize]byte, entryHash, epochKey, accuser string) FaultNotice {
	t.Helper()
	fn, err := EncryptNotice(key, Notice{
		V:        FaultNoticeVersion,
		Entry:    entryHash,
		EpochKey: epochKey,
		Accuser:  accuser,
		Reason:   "the inner signature is not the author's",
	}, rand.Reader)
	if err != nil {
		t.Fatalf("encrypting the notice failed")
	}
	return fn
}

func innerTestHash(t *testing.T, p *Projection) string {
	t.Helper()
	h, err := p.StateHash()
	if err != nil {
		t.Fatalf("projection state hash failed")
	}
	return h
}

func TestG3Inner_InnerSignatureRequired(t *testing.T) {
	session := innerTestKey(t)
	pub := innerTestPub(session)
	auth := innerTestAuthority(innerTestCert("adult-1", pub))

	in := innerTestInner("adult-1", pub, 1)
	if err := VerifyInner(in, Signature{}, innerTestCert("adult-1", pub)); !errors.Is(err, ErrInnerMissing) {
		t.Fatalf("an entry with no inner signature must be refused, got %v", err)
	}

	e := innerTestEntry(t, session, "adult-1", "epoch-a", 1)
	e.InnerSig = Signature{}
	p := NewProjection()
	if err := p.Accept(e, auth); !errors.Is(err, ErrInnerMissing) {
		t.Fatalf("an entry whose inner signature the browser did not make must be refused, got %v", err)
	}
	if len(p.Entries()) != 0 {
		t.Fatalf("a refused entry must not be stored")
	}
}

func TestG3Inner_NodeCannotForgeHuman(t *testing.T) {
	session := innerTestKey(t)
	nodeKey := innerTestKey(t)
	epochKey := innerTestKey(t)
	pub := innerTestPub(session)
	auth := innerTestAuthority(innerTestCert("adult-1", pub))
	in := innerTestInner("adult-1", pub, 1)

	for name, priv := range map[string]ed25519.PrivateKey{"node": nodeKey, "epoch": epochKey} {
		forged, err := SignInner(in, priv)
		if err != nil {
			t.Fatalf("forging with the %s key failed", name)
		}
		if err := VerifyInner(in, forged, innerTestCert("adult-1", pub)); !errors.Is(err, ErrInnerSignature) {
			t.Fatalf("a %s key must not pass as the human, got %v", name, err)
		}
	}

	forged := innerTestForgedEntry(t, nodeKey, "adult-1", "epoch-a", 1)
	p := NewProjection()
	if err := p.Accept(forged, auth); !errors.Is(err, ErrInnerSignature) {
		t.Fatalf("a forged inner signature must be refused, got %v", err)
	}
	if len(p.Entries()) != 0 {
		t.Fatalf("a forged entry must not be stored")
	}
}

func TestG3Inner_UnknownAuthorRefused(t *testing.T) {
	session := innerTestKey(t)
	e := innerTestEntry(t, session, "adult-1", "epoch-a", 1)
	p := NewProjection()
	if err := p.Accept(e, innerTestAuthority()); !errors.Is(err, ErrNoSessionCert) {
		t.Fatalf("an author with no session certificate must be refused, got %v", err)
	}
	if len(p.Entries()) != 0 {
		t.Fatalf("a refused entry must not be stored")
	}
}

func TestG3Inner_CertKeyMismatchRefused(t *testing.T) {
	session := innerTestKey(t)
	other := innerTestKey(t)
	auth := innerTestAuthority(innerTestCert("adult-1", innerTestPub(other)))
	e := innerTestEntry(t, session, "adult-1", "epoch-a", 1)
	p := NewProjection()
	if err := p.Accept(e, auth); !errors.Is(err, ErrSessionKeyMismatch) {
		t.Fatalf("a claimed session key that is not the certified one must be refused, got %v", err)
	}
	if len(p.Entries()) != 0 {
		t.Fatalf("a refused entry must not be stored")
	}
}

func TestG3Inner_SealedContentRoundTrip(t *testing.T) {
	session := innerTestKey(t)
	pub := innerTestPub(session)
	key := innerTestKeyBytes(t)
	in := innerTestInner("adult-1", pub, 3)
	sig, err := SignInner(in, session)
	if err != nil {
		t.Fatalf("inner signature failed")
	}
	sealed, err := SealContent(2, key, innerTestNonce(t), in, sig, []byte("epoch-2"))
	if err != nil {
		t.Fatalf("sealing failed")
	}
	gotIn, gotSig, err := sealed.OpenContent(key)
	if err != nil {
		t.Fatalf("opening failed")
	}
	if gotIn.Author != in.Author || gotIn.ClaimedMs != in.ClaimedMs {
		t.Fatalf("the sealed inner plaintext did not survive the round trip")
	}
	if err := VerifyInner(gotIn, gotSig, innerTestCert("adult-1", pub)); err != nil {
		t.Fatalf("the inner signature inside the ciphertext did not verify")
	}
}

func TestG3Inner_SealedContentTamperRefused(t *testing.T) {
	session := innerTestKey(t)
	pub := innerTestPub(session)
	key := innerTestKeyBytes(t)
	in := innerTestInner("adult-1", pub, 3)
	sig, err := SignInner(in, session)
	if err != nil {
		t.Fatalf("inner signature failed")
	}
	sealed, err := SealContent(2, key, innerTestNonce(t), in, sig, []byte("epoch-2"))
	if err != nil {
		t.Fatalf("sealing failed")
	}
	if _, _, err := sealed.OpenContentAs(key, []byte("epoch-3")); !errors.Is(err, ErrInnerTamper) {
		t.Fatalf("sealed content moved to another slot must not open, got %v", err)
	}
	bad := sealed
	if len(bad.Ciphertext) > 0 {
		bad.Ciphertext[len(bad.Ciphertext)-1] ^= 0x01
	}
	if _, _, err := bad.OpenContent(key); !errors.Is(err, ErrInnerTamper) {
		t.Fatalf("tampered sealed content must not open, got %v", err)
	}
}

func TestG3Inner_TrueFaultQuarantinesFromEntryOnward(t *testing.T) {
	session := innerTestKey(t)
	nodeKey := innerTestKey(t)
	key := innerTestKeyBytes(t)

	p := NewProjection()
	if err := p.Add(innerTestEntry(t, session, "adult-1", "epoch-a", 1)); err != nil {
		t.Fatalf("storing the first entry failed")
	}
	faulty := innerTestForgedEntry(t, nodeKey, "adult-1", "epoch-a", 2)
	if err := p.Add(faulty); err != nil {
		t.Fatalf("storing the arrived entry failed")
	}

	notice := innerTestNotice(t, key, faulty.Hash, "epoch-a", "node-b")
	res, err := p.VerifyFault(notice, key)
	if err != nil {
		t.Fatalf("verifying the fault failed")
	}
	if !res.True || !res.Quarantined {
		t.Fatalf("a true fault must quarantine, got %+v", res)
	}
	q, ok := p.Quarantined("epoch-a")
	if !ok {
		t.Fatalf("the epoch signing key must be quarantined")
	}
	if q.From != faulty.Hash || q.Seq != faulty.Seq {
		t.Fatalf("the quarantine must start at the faulty entry")
	}
	if len(p.Dropped()) != 1 || p.Dropped()[0] != faulty.Hash {
		t.Fatalf("the faulty entry must be dropped, got %v", p.Dropped())
	}
	if len(p.FalseFaults()) != 0 {
		t.Fatalf("a true fault must not be recorded as a false accusation")
	}
}

func TestG3Inner_EarlierEntriesStay(t *testing.T) {
	session := innerTestKey(t)
	nodeKey := innerTestKey(t)
	key := innerTestKeyBytes(t)

	p := NewProjection()
	first := innerTestEntry(t, session, "adult-1", "epoch-a", 1)
	second := innerTestEntry(t, session, "adult-1", "epoch-a", 2)
	if err := p.Add(first); err != nil {
		t.Fatalf("storing the first entry failed")
	}
	if err := p.Add(second); err != nil {
		t.Fatalf("storing the second entry failed")
	}
	faulty := innerTestForgedEntry(t, nodeKey, "adult-1", "epoch-a", 3)
	if err := p.Add(faulty); err != nil {
		t.Fatalf("storing the arrived entry failed")
	}

	notice := innerTestNotice(t, key, faulty.Hash, "epoch-a", "node-b")
	if _, err := p.VerifyFault(notice, key); err != nil {
		t.Fatalf("verifying the fault failed")
	}
	if _, ok := p.Entry(first.Hash); !ok {
		t.Fatalf("an earlier valid entry must stay")
	}
	if _, ok := p.Entry(second.Hash); !ok {
		t.Fatalf("an earlier valid entry must stay")
	}
	if len(p.Dropped()) != 1 {
		t.Fatalf("only the faulty entry and its descendants may be dropped, got %v", p.Dropped())
	}
}

func TestG3Inner_DescendantsByQuarantinedKeyDropped(t *testing.T) {
	session := innerTestKey(t)
	nodeKey := innerTestKey(t)
	key := innerTestKeyBytes(t)

	p := NewProjection()
	root := innerTestEntry(t, session, "adult-1", "epoch-a", 1)
	if err := p.Add(root); err != nil {
		t.Fatalf("storing the root failed")
	}
	faulty := innerTestForgedEntry(t, nodeKey, "adult-1", "epoch-a", 2, root.Hash)
	if err := p.Add(faulty); err != nil {
		t.Fatalf("storing the faulty entry failed")
	}
	child := innerTestEntry(t, session, "adult-2", "epoch-a", 3, faulty.Hash)
	if err := p.Add(child); err != nil {
		t.Fatalf("storing the child failed")
	}
	other := innerTestEntry(t, session, "adult-2", "epoch-b", 4, root.Hash)
	if err := p.Add(other); err != nil {
		t.Fatalf("storing the entry by another key failed")
	}

	notice := innerTestNotice(t, key, faulty.Hash, "epoch-a", "node-b")
	res, err := p.VerifyFault(notice, key)
	if err != nil {
		t.Fatalf("verifying the fault failed")
	}
	if len(res.Dropped) != 2 {
		t.Fatalf("the faulty entry and its descendant by that key must be dropped, got %v", res.Dropped)
	}
	if _, ok := p.Entry(child.Hash); ok {
		t.Fatalf("a causal descendant by the quarantined key must be dropped")
	}
	if _, ok := p.Entry(other.Hash); !ok {
		t.Fatalf("an entry by another epoch signing key must stay")
	}
}

func TestG3Inner_FalseFaultFailsAndIsRecorded(t *testing.T) {
	session := innerTestKey(t)
	key := innerTestKeyBytes(t)

	p := NewProjection()
	good := innerTestEntry(t, session, "adult-1", "epoch-a", 1)
	if err := p.Add(good); err != nil {
		t.Fatalf("storing the entry failed")
	}
	before := innerTestHash(t, p)

	notice := innerTestNotice(t, key, good.Hash, "epoch-a", "node-b")
	res, err := p.VerifyFault(notice, key)
	if err != nil {
		t.Fatalf("verifying the fault failed")
	}
	if res.True || res.Quarantined {
		t.Fatalf("a false accusation must not quarantine, got %+v", res)
	}
	if _, ok := p.Quarantined("epoch-a"); ok {
		t.Fatalf("a false accusation must not quarantine the key")
	}
	if len(p.Dropped()) != 0 {
		t.Fatalf("a false accusation must drop nothing, got %v", p.Dropped())
	}
	if _, ok := p.Entry(good.Hash); !ok {
		t.Fatalf("a false accusation must change nothing else")
	}
	if len(p.FalseFaults()) != 1 {
		t.Fatalf("a false accusation must be recorded, got %d", len(p.FalseFaults()))
	}
	if p.FalseFaults()[0].Notice.Entry != good.Hash {
		t.Fatalf("the recorded accusation must name the accused entry")
	}
	if innerTestHash(t, p) == before {
		t.Fatalf("the recorded accusation must show in the projection state")
	}
}

func TestG3Inner_FaultOnUnknownEntryIsRecorded(t *testing.T) {
	key := innerTestKeyBytes(t)
	p := NewProjection()
	notice := innerTestNotice(t, key, strings.Repeat("00", 32), "epoch-a", "node-b")
	res, err := p.VerifyFault(notice, key)
	if err != nil {
		t.Fatalf("verifying the fault failed")
	}
	if res.True {
		t.Fatalf("an accusation about an entry nobody holds must fail")
	}
	if len(p.FalseFaults()) != 1 {
		t.Fatalf("a failed accusation must be recorded")
	}
	if len(p.Quarantines()) != 0 {
		t.Fatalf("a failed accusation must quarantine nothing")
	}
}

func TestG3Inner_AccusedKeyMismatchIsFalse(t *testing.T) {
	session := innerTestKey(t)
	key := innerTestKeyBytes(t)
	p := NewProjection()
	good := innerTestEntry(t, session, "adult-1", "epoch-a", 1)
	if err := p.Add(good); err != nil {
		t.Fatalf("storing the entry failed")
	}
	notice := innerTestNotice(t, key, good.Hash, "epoch-b", "node-b")
	res, err := p.VerifyFault(notice, key)
	if err != nil {
		t.Fatalf("verifying the fault failed")
	}
	if res.True {
		t.Fatalf("an accusation about the wrong key must fail")
	}
	if len(p.FalseFaults()) != 1 {
		t.Fatalf("a failed accusation must be recorded")
	}
	if len(p.Quarantines()) != 0 {
		t.Fatalf("a failed accusation must quarantine nothing")
	}
}

func TestG3Inner_NoticeMustDecrypt(t *testing.T) {
	key := innerTestKeyBytes(t)
	other := innerTestKeyBytes(t)
	nodeKey := innerTestKey(t)

	p := NewProjection()
	faulty := innerTestForgedEntry(t, nodeKey, "adult-1", "epoch-a", 1)
	if err := p.Add(faulty); err != nil {
		t.Fatalf("storing the arrived entry failed")
	}
	notice := innerTestNotice(t, other, faulty.Hash, "epoch-a", "node-b")
	if _, err := p.VerifyFault(notice, key); !errors.Is(err, ErrBadNotice) {
		t.Fatalf("a notice that does not decrypt under the verifier's own epoch key must be refused, got %v", err)
	}
	if len(p.Quarantines()) != 0 {
		t.Fatalf("a notice that does not decrypt must quarantine nothing")
	}
	if len(p.FalseFaults()) != 0 {
		t.Fatalf("a notice that does not decrypt must record nothing")
	}
	short := FaultNotice{Entry: faulty.Hash, EncryptedNotice: []byte{1, 2, 3}}
	if _, err := p.VerifyFault(short, key); !errors.Is(err, ErrBadNotice) {
		t.Fatalf("a truncated notice must be refused, got %v", err)
	}
}

func TestG3Inner_SendsUnderQuarantinedKeyRefused(t *testing.T) {
	session := innerTestKey(t)
	nodeKey := innerTestKey(t)
	key := innerTestKeyBytes(t)

	p := NewProjection()
	faulty := innerTestForgedEntry(t, nodeKey, "adult-1", "epoch-a", 2)
	if err := p.Add(faulty); err != nil {
		t.Fatalf("storing the arrived entry failed")
	}
	notice := innerTestNotice(t, key, faulty.Hash, "epoch-a", "node-b")
	if _, err := p.VerifyFault(notice, key); err != nil {
		t.Fatalf("verifying the fault failed")
	}

	if err := p.CanSend("epoch-a"); !errors.Is(err, ErrQuarantinedKey) {
		t.Fatalf("a send under a quarantined key must be refused, got %v", err)
	}
	after := innerTestEntry(t, session, "adult-1", "epoch-a", 3)
	if err := p.Add(after); !errors.Is(err, ErrQuarantinedKey) {
		t.Fatalf("a new send under a quarantined key must be refused, got %v", err)
	}
	rotated := innerTestEntry(t, session, "adult-1", "epoch-c", 3)
	if err := p.Add(rotated); err != nil {
		t.Fatalf("a send under a rotated key must be allowed, got %v", err)
	}
	if err := p.CanSend("epoch-c"); err != nil {
		t.Fatalf("a send under a rotated key must be allowed, got %v", err)
	}
}

func TestG3Inner_DuplicateEntryRefused(t *testing.T) {
	session := innerTestKey(t)
	p := NewProjection()
	e := innerTestEntry(t, session, "adult-1", "epoch-a", 1)
	if err := p.Add(e); err != nil {
		t.Fatalf("storing the entry failed")
	}
	if err := p.Add(e); !errors.Is(err, ErrDuplicateFaultEntry) {
		t.Fatalf("a duplicate entry hash must be refused, got %v", err)
	}
}

func TestG3Inner_BadEntryHashRefused(t *testing.T) {
	session := innerTestKey(t)
	p := NewProjection()
	e := innerTestEntry(t, session, "adult-1", "epoch-a", 1)
	e.Hash = strings.Repeat("ab", 32)
	if err := p.Add(e); !errors.Is(err, ErrBadFaultEntry) {
		t.Fatalf("an entry whose hash does not match its bytes must be refused, got %v", err)
	}
}

func TestG3Inner_ThreeNode(t *testing.T) {
	netsim.ThreeNode(t, func(n *netsim.Net) {
		ids := n.IDs()
		if len(ids) != 3 {
			t.Fatalf("expected three nodes, got %d", len(ids))
		}
		shared := threeNodeShared(t)
		want := ""
		for _, id := range ids {
			got := threeNodeFold(t, shared, int64(len(want))+1)
			if want == "" {
				want = got
				continue
			}
			if got != want {
				t.Fatalf("node %s folded to a different state hash", id)
			}
			if rebuilt := threeNodeRebuild(t, shared); rebuilt != want {
				t.Fatalf("a rebuild from genesis on %s landed on a different state hash", id)
			}
		}
	})
}

func threeNodeShared(t *testing.T) []FaultEntry {
	t.Helper()
	session := innerTestKey(t)
	nodeKey := innerTestKey(t)
	adult2 := innerTestKey(t)

	root := innerTestEntry(t, session, "adult-1", "epoch-a", 1)
	faulty := innerTestForgedEntry(t, nodeKey, "adult-1", "epoch-a", 2, root.Hash)
	child := innerTestEntry(t, adult2, "adult-2", "epoch-a", 3, faulty.Hash)
	other := innerTestEntry(t, adult2, "adult-2", "epoch-b", 4, root.Hash)
	return []FaultEntry{root, faulty, child, other}
}

// threeNodeNotices keeps one sealed notice per accused entry: encrypting a notice draws a fresh nonce, and every node
// of the three-node run must fold the same notice bytes.
var threeNodeNotices = map[string]FaultNotice{}

func threeNodeNotice(t *testing.T, shared []FaultEntry) (FaultNotice, [contentcrypto.KeySize]byte) {
	t.Helper()
	var key [contentcrypto.KeySize]byte
	for i := range key {
		key[i] = byte(0x40 + i)
	}
	fn, ok := threeNodeNotices[shared[1].Hash]
	if !ok {
		fn = innerTestNotice(t, key, shared[1].Hash, "epoch-a", "node-b")
		threeNodeNotices[shared[1].Hash] = fn
	}
	return fn, key
}

func threeNodeFold(t *testing.T, shared []FaultEntry, seed int64) string {
	t.Helper()
	p := NewProjection()
	for _, e := range shuffleEntries(t, shared, seed) {
		if err := p.Add(e); err != nil {
			t.Fatalf("storing an entry failed")
		}
	}
	notice, key := threeNodeNotice(t, shared)
	res, err := p.VerifyFault(notice, key)
	if err != nil {
		t.Fatalf("verifying the fault failed")
	}
	if !res.True {
		t.Fatalf("the fault proof must be true")
	}
	h := innerTestHash(t, p)
	if len(h) != 64 {
		t.Fatalf("the projection state hash is not a hash")
	}
	if _, err := hex.DecodeString(h); err != nil {
		t.Fatalf("the projection state hash is not hex")
	}
	return h
}

func threeNodeRebuild(t *testing.T, shared []FaultEntry) string {
	t.Helper()
	p := NewProjection()
	for _, e := range shared {
		if err := p.Add(e); err != nil {
			t.Fatalf("storing an entry during the rebuild failed")
		}
	}
	notice, key := threeNodeNotice(t, shared)
	if _, err := p.VerifyFault(notice, key); err != nil {
		t.Fatalf("verifying the fault during the rebuild failed")
	}
	return innerTestHash(t, p)
}

func shuffleEntries(t *testing.T, in []FaultEntry, seed int64) []FaultEntry {
	t.Helper()
	out := append([]FaultEntry(nil), in...)
	s := uint64(seed)
	for i := len(out) - 1; i > 0; i-- {
		s = s*6364136223846793005 + 1442695040888963407
		j := int((s >> 33) % uint64(i+1))
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// TestG3Inner_NoWallClockInPackage is the source grep the slice asks for: the
// packages written here read no clock and sleep on nothing (R1 to R5).
func TestG3Inner_NoWallClockInPackage(t *testing.T) {
	for _, name := range []string{"inner.go", "fault.go"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("reading %s failed", name)
		}
		src := string(raw)
		for _, bad := range []string{
			"\"time\"",
			"time.Now",
			"time.Sleep",
			"time.After",
			"time.Tick",
			"time.NewTimer",
			"time.NewTicker",
		} {
			if strings.Contains(src, bad) {
				t.Fatalf("%s must not contain %s", name, bad)
			}
		}
	}
}
