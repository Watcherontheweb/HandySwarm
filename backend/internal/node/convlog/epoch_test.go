package convlog

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/contentcrypto"
)

// fakeAuthority is the authority projection the epoch rules read. It holds no
// secret: the recipient keys are throwaway test keys.
type fakeAuthority struct {
	generations map[string]uint32
	pending     map[string]uint32
	recipient   map[string][]byte
	sessions    map[string]SessionCert
	hosts       map[string][]byte
	ancestors   map[string]map[string]bool
}

func newFakeAuthority() *fakeAuthority {
	return &fakeAuthority{
		generations: map[string]uint32{},
		pending:     map[string]uint32{},
		recipient:   map[string][]byte{},
		sessions:    map[string]SessionCert{},
		hosts:       map[string][]byte{},
		ancestors:   map[string]map[string]bool{},
	}
}

func (a *fakeAuthority) publish(recipient string, generation uint32) {
	a.generations[recipient] = generation
}

func (a *fakeAuthority) setPending(recipient string, generation uint32) {
	a.pending[recipient] = generation
}

func (a *fakeAuthority) addSession(id, principal string, human bool, pub []byte) {
	a.sessions[id] = SessionCert{Session: id, Principal: principal, Human: human, SessionPub: pub}
}

func (a *fakeAuthority) addHost(agent string, pub []byte) {
	a.hosts[agent] = pub
}

func (a *fakeAuthority) link(anc, desc string) {
	if a.ancestors[anc] == nil {
		a.ancestors[anc] = map[string]bool{}
	}
	a.ancestors[anc][desc] = true
}

func (a *fakeAuthority) CurrentGeneration(recipient string) (uint32, []byte, bool) {
	g, ok := a.generations[recipient]
	if !ok {
		return 0, nil, false
	}
	return g, a.recipient[recipient], true
}

func (a *fakeAuthority) PendingGeneration(recipient string) (uint32, bool) {
	g, ok := a.pending[recipient]
	return g, ok
}

func (a *fakeAuthority) Session(sessionID string) (SessionCert, bool) {
	c, ok := a.sessions[sessionID]
	return c, ok
}

func (a *fakeAuthority) HostKey(agent string) ([]byte, bool) {
	p, ok := a.hosts[agent]
	return p, ok
}

func (a *fakeAuthority) Ancestor(anc, desc string) bool {
	return a.ancestors[anc][desc]
}

// testKeys is one recipient's throwaway material: a session key, an epoch
// signing key and a content-key recipient key.
type testKeys struct {
	session    ed25519.PrivateKey
	signing    ed25519.PrivateKey
	contentPub []byte
	contentPrv []byte
}

// newSigningKey returns one throwaway Ed25519 private key.
func newSigningKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return priv
}

// pubOf is the public half of a throwaway private key.
func pubOf(priv ed25519.PrivateKey) ed25519.PublicKey {
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil
	}
	return pub
}

func newTestKeys(t *testing.T) testKeys {
	t.Helper()
	curve := ecdh.X25519()
	contentPrv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("content key: %v", err)
	}
	return testKeys{
		session:    newSigningKey(t),
		signing:    newSigningKey(t),
		contentPub: contentPrv.PublicKey().Bytes(),
		contentPrv: contentPrv.Bytes(),
	}
}

// joinHuman signs and records an epoch join for a human recipient.
func joinHuman(t *testing.T, b *Book, auth *fakeAuthority, epoch uint64, recipient string, keys testKeys, sessionID string) EpochJoin {
	t.Helper()
	j := EpochJoin{
		Epoch:      epoch,
		Recipient:  recipient,
		Session:    sessionID,
		SignedBy:   JoinSigner{Kind: JoinBySession, ID: sessionID},
		SigningPub: pubOf(keys.signing),
	}
	if err := SignEpochJoin(b.Conversation(), &j, keys.session); err != nil {
		t.Fatalf("sign join: %v", err)
	}
	out, err := b.Join(auth, j)
	if err != nil {
		t.Fatalf("join %s: %v", recipient, err)
	}
	return out
}

// slotOf returns the slot of one recipient in an epoch record.
func slotOf(t *testing.T, e Epoch, recipient string) EpochSlot {
	t.Helper()
	for _, s := range e.Slots {
		if !s.Padding && s.Recipient == recipient {
			return s
		}
	}
	t.Fatalf("epoch %d has no slot for the recipient", e.Epoch)
	return EpochSlot{}
}

// fixedReader is a deterministic byte source: the epoch key it produces is
// synthetic test data, never a secret, and it lets three books open the same
// epoch record.
type fixedReader struct{ b byte }

func (r fixedReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}

func TestG3Epoch_LateJoinerVerifiesEarlier(t *testing.T) {
	auth := newFakeAuthority()
	early := newTestKeys(t)
	late := newTestKeys(t)
	auth.publish("adult-1", 3)
	auth.recipient["adult-1"] = early.contentPub
	auth.publish("adult-2", 3)
	auth.recipient["adult-2"] = late.contentPub
	auth.addSession("session-adult-1", "adult-1", true, pubOf(early.session))
	auth.addSession("session-adult-2", "adult-2", true, pubOf(late.session))

	b := NewBook("conv-1")
	first, err := b.Create(auth, "head-1", []string{"adult-1"}, rand.Reader)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if len(slotOf(t, first, "adult-1").Wrap) == 0 {
		t.Fatalf("the early recipient has no wrap")
	}

	// The late joiner is not in the earlier epoch, so it cannot post there.
	if _, err := b.UnwrapEpochKey(auth, first.Epoch, "adult-2", late.contentPrv); err != ErrNoSlot {
		t.Fatalf("late joiner unwrap: got %v, want %v", err, ErrNoSlot)
	}
	second, err := b.Rotate(auth, strings.Repeat("a", 64), first.Epoch, []string{"adult-1", "adult-2"}, rand.Reader)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	// It joins lazily, publishes its own signing key and verifies the epoch key
	// against the commitment before it posts.
	joinHuman(t, b, auth, second.Epoch, "adult-2", late, "session-adult-2")
	key, err := b.UnwrapEpochKey(auth, second.Epoch, "adult-2", late.contentPrv)
	if err != nil {
		t.Fatalf("late joiner unwrap: %v", err)
	}
	if contentcrypto.Commitment(key) != commitmentOf(t, second.Commitment) {
		t.Fatalf("late joiner commitment mismatch")
	}
}

func TestG3Epoch_PostBeforeOthersJoin(t *testing.T) {
	auth := newFakeAuthority()
	owner := newTestKeys(t)
	other := newTestKeys(t)
	auth.publish("owner-1", 1)
	auth.recipient["owner-1"] = owner.contentPub
	auth.publish("coowner-1", 1)
	auth.recipient["coowner-1"] = other.contentPub
	auth.addSession("session-owner-1", "owner-1", true, pubOf(owner.session))
	auth.addSession("session-coowner-1", "coowner-1", true, pubOf(other.session))

	b := NewBook("conv-2")
	first, err := b.Create(auth, "head-1", []string{"owner-1", "coowner-1"}, rand.Reader)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	// Posting is allowed before everyone joins: the epoch is open and the
	// authority head rule holds for an entry that descends from it.
	auth.link(first.AuthorityHead, "entry-1")
	if err := b.AcceptEntry(auth, first.Epoch, "entry-1", first.AuthorityHead); err != nil {
		t.Fatalf("post before joins: %v", err)
	}
	if _, ok := b.JoinOf(first.Epoch, "coowner-1"); ok {
		t.Fatalf("co-owner joined before it joined")
	}
	joinHuman(t, b, auth, first.Epoch, "coowner-1", other, "session-coowner-1")
	if _, ok := b.JoinOf(first.Epoch, "coowner-1"); !ok {
		t.Fatalf("late join was not recorded")
	}
}

func TestG3Epoch_JoinBySessionKeyOnly(t *testing.T) {
	auth := newFakeAuthority()
	owner := newTestKeys(t)
	auth.publish("owner-1", 1)
	auth.recipient["owner-1"] = owner.contentPub
	auth.addSession("session-owner-1", "owner-1", true, pubOf(owner.session))

	b := NewBook("conv-3")
	first, err := b.Create(auth, "head-1", []string{"owner-1"}, rand.Reader)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	j := EpochJoin{
		Epoch:      first.Epoch,
		Recipient:  "owner-1",
		Session:    "session-owner-1",
		SignedBy:   JoinSigner{Kind: JoinBySession, ID: "session-owner-1"},
		SigningPub: pubOf(owner.signing),
	}
	if err := SignEpochJoin(b.Conversation(), &j, owner.session); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := b.Join(auth, j); err != nil {
		t.Fatalf("session-key join: %v", err)
	}
	// A join signed by another session key is refused.
	bad := EpochJoin{
		Epoch:      first.Epoch,
		Recipient:  "owner-1",
		Session:    "session-owner-1",
		SignedBy:   JoinSigner{Kind: JoinBySession, ID: "session-owner-1"},
		SigningPub: pubOf(owner.signing),
	}
	if err := SignEpochJoin(b.Conversation(), &bad, newSigningKey(t)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := b.Join(auth, bad); err != ErrJoinBadSignature {
		t.Fatalf("foreign session key join: got %v, want %v", err, ErrJoinBadSignature)
	}
	// A join from a session the projection does not know is refused.
	unknown := EpochJoin{
		Epoch:      first.Epoch,
		Recipient:  "owner-1",
		Session:    "session-unknown",
		SignedBy:   JoinSigner{Kind: JoinBySession, ID: "session-unknown"},
		SigningPub: pubOf(owner.signing),
	}
	if err := SignEpochJoin(b.Conversation(), &unknown, owner.session); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := b.Join(auth, unknown); err != ErrSessionUnknown {
		t.Fatalf("unknown session join: got %v, want %v", err, ErrSessionUnknown)
	}
}

func TestG3Epoch_NodeKeyJoinForHumanRefused(t *testing.T) {
	auth := newFakeAuthority()
	owner := newTestKeys(t)
	nodeKey := newSigningKey(t)
	auth.publish("owner-1", 1)
	auth.recipient["owner-1"] = owner.contentPub
	auth.addSession("session-owner-1", "owner-1", true, pubOf(owner.session))
	auth.hosts["node-a"] = pubOf(nodeKey)

	b := NewBook("conv-4")
	first, err := b.Create(auth, "head-1", []string{"owner-1"}, rand.Reader)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	j := EpochJoin{
		Epoch:      first.Epoch,
		Recipient:  "owner-1",
		Session:    "session-owner-1",
		SignedBy:   JoinSigner{Kind: JoinByNode, ID: "node-a"},
		SigningPub: pubOf(nodeKey),
	}
	if err := SignEpochJoin(b.Conversation(), &j, nodeKey); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := b.Join(auth, j); err != ErrNodeKeyJoin {
		t.Fatalf("node key join for a human: got %v, want %v", err, ErrNodeKeyJoin)
	}
	// An agent participant joins with its model host node key, and a session key
	// never signs for an agent.
	agentKey := newSigningKey(t)
	auth.addHost("agent-1", pubOf(agentKey))
	second, err := b.Rotate(auth, strings.Repeat("b", 64), first.Epoch, []string{"owner-1", "agent-1"}, rand.Reader)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	aj := EpochJoin{
		Epoch:      second.Epoch,
		Recipient:  "agent-1",
		Session:    "session-agent-1",
		SignedBy:   JoinSigner{Kind: JoinByNode, ID: "node-a"},
		SigningPub: pubOf(agentKey),
	}
	if err := SignEpochJoin(b.Conversation(), &aj, agentKey); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := b.Join(auth, aj); err != nil {
		t.Fatalf("agent host join: %v", err)
	}
	sj := EpochJoin{
		Epoch:      second.Epoch,
		Recipient:  "agent-1",
		Session:    "session-agent-1",
		SignedBy:   JoinSigner{Kind: JoinBySession, ID: "session-agent-1"},
		SigningPub: pubOf(agentKey),
	}
	if err := SignEpochJoin(b.Conversation(), &sj, agentKey); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := b.Join(auth, sj); err != ErrAgentHostKey {
		t.Fatalf("session key join for an agent: got %v, want %v", err, ErrAgentHostKey)
	}
}

func TestG3Epoch_RemovedMemberCannotPostIntoClosedEpoch(t *testing.T) {
	auth := newFakeAuthority()
	owner := newTestKeys(t)
	gone := newTestKeys(t)
	auth.publish("owner-1", 1)
	auth.recipient["owner-1"] = owner.contentPub
	auth.publish("adult-1", 1)
	auth.recipient["adult-1"] = gone.contentPub
	auth.addSession("session-adult-1", "adult-1", true, pubOf(gone.session))

	b := NewBook("conv-5")
	first, err := b.Create(auth, "head-1", []string{"owner-1", "adult-1"}, rand.Reader)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	auth.link(first.AuthorityHead, "entry-1")
	if err := b.AcceptEntry(auth, first.Epoch, "entry-1", first.AuthorityHead); err != nil {
		t.Fatalf("post: %v", err)
	}
	rotation := strings.Repeat("c", 64)
	if _, err := b.Rotate(auth, rotation, first.Epoch, []string{"owner-1"}, rand.Reader); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	closed, err := b.Closed(first.Epoch)
	if err != nil {
		t.Fatalf("closed: %v", err)
	}
	if !closed {
		t.Fatalf("epoch was not closed by the rotation")
	}
	// The removed member's entry is not a causal ancestor of the rotation.
	if err := b.AcceptEntry(auth, first.Epoch, "entry-late", first.AuthorityHead); err != ErrClosedEpochEntry {
		t.Fatalf("late post into a closed epoch: got %v, want %v", err, ErrClosedEpochEntry)
	}
	// An entry that is a causal ancestor of the rotation is still accepted.
	auth.link(rotation, "entry-late")
	if err := b.AcceptEntry(auth, first.Epoch, "entry-late", first.AuthorityHead); err != nil {
		t.Fatalf("ancestor post into a closed epoch: %v", err)
	}
	// A join into a closed epoch is refused.
	closedJoin := EpochJoin{
		Epoch:      first.Epoch,
		Recipient:  "adult-1",
		Session:    "session-adult-1",
		SignedBy:   JoinSigner{Kind: JoinBySession, ID: "session-adult-1"},
		SigningPub: pubOf(gone.signing),
	}
	if err := SignEpochJoin(b.Conversation(), &closedJoin, gone.session); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := b.Join(auth, closedJoin); err != ErrEpochClosed {
		t.Fatalf("join into a closed epoch: got %v, want %v", err, ErrEpochClosed)
	}
}

func TestG3Epoch_ConcurrentRotationsLowerHashActiveBothDecryptable(t *testing.T) {
	auth := newFakeAuthority()
	owner := newTestKeys(t)
	other := newTestKeys(t)
	auth.publish("owner-1", 2)
	auth.recipient["owner-1"] = owner.contentPub
	auth.publish("adult-1", 2)
	auth.recipient["adult-1"] = other.contentPub

	b := NewBook("conv-6")
	first, err := b.Create(auth, "head-1", []string{"owner-1", "adult-1"}, rand.Reader)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	high := strings.Repeat("f", 64)
	low := strings.Repeat("0", 64)
	if _, err := b.Rotate(auth, high, first.Epoch, []string{"owner-1", "adult-1"}, rand.Reader); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	second, err := b.Rotate(auth, low, first.Epoch, []string{"owner-1", "adult-1"}, rand.Reader)
	if err != nil {
		t.Fatalf("concurrent rotate: %v", err)
	}
	if second.Epoch != first.Epoch+1 {
		t.Fatalf("concurrent rotation opened epoch %d, want %d", second.Epoch, first.Epoch+1)
	}
	active, ok := b.Active()
	if !ok || active != second.Epoch {
		t.Fatalf("active epoch: got %d %v", active, ok)
	}
	rotation, ok := b.ActiveRotation(first.Epoch)
	if !ok || rotation != low {
		t.Fatalf("active rotation: got %q %v, want the lower hash", rotation, ok)
	}
	// Both rotations stay decryptable: the epoch key of the successor opens for
	// every recipient of both branches.
	for _, r := range []string{"owner-1", "adult-1"} {
		keys := owner
		if r == "adult-1" {
			keys = other
		}
		if _, err := b.UnwrapEpochKey(auth, second.Epoch, r, keys.contentPrv); err != nil {
			t.Fatalf("unwrap for %s: %v", r, err)
		}
	}
}

func TestG3Epoch_AuthorityHeadMustNotPredate(t *testing.T) {
	auth := newFakeAuthority()
	owner := newTestKeys(t)
	auth.publish("owner-1", 1)
	auth.recipient["owner-1"] = owner.contentPub

	b := NewBook("conv-7")
	first, err := b.Create(auth, "head-1", []string{"owner-1"}, rand.Reader)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	// An entry whose authority head does not descend from the epoch's authority
	// head predates the epoch and is refused.
	if err := b.AcceptEntry(auth, first.Epoch, "entry-1", "stale-head"); err != ErrAuthorityPredates {
		t.Fatalf("predating authority head: got %v, want %v", err, ErrAuthorityPredates)
	}
	auth.link(first.AuthorityHead, "head-2")
	if err := b.AcceptEntry(auth, first.Epoch, "entry-2", "head-2"); err != nil {
		t.Fatalf("descendant authority head: %v", err)
	}
}

func TestG3Epoch_NeverWrapsOldGeneration(t *testing.T) {
	auth := newFakeAuthority()
	owner := newTestKeys(t)
	auth.publish("owner-1", 4)
	auth.recipient["owner-1"] = owner.contentPub
	auth.setPending("owner-1", 5)

	b := NewBook("conv-8")
	first, err := b.Create(auth, "head-1", []string{"owner-1"}, rand.Reader)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := slotOf(t, first, "owner-1").Generation; got != 4 {
		t.Fatalf("slot generation: got %d, want the current generation 4", got)
	}
	if _, err := b.UnwrapEpochKey(auth, first.Epoch, "owner-1", owner.contentPrv); err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	// A slot that wrapped a superseded generation is refused to a late joiner.
	auth.publish("owner-1", 6)
	if _, err := b.UnwrapEpochKey(auth, first.Epoch, "owner-1", owner.contentPrv); err != ErrStaleGeneration {
		t.Fatalf("stale generation: got %v, want %v", err, ErrStaleGeneration)
	}
	// A recipient with no published generation gets an empty slot.
	b2 := NewBook("conv-9")
	second, err := b2.Create(auth, "head-1", []string{"owner-1", "minor-1"}, rand.Reader)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if len(slotOf(t, second, "minor-1").Wrap) != 0 {
		t.Fatalf("unpublished recipient got a wrap")
	}
}

func TestG3Epoch_ThreeNodeSameActiveEpoch(t *testing.T) {
	// netsim carries no conversation-log item kind, so the three-node rule runs
	// through the epoch book's own shuffled arrival: three nodes apply the same
	// epoch records, joins and rotations in different orders and must agree on
	// the active epoch and on the book state hash.
	auth := newFakeAuthority()
	owner := newTestKeys(t)
	other := newTestKeys(t)
	auth.publish("owner-1", 2)
	auth.recipient["owner-1"] = owner.contentPub
	auth.publish("adult-1", 2)
	auth.recipient["adult-1"] = other.contentPub
	auth.addSession("session-owner-1", "owner-1", true, pubOf(owner.session))
	auth.addSession("session-adult-1", "adult-1", true, pubOf(other.session))

	// One source book opens the records; every node then applies the very same
	// records, so the wraps and signatures are identical everywhere.
	src := NewBook("conv-shared")
	first, err := src.Create(auth, "head-1", []string{"owner-1", "adult-1"}, fixedReader{b: 0x5a})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	joins := []EpochJoin{
		joinHuman(t, src, auth, first.Epoch, "owner-1", owner, "session-owner-1"),
		joinHuman(t, src, auth, first.Epoch, "adult-1", other, "session-adult-1"),
	}
	high := strings.Repeat("f", 64)
	low := strings.Repeat("0", 64)
	succ, err := src.Rotate(auth, high, first.Epoch, []string{"owner-1", "adult-1"}, fixedReader{b: 0x3c})
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	orders := [][][]string{
		{{"owner-1", "adult-1"}, {high, low}},
		{{"adult-1", "owner-1"}, {low, high}},
		{{"owner-1", "adult-1"}, {low, high}},
	}
	var firstHash string
	var firstActive uint64
	for _, order := range orders {
		b := NewBook("conv-shared")
		if err := b.ApplyEpoch(first); err != nil {
			t.Fatalf("apply epoch: %v", err)
		}
		for _, recipient := range order[0] {
			var rec EpochJoin
			for _, j := range joins {
				if j.Recipient == recipient {
					rec = j
				}
			}
			if _, err := b.Join(auth, rec); err != nil {
				t.Fatalf("join %s: %v", recipient, err)
			}
		}
		for _, rotation := range order[1] {
			if err := b.ApplyRotation(rotation, succ); err != nil {
				t.Fatalf("apply rotation: %v", err)
			}
		}
		active, ok := b.Active()
		if !ok {
			t.Fatalf("no active epoch")
		}
		hash, err := b.StateHash()
		if err != nil {
			t.Fatalf("state hash: %v", err)
		}
		if firstHash == "" {
			firstHash = hash
			firstActive = active
			continue
		}
		if hash != firstHash {
			t.Fatalf("book state hash differs between arrival orders")
		}
		if active != firstActive {
			t.Fatalf("active epoch differs between arrival orders")
		}
	}
}

// commitmentOf decodes a hex commitment for a comparison.
func commitmentOf(t *testing.T, hexCommitment string) [contentcrypto.CommitmentSize]byte {
	t.Helper()
	raw, err := hex.DecodeString(hexCommitment)
	if err != nil {
		t.Fatalf("commitment: %v", err)
	}
	var out [contentcrypto.CommitmentSize]byte
	if len(raw) != len(out) {
		t.Fatalf("commitment length: got %d", len(raw))
	}
	copy(out[:], raw)
	return out
}
