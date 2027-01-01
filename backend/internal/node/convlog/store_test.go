package convlog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/canon"
)

// G3-42 (plan 4.1, 4.9, 2, 3.5): one append-only log per conversation, in its own 0600 SQLite file in the node state
// directory. Every entry is verified before it is stored: its parents are present, its outer signature verifies (an
// epoch-key signature only against an epoch.join that is a causal ancestor of the entry, in the same epoch), and its
// per-signer chain holds. A message id is the entry hash, signatures excluded.

const (
	convID = "conv-1"
	ep1    = "epoch-1"
	ep2    = "epoch-2"
)

func stateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// keyFor is a deterministic Ed25519 key for a test signer (synthetic, never a real key).
func keyFor(tag string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("convlog-test-key:" + tag))
	return ed25519.NewKeyFromSeed(seed[:])
}

func epochSigner(tag string) Signer {
	return Signer{Kind: SignerEpoch, ID: base64.RawURLEncoding.EncodeToString(keyFor(tag).Public().(ed25519.PublicKey))}
}

// fakeVerifier checks node and session signatures against fixed test keys, standing in for the authority projection.
type fakeVerifier struct{}

func (fakeVerifier) VerifySigner(e Entry, _ string, sig Signature) error {
	if sig.Signer.Kind != SignerNode && sig.Signer.Kind != SignerSession {
		return errors.New("fake: not a node or session signer")
	}
	return VerifyEd25519(e, sig, keyFor(sig.Signer.Kind+":"+sig.Signer.ID).Public().(ed25519.PublicKey))
}

func openStore(t *testing.T, dir string) *Log {
	t.Helper()
	l, err := OpenWithVerifier(dir, convID, fakeVerifier{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func sign(t *testing.T, e Entry, keyTag string) Entry {
	t.Helper()
	if err := SignEd25519(&e, e.Signer, keyFor(keyTag)); err != nil {
		t.Fatal(err)
	}
	return e
}

func hashOf(t *testing.T, e Entry) string {
	t.Helper()
	h, err := Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// create is an epoch.create by node-a (no parents: the root of the conversation).
func create(t *testing.T, epoch string, parents ...string) Entry {
	return sign(t, Entry{V: 1, Kind: KindEpochCreate, Conversation: convID, Epoch: epoch,
		Signer: Signer{Kind: SignerNode, ID: "node-a"}, SignerSeq: 1, Parents: parents,
		AuthorityHead: "auth-head-1", Body: json.RawMessage(`{"commitment":"c1"}`)}, "node:node-a")
}

// join is an epoch.join by session sess publishing the epoch signing key named by keyTag.
func join(t *testing.T, sess, keyTag, epoch string, seq uint64, prev string, parents ...string) Entry {
	body, _ := json.Marshal(map[string]string{"epoch": epoch, "signing_pub": epochSigner(keyTag).ID})
	return sign(t, Entry{V: 1, Kind: KindEpochJoin, Conversation: convID, Epoch: epoch,
		Signer: Signer{Kind: SignerSession, ID: sess}, SignerSeq: seq, PrevSignerHash: prev, Parents: parents,
		AuthorityHead: "auth-head-1", Body: body}, "session:"+sess)
}

// content is a content entry signed with the epoch signing key keyTag.
func content(t *testing.T, keyTag, epoch string, seq uint64, prev, text string, parents ...string) Entry {
	body, _ := json.Marshal(base64.StdEncoding.EncodeToString([]byte("ciphertext:" + text)))
	return sign(t, Entry{V: 1, Kind: KindContent, Conversation: convID, Epoch: epoch,
		Signer: epochSigner(keyTag), SignerSeq: seq, PrevSignerHash: prev, Parents: parents,
		AuthorityHead: "auth-head-1", Body: body}, keyTag)
}

func mustAppend(t *testing.T, l *Log, es ...Entry) {
	t.Helper()
	for _, e := range es {
		if _, err := l.Append(e); err != nil {
			t.Fatalf("append %s: %v", e.Kind, err)
		}
	}
}

func TestG3ConvLog_HashExcludesSignatures(t *testing.T) {
	c := create(t, ep1)
	unsigned := c
	unsigned.Signatures = nil
	if hashOf(t, c) != hashOf(t, unsigned) {
		t.Fatal("signatures change the hash")
	}
	twice := sign(t, c, "node:node-b")
	if hashOf(t, twice) != hashOf(t, c) {
		t.Fatal("a second signature changes the hash")
	}
	other := unsigned
	other.Body = json.RawMessage(`{"commitment":"c2"}`)
	if hashOf(t, other) == hashOf(t, c) {
		t.Fatal("the body is not covered")
	}
	// the hash is the domain "skein-conv-v1:" plus the kind over the canonical entry without signatures
	norm := unsigned
	norm.Parents = []string{} // a nil parents list hashes like an empty one
	raw, _ := json.Marshal(norm)
	sum, err := canon.EntryHash("skein-conv-v1:"+KindEpochCreate, raw)
	if err != nil {
		t.Fatal(err)
	}
	if hashOf(t, c) != hexOf(sum[:]) {
		t.Fatal("hash is not over the skein-conv-v1 domain")
	}
	// a kind change is a different hash even with the same fields (type prefix)
	k := unsigned
	k.Kind = KindRewrap
	if hashOf(t, k) == hashOf(t, unsigned) {
		t.Fatal("the kind is not in the hash")
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, x := range b {
		out = append(out, digits[x>>4], digits[x&15])
	}
	return string(out)
}

func TestG3ConvLog_ParentsRequired(t *testing.T) {
	l := openStore(t, stateDir(t))
	c := create(t, ep1)
	j := join(t, "sess-1", "k1", ep1, 1, "", hashOf(t, c))
	// the parent is not stored yet: refused, nothing stored, and accepted once the parent is there (never permanent)
	if _, err := l.Append(j); !errors.Is(err, ErrMissingParent) {
		t.Fatalf("missing parent: %v", err)
	}
	if _, err := l.Get(hashOf(t, j)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an entry with a missing parent was stored: %v", err)
	}
	mustAppend(t, l, c, j)
	// only the root kind may have no parents
	orphan := join(t, "sess-2", "k2", ep1, 1, "")
	if _, err := l.Append(orphan); !errors.Is(err, ErrNoParents) {
		t.Fatalf("a join with no parents: %v", err)
	}
	// a parent listed twice is refused
	dup := content(t, "k1", ep1, 1, "", "hi", hashOf(t, j), hashOf(t, j))
	if _, err := l.Append(dup); !errors.Is(err, ErrBadParents) {
		t.Fatalf("duplicate parent: %v", err)
	}
}

func TestG3ConvLog_SignatureAgainstAncestorJoinOnly(t *testing.T) {
	l := openStore(t, stateDir(t))
	c := create(t, ep1)
	j1 := join(t, "sess-1", "k1", ep1, 1, "", hashOf(t, c))
	j2 := join(t, "sess-2", "k2", ep1, 1, "", hashOf(t, c))
	mustAppend(t, l, c, j1, j2)

	// k2 joined, but its join is not an ancestor of this entry: refused
	notAncestor := content(t, "k2", ep1, 1, "", "a", hashOf(t, j1))
	if _, err := l.Append(notAncestor); !errors.Is(err, ErrNoJoin) {
		t.Fatalf("a join that is not an ancestor validated the entry: %v", err)
	}
	// with the join among its ancestors it is accepted
	ok := content(t, "k2", ep1, 1, "", "a", hashOf(t, j1), hashOf(t, j2))
	mustAppend(t, l, ok)
	// a deeper ancestor counts: an entry citing only ok still has j2 among its ancestors
	deeper := content(t, "k2", ep1, 2, hashOf(t, ok), "b", hashOf(t, ok))
	mustAppend(t, l, deeper)

	// a join in another epoch does not validate an entry of this epoch
	c2 := create(t, ep2)
	c2.SignerSeq = 2
	c2.PrevSignerHash = hashOf(t, c)
	c2.Parents = []string{hashOf(t, deeper)}
	c2 = sign(t, Entry{V: c2.V, Kind: c2.Kind, Conversation: c2.Conversation, Epoch: c2.Epoch, Signer: c2.Signer,
		SignerSeq: c2.SignerSeq, PrevSignerHash: c2.PrevSignerHash, Parents: c2.Parents, AuthorityHead: c2.AuthorityHead,
		Body: c2.Body}, "node:node-a")
	j3 := join(t, "sess-3", "k3", ep2, 1, "", hashOf(t, c2))
	mustAppend(t, l, c2, j3)
	wrongEpoch := content(t, "k3", ep1, 1, "", "c", hashOf(t, j3))
	if _, err := l.Append(wrongEpoch); !errors.Is(err, ErrNoJoin) {
		t.Fatalf("a join of another epoch validated the entry: %v", err)
	}

	// a signature by another key under the joined signer's name is refused
	forged := content(t, "k1", ep1, 1, "", "f", hashOf(t, j1))
	forged.Signatures = nil
	if err := SignEd25519(&forged, epochSigner("k1"), keyFor("intruder")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(forged); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a bad epoch signature: %v", err)
	}
	// no signature by the entry's signer at all
	unsigned := content(t, "k1", ep1, 1, "", "u", hashOf(t, j1))
	unsigned.Signatures = nil
	if _, err := l.Append(unsigned); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("an unsigned entry: %v", err)
	}
	// a join signed by a session key that does not verify
	badJoin := join(t, "sess-4", "k4", ep1, 1, "", hashOf(t, c))
	badJoin.Signatures = nil
	if err := SignEd25519(&badJoin, badJoin.Signer, keyFor("intruder")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(badJoin); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a join with a bad session signature: %v", err)
	}
	// a join may not be signed by an epoch key, and its body must publish a key
	epochJoin := join(t, "sess-5", "k5", ep1, 1, "", hashOf(t, c))
	epochJoin.Signer = epochSigner("k5")
	epochJoin.Signatures = nil
	epochJoin = sign(t, epochJoin, "k5")
	if _, err := l.Append(epochJoin); !errors.Is(err, ErrJoinSigner) {
		t.Fatalf("a join signed by an epoch key: %v", err)
	}
	noKey := Entry{V: 1, Kind: KindEpochJoin, Conversation: convID, Epoch: ep1, Signer: Signer{Kind: SignerSession, ID: "sess-6"},
		SignerSeq: 1, Parents: []string{hashOf(t, c)}, AuthorityHead: "auth-head-1", Body: json.RawMessage(`{"epoch":"epoch-1"}`)}
	noKey = sign(t, noKey, "session:sess-6")
	if _, err := l.Append(noKey); !errors.Is(err, ErrJoinBody) {
		t.Fatalf("a join with no signing key: %v", err)
	}
	mismatch := join(t, "sess-7", "k7", ep2, 1, "", hashOf(t, c))
	mismatch.Epoch = ep1
	mismatch.Signatures = nil
	mismatch = sign(t, mismatch, "session:sess-7")
	if _, err := l.Append(mismatch); !errors.Is(err, ErrJoinBody) {
		t.Fatalf("a join whose body names another epoch: %v", err)
	}

	// with no verifier for node and session signers, such entries are refused (fail closed)
	bare, err := Open(stateDir(t), convID)
	if err != nil {
		t.Fatal(err)
	}
	defer bare.Close()
	if _, err := bare.Append(c); !errors.Is(err, ErrNoVerifier) {
		t.Fatalf("no verifier: %v", err)
	}
}

func TestG3ConvLog_ChainEnforced(t *testing.T) {
	l := openStore(t, stateDir(t))
	c := create(t, ep1)
	j := join(t, "sess-1", "k1", ep1, 1, "", hashOf(t, c))
	mustAppend(t, l, c, j)
	p := hashOf(t, j)

	if _, err := l.Append(content(t, "k1", ep1, 0, "", "zero", p)); !errors.Is(err, ErrBadSeq) {
		t.Fatalf("sequence 0: %v", err)
	}
	if _, err := l.Append(content(t, "k1", ep1, 1, hashOf(t, c), "first", p)); !errors.Is(err, ErrBadPrev) {
		t.Fatalf("first entry with a previous hash: %v", err)
	}
	m1 := content(t, "k1", ep1, 1, "", "one", p)
	mustAppend(t, l, m1)
	m2 := content(t, "k1", ep1, 2, hashOf(t, m1), "two", hashOf(t, m1))
	mustAppend(t, l, m2)
	// a previous hash that is not this signer's entry one below
	if _, err := l.Append(content(t, "k1", ep1, 3, hashOf(t, m1), "three", hashOf(t, m2))); !errors.Is(err, ErrBadPrev) {
		t.Fatalf("previous hash of seq 1 at seq 3: %v", err)
	}
	if _, err := l.Append(content(t, "k1", ep1, 3, hashOf(t, j), "three", hashOf(t, m2))); !errors.Is(err, ErrBadPrev) {
		t.Fatalf("previous hash of another signer: %v", err)
	}
	// a gap: the previous entry is not stored yet (a dependency to fetch, never a permanent refusal)
	gap := content(t, "k1", ep1, 5, strings.Repeat("ab", 32), "five", hashOf(t, m2))
	if _, err := l.Append(gap); !errors.Is(err, ErrMissingPrev) {
		t.Fatalf("a gap: %v", err)
	}
	// a second, different entry at a used sequence number is stored too: arrival order must not decide which one
	// a node keeps (S1); the pair is evidence for the fault rules
	fork := content(t, "k1", ep1, 2, hashOf(t, m1), "two-bis", hashOf(t, m1))
	mustAppend(t, l, fork)
	if _, err := l.Get(hashOf(t, fork)); err != nil {
		t.Fatalf("the second entry at seq 2 was not stored: %v", err)
	}
}

func TestG3ConvLog_AppendOnlyTamperDetected(t *testing.T) {
	l := openStore(t, stateDir(t))
	c := create(t, ep1)
	j := join(t, "sess-1", "k1", ep1, 1, "", hashOf(t, c))
	m := content(t, "k1", ep1, 1, "", "one", hashOf(t, j))
	mustAppend(t, l, c, j, m)
	// an identical re-append is idempotent
	s1, err := l.Append(m)
	if err != nil || s1 != 3 {
		t.Fatalf("re-append: %d %v", s1, err)
	}
	if err := l.Verify(); err != nil {
		t.Fatalf("honest log: %v", err)
	}
	if _, err := l.db.Exec("UPDATE entries SET kind = 'content' WHERE seq = 1"); err == nil {
		t.Fatal("an update went through")
	}
	if _, err := l.db.Exec("DELETE FROM entries WHERE seq = 1"); err == nil {
		t.Fatal("a delete went through")
	}
	if _, err := l.db.Exec("DROP TRIGGER entries_no_update"); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err := l.db.QueryRow("SELECT bytes FROM entries WHERE seq = 3").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	edited := []byte(strings.Replace(string(raw), `"signer_seq":1`, `"signer_seq":7`, 1))
	if string(edited) == string(raw) {
		t.Fatal("test edit did not change the bytes")
	}
	if _, err := l.db.Exec("UPDATE entries SET bytes = ? WHERE seq = 3", edited); err != nil {
		t.Fatal(err)
	}
	var te *TamperError
	if err := l.Verify(); !errors.Is(err, ErrTampered) || !errors.As(err, &te) || te.Seq != 3 {
		t.Fatalf("edited bytes: %v", err)
	}

	l2 := openStore(t, stateDir(t))
	mustAppend(t, l2, c, j, m)
	if _, err := l2.db.Exec("DROP TRIGGER entries_no_delete"); err != nil {
		t.Fatal(err)
	}
	if _, err := l2.db.Exec("DELETE FROM entries WHERE seq = 2"); err != nil {
		t.Fatal(err)
	}
	if err := l2.Verify(); !errors.Is(err, ErrTampered) {
		t.Fatalf("deleted row: %v", err)
	}
}

func TestG3ConvLog_FileMode0600(t *testing.T) {
	dir := stateDir(t)
	l := openStore(t, dir)
	mustAppend(t, l, create(t, ep1))
	fi, err := os.Lstat(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 || !fi.Mode().IsRegular() {
		t.Fatalf("mode %v", fi.Mode())
	}
	if filepath.Dir(l.Path()) != dir {
		t.Fatalf("the log is not in the state directory: %s", l.Path())
	}
	// one file per conversation, and the file name does not carry the conversation id
	other, err := OpenWithVerifier(dir, "conv-2", fakeVerifier{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if other.Path() == l.Path() || strings.Contains(filepath.Base(other.Path()), "conv-2") {
		t.Fatalf("paths %s and %s", l.Path(), other.Path())
	}
	// a loose file is refused
	if err := os.Chmod(other.Path(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, "conv-2"); !errors.Is(err, ErrUnsafeFile) {
		t.Fatalf("mode 0644: %v", err)
	}
	// a symlink in place of the file is refused
	d2 := stateDir(t)
	target := filepath.Join(t.TempDir(), "elsewhere.db")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(d2, fileName(convID))); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(d2, convID); !errors.Is(err, ErrUnsafeFile) {
		t.Fatalf("symlink: %v", err)
	}
	// an unsafe state directory is refused
	loose := filepath.Join(t.TempDir(), "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(loose, convID); err == nil {
		t.Fatal("an open state directory was accepted")
	}
	// a bad conversation id is refused
	for _, id := range []string{"", "a\x00b", strings.Repeat("x", 300)} {
		if _, err := Open(dir, id); !errors.Is(err, ErrConversation) {
			t.Errorf("conversation %q: %v", id, err)
		}
	}
	// an entry of another conversation is refused
	foreign := create(t, ep1)
	foreign.Conversation = "conv-2"
	foreign.Signatures = nil
	foreign = sign(t, foreign, "node:node-a")
	if _, err := l.Append(foreign); !errors.Is(err, ErrConversation) {
		t.Fatalf("foreign conversation: %v", err)
	}
}

func TestG3ConvLog_MessageIDIsEntryHash(t *testing.T) {
	l := openStore(t, stateDir(t))
	c := create(t, ep1)
	j := join(t, "sess-1", "k1", ep1, 1, "", hashOf(t, c))
	m := content(t, "k1", ep1, 1, "", "hello", hashOf(t, j))
	mustAppend(t, l, c, j, m)
	id, err := MessageID(m)
	if err != nil || id != hashOf(t, m) {
		t.Fatalf("message id %q, %v", id, err)
	}
	again := sign(t, m, "k1") // more signatures, same message
	if id2, _ := MessageID(again); id2 != id {
		t.Fatal("a signature changed the message id")
	}
	got, err := l.Get(id)
	if err != nil || hashOf(t, got) != id || len(got.Signatures) != 1 {
		t.Fatalf("get by message id: %v", err)
	}
}

func TestG3ConvLog_HeadsAndSince(t *testing.T) {
	l := openStore(t, stateDir(t))
	c := create(t, ep1)
	j1 := join(t, "sess-1", "k1", ep1, 1, "", hashOf(t, c))
	j2 := join(t, "sess-2", "k2", ep1, 1, "", hashOf(t, c))
	mustAppend(t, l, c, j1, j2)
	heads, err := l.Heads()
	want := []string{hashOf(t, j1), hashOf(t, j2)}
	sort.Strings(want)
	if err != nil || strings.Join(heads, ",") != strings.Join(want, ",") {
		t.Fatalf("heads %v, %v", heads, err)
	}
	m := content(t, "k1", ep1, 1, "", "x", hashOf(t, j1), hashOf(t, j2))
	mustAppend(t, l, m)
	if heads, _ := l.Heads(); len(heads) != 1 || heads[0] != hashOf(t, m) {
		t.Fatalf("heads after merge: %v", heads)
	}
	recs, err := l.Since(2)
	if err != nil || len(recs) != 2 || recs[0].Seq != 3 || recs[1].Hash != hashOf(t, m) {
		t.Fatalf("since 2: %+v %v", recs, err)
	}
	if recs, _ := l.Since(0); len(recs) != 4 {
		t.Fatalf("since 0: %d", len(recs))
	}
}

// S1: three stores fed the same entries in shuffled arrival order (dependencies are retried until they arrive), and
// a rebuild from one of them, hold the same entries and the same heads. Convlog adds no fold rule, so this is the
// log-level form of the three-node check (G3-42 has no fold state for netsim.ThreeNode to hash).
func TestG3ConvLog_ThreeStoresSameContent(t *testing.T) {
	c := create(t, ep1)
	j1 := join(t, "sess-1", "k1", ep1, 1, "", hashOf(t, c))
	j2 := join(t, "sess-2", "k2", ep1, 1, "", hashOf(t, c))
	m1 := content(t, "k1", ep1, 1, "", "a", hashOf(t, j1))
	m2 := content(t, "k2", ep1, 1, "", "b", hashOf(t, j2), hashOf(t, m1))
	m3 := content(t, "k1", ep1, 2, hashOf(t, m1), "c", hashOf(t, m2))
	fork := content(t, "k1", ep1, 2, hashOf(t, m1), "c-bis", hashOf(t, m1))
	all := []Entry{c, j1, j2, m1, m2, m3, fork}

	state := func(l *Log) string {
		heads, err := l.Heads()
		if err != nil {
			t.Fatal(err)
		}
		recs, err := l.Since(0)
		if err != nil {
			t.Fatal(err)
		}
		var hs []string
		for _, r := range recs {
			hs = append(hs, r.Hash)
		}
		sort.Strings(hs)
		return strings.Join(hs, ",") + "|" + strings.Join(heads, ",")
	}
	var want string
	for seed := int64(1); seed <= 3; seed++ {
		l := openStore(t, stateDir(t))
		queue := append([]Entry(nil), all...)
		rand.New(rand.NewSource(seed)).Shuffle(len(queue), func(i, k int) { queue[i], queue[k] = queue[k], queue[i] })
		for rounds := 0; len(queue) > 0; rounds++ {
			if rounds > len(all) {
				t.Fatalf("seed %d: stuck with %d entries", seed, len(queue))
			}
			var later []Entry
			for _, e := range queue {
				if _, err := l.Append(e); err != nil {
					if errors.Is(err, ErrMissingParent) || errors.Is(err, ErrMissingPrev) {
						later = append(later, e)
						continue
					}
					t.Fatalf("seed %d: %v", seed, err)
				}
			}
			queue = later
		}
		got := state(l)
		if want == "" {
			want = got
		} else if got != want {
			t.Fatalf("seed %d: the stores differ", seed)
		}
		// rebuild from this store into a fresh one, in stored order
		r := openStore(t, stateDir(t))
		recs, _ := l.Since(0)
		for _, rec := range recs {
			if _, err := r.Append(rec.Entry); err != nil {
				t.Fatalf("rebuild: %v", err)
			}
		}
		if state(r) != want {
			t.Fatalf("seed %d: the rebuild differs", seed)
		}
	}
}

func TestG3ConvLog_EnvelopeRefusals(t *testing.T) {
	l := openStore(t, stateDir(t))
	base := create(t, ep1)
	cases := map[string]func(e *Entry){
		"version":     func(e *Entry) { e.V = 2 },
		"kind":        func(e *Entry) { e.Kind = "message" },
		"no epoch":    func(e *Entry) { e.Epoch = "" },
		"signer kind": func(e *Entry) { e.Signer.Kind = "credential" },
	}
	want := map[string]error{"version": ErrVersion, "kind": ErrKind, "no epoch": ErrEpoch, "signer kind": ErrSignerKind}
	for name, mut := range cases {
		e := base
		e.Signatures = nil
		mut(&e)
		e = sign(t, e, "node:node-a")
		if _, err := l.Append(e); !errors.Is(err, want[name]) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// R5 and the logging rule: no clock, no timers, no goroutines and no logging in the package.
func TestG3ConvLog_NoClockTimersOrLogging(t *testing.T) {
	bad := regexp.MustCompile(`\btime\.|"time"|"log"|\blog\.[A-Z]|\bfmt\.Print|\bgo func|\bgo [a-zA-Z_]+\(`)
	for _, f := range []string{"entry.go", "store.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := bad.Find(b); m != nil {
			t.Errorf("%s uses %q", f, m)
		}
	}
}
