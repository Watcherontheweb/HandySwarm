package convread

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/contentcrypto"
)

const testConv = "conv-1"

type fixture struct {
	rings   *RingSet
	reader  *Reader
	store   *MemoryStore
	ent     *EntitlementTable
	cut     *CutTable
	keys    map[uint64][contentcrypto.KeySize]byte
	session string
	conv    string
	sign    ed25519.PrivateKey
}

func testKey(t *testing.T) [contentcrypto.KeySize]byte {
	t.Helper()
	var k [contentcrypto.KeySize]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	return k
}

func newFixture(t *testing.T, sessionID string) *fixture {
	t.Helper()
	sk := testKey(t)
	rings := NewRingSet()
	ring := NewKeyRing(sk)
	rings.Put(sessionID, ring)
	keys := map[uint64][contentcrypto.KeySize]byte{1: testKey(t), 2: testKey(t)}
	wraps := []WrappedEpochKey{}
	for ep, k := range keys {
		w, err := WrapEpochKey(sk, testConv, ep, k)
		if err != nil {
			t.Fatal(err)
		}
		wraps = append(wraps, w)
	}
	if err := ring.Load(sessionID, wraps); err != nil {
		t.Fatal(err)
	}
	store := NewMemoryStore()
	ent := NewEntitlementTable()
	ent.Allow(sessionID, testConv)
	cut := NewCutTable()
	pub, sign, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(Config{
		Rings: rings,
		Store: store,
		Cut:   cut,
		Ent:   ent,
		Inner: InnerAuthorityFunc(func(p string) (ed25519.PublicKey, bool) { return pub, p == "owner-1" }),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{rings: rings, reader: r, store: store, ent: ent, cut: cut, keys: keys, session: sessionID, conv: testConv, sign: sign}
}

func (f *fixture) post(t *testing.T, epoch uint64, seq int64, body string) Sealed {
	t.Helper()
	priv := f.sign
	in := Inner{Version: InnerVersion, Principal: "owner-1", SessionID: f.session, MessageID: "m-" + body, SentAtMs: seq, Body: body}
	sig, err := SignInner(&in, priv)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Seal(f.conv, epoch, f.keys[epoch], in, sig)
	if err != nil {
		t.Fatal(err)
	}
	s.Seq = seq
	if _, err := f.store.Append(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestG3ConvRead_RoundTrip(t *testing.T) {
	f := newFixture(t, "session-1")
	f.post(t, 1, 1, "hello")
	got, err := f.reader.Read(f.session, f.conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Inner.Body != "hello" {
		t.Fatalf("read returned %d entries", len(got))
	}
}

func TestG3ConvRead_ZeroedOnSignOut(t *testing.T) {
	f := newFixture(t, "session-1")
	f.post(t, 1, 1, "hello")
	f.rings.Zero(f.session) // the session manager does this on sign-out
	if _, err := f.reader.Read(f.session, f.conv, 0); !errors.Is(err, ErrZeroed) {
		t.Fatalf("read after sign-out: want ErrZeroed, got %v", err)
	}
	if _, err := f.reader.Post(f.session, Inner{Version: InnerVersion, Principal: "owner-1"}, Signature{}, Sealed{Conversation: f.conv, Epoch: 1}); !errors.Is(err, ErrZeroed) {
		t.Fatalf("post after sign-out: want ErrZeroed, got %v", err)
	}
	ring, _ := f.rings.Get(f.session)
	if ring.Loaded() || !ring.Zeroed() {
		t.Fatal("the ring still holds keys after sign-out")
	}
}

func TestG3ConvRead_ZeroedOnRevocation(t *testing.T) {
	f := newFixture(t, "session-1")
	f.post(t, 1, 1, "hello")
	f.rings.Zero(f.session) // revocation of the session
	if _, err := f.reader.Read(f.session, f.conv, 0); !errors.Is(err, ErrZeroed) {
		t.Fatalf("read after revocation: want ErrZeroed, got %v", err)
	}
}

func TestG3ConvRead_ZeroedOnLock(t *testing.T) {
	f := newFixture(t, "session-1")
	f.post(t, 1, 1, "hello")
	f.rings.Zero(f.session) // G2-50: the idle lock suspends, so the keys go with it
	ring, _ := f.rings.Get(f.session)
	if _, ok := ring.EpochKey(f.session, f.conv, 1); ok {
		t.Fatal("the epoch key survived the lock")
	}
	if _, err := f.reader.Read(f.session, f.conv, 0); !errors.Is(err, ErrZeroed) {
		t.Fatalf("read after lock: want ErrZeroed, got %v", err)
	}
	// The unlock flow hands the keys again: a fresh ring loads and reads.
	f2 := newFixture(t, "session-1-unlocked")
	f2.post(t, 1, 1, "hello")
	if got, err := f2.reader.Read(f2.session, f2.conv, 0); err != nil || len(got) != 1 {
		t.Fatalf("after unlock: %d entries, %v", len(got), err)
	}
}

func TestG3ConvRead_BadWrapRefused(t *testing.T) {
	sk := testKey(t)
	rings := NewRingSet()
	ring := NewKeyRing(sk)
	rings.Put("session-1", ring)
	w, err := WrapEpochKey(testKey(t), testConv, 1, testKey(t)) // wrapped to another session key
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.Load("session-1", []WrappedEpochKey{w}); !errors.Is(err, ErrBadWrap) {
		t.Fatalf("want ErrBadWrap, got %v", err)
	}
	if ring.Loaded() {
		t.Fatal("a refused load left keys in the ring")
	}
}

func TestG3ConvRead_NotEntitledRefused(t *testing.T) {
	f := newFixture(t, "session-1")
	f.post(t, 1, 1, "hello")
	f.ent = NewEntitlementTable() // session-1 is entitled to nothing now
	r, err := New(Config{Rings: f.rings, Store: f.store, Cut: f.cut, Ent: f.ent,
		Inner: InnerAuthorityFunc(func(string) (ed25519.PublicKey, bool) { return nil, false })})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read(f.session, f.conv, 0); !errors.Is(err, ErrNotEntitled) {
		t.Fatalf("read: want ErrNotEntitled, got %v", err)
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	in := Inner{Version: InnerVersion, Principal: "owner-1", SessionID: f.session, MessageID: "m", SentAtMs: 2, Body: "x"}
	sig, _ := SignInner(&in, priv)
	s, _ := Seal(f.conv, 1, f.keys[1], in, sig)
	if _, err := r.Post(f.session, in, sig, s); !errors.Is(err, ErrNotEntitled) {
		t.Fatalf("post: want ErrNotEntitled, got %v", err)
	}
}

func TestG3ConvRead_CutEntriesHidden(t *testing.T) {
	f := newFixture(t, "session-1")
	f.post(t, 1, 1, "old")
	f.post(t, 2, 2, "new")
	f.cut.Cut(f.conv, 1) // G3-44: the rotation cut hides epoch 1
	got, err := f.reader.Read(f.session, f.conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Inner.Body != "new" {
		t.Fatalf("cut entries are not hidden: %d entries", len(got))
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	in := Inner{Version: InnerVersion, Principal: "owner-1", SessionID: f.session, MessageID: "m", SentAtMs: 3, Body: "x"}
	sig, _ := SignInner(&in, priv)
	s, _ := Seal(f.conv, 1, f.keys[1], in, sig)
	if _, err := f.reader.Post(f.session, in, sig, s); !errors.Is(err, ErrCut) {
		t.Fatalf("post into a cut epoch: want ErrCut, got %v", err)
	}
}

func TestG3ConvRead_BadCommitmentRefused(t *testing.T) {
	f := newFixture(t, "session-1")
	s := f.post(t, 1, 1, "hello")
	s.Commitment = hex.EncodeToString(make([]byte, contentcrypto.CommitmentSize))
	if _, err := f.store.Append(s); err != nil {
		t.Fatal(err)
	}
	got, err := f.reader.Read(f.session, f.conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("a record with a wrong commitment was returned: %d", len(got))
	}
}

func TestG3ConvRead_BadInnerSignatureRefused(t *testing.T) {
	f := newFixture(t, "session-1")
	_, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	in := Inner{Version: InnerVersion, Principal: "owner-1", SessionID: f.session, MessageID: "m", SentAtMs: 1, Body: "hello"}
	sig, err := SignInner(&in, other) // signed by a key the authority does not name
	if err != nil {
		t.Fatal(err)
	}
	s, err := Seal(f.conv, 1, f.keys[1], in, sig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Append(s); err != nil {
		t.Fatal(err)
	}
	got, err := f.reader.Read(f.session, f.conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("an entry with a bad inner signature was returned: %d", len(got))
	}
	if _, err := f.reader.Post(f.session, in, sig, s); !errors.Is(err, ErrInner) {
		t.Fatalf("post: want ErrInner, got %v", err)
	}
}

func TestG3ConvRead_SecondPasskeyOtherMachineDecryptsOwn(t *testing.T) {
	a := newFixture(t, "session-owner-node-a")
	b := newFixture(t, "session-coowner-node-b")
	a.post(t, 1, 1, "from owner-1")
	b.post(t, 1, 2, "from coowner-1")
	gotA, err := a.reader.Read(a.session, a.conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	gotB, err := b.reader.Read(b.session, b.conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotA) != 1 || gotA[0].Inner.Body != "from owner-1" {
		t.Fatalf("node-a read %d entries", len(gotA))
	}
	if len(gotB) != 1 || gotB[0].Inner.Body != "from coowner-1" {
		t.Fatalf("node-b read %d entries", len(gotB))
	}
	// A third session with no wraps of its own reads nothing.
	sk := testKey(t)
	rings := NewRingSet()
	rings.Put("session-3", NewKeyRing(sk))
	r, err := New(Config{Rings: rings, Store: a.store, Ent: a.ent})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read("session-3", a.conv, 0); !errors.Is(err, ErrNotLoaded) {
		t.Fatalf("want ErrNotLoaded, got %v", err)
	}
}

// fileStore writes the sealed entries to a directory, the way the node's log
// does, so the state directory scan can prove no plaintext reached the disk.
type fileStore struct {
	dir string
	mu  sync.Mutex
	mem *MemoryStore
}

func (f *fileStore) Since(conversation string, after int64) ([]Sealed, error) {
	return f.mem.Since(conversation, after)
}

func (f *fileStore) Append(s Sealed) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, err := json.Marshal(s)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(f.dir, "conv.jsonl"), append(raw, '\n'), 0600); err != nil {
		return 0, err
	}
	return s.Seq, nil
}

func TestG3ConvRead_NoPlaintextOnDisk(t *testing.T) {
	dir := t.TempDir()
	mem := NewMemoryStore()
	fs := &fileStore{dir: dir, mem: mem}
	sk := testKey(t)
	rings := NewRingSet()
	ring := NewKeyRing(sk)
	rings.Put("session-1", ring)
	key := testKey(t)
	w, err := WrapEpochKey(sk, testConv, 1, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.Load("session-1", []WrappedEpochKey{w}); err != nil {
		t.Fatal(err)
	}
	ent := NewEntitlementTable()
	ent.Allow("session-1", testConv)
	r, err := New(Config{Rings: rings, Store: fs, Ent: ent})
	if err != nil {
		t.Fatal(err)
	}
	const body = "the-lunch-plan-for-tuesday"
	_, priv, _ := ed25519.GenerateKey(nil)
	in := Inner{Version: InnerVersion, Principal: "owner-1", SessionID: "session-1", MessageID: "m", SentAtMs: 1, Body: body}
	sig, _ := SignInner(&in, priv)
	s, _ := Seal(testConv, 1, key, in, sig)
	if _, err := r.Post("session-1", in, sig, s); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read("session-1", testConv, 0); err != nil {
		t.Fatal(err)
	}
	rings.Zero("session-1")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(key[:])
	sessHex := hex.EncodeToString(sk[:])
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if strings.Contains(text, body) {
			t.Fatalf("%s holds plaintext", e.Name())
		}
		if strings.Contains(text, keyHex) || strings.Contains(text, sessHex) {
			t.Fatalf("%s holds key material", e.Name())
		}
	}
}

func TestG3ConvRead_NoClockReads(t *testing.T) {
	raw, err := os.ReadFile("convread.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, bad := range []string{"time.Now", "time.Sleep", "time.Tick", "time.After", "time.NewTimer", "time.NewTicker"} {
		if strings.Contains(text, bad) {
			t.Fatalf("convread.go uses %s", bad)
		}
	}
}
