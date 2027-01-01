package convread

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"reflect"
	"testing"

	"skeinworks/shim/internal/node/contentcrypto"
)

func g734Signed(t *testing.T, f *fixture, body string) (Inner, Signature) {
	t.Helper()
	in := Inner{Version: InnerVersion, Principal: "owner-1", SessionID: f.session, MessageID: "m-" + body, SentAtMs: 1, Body: body}
	sig, err := SignInner(&in, f.sign)
	if err != nil {
		t.Fatal(err)
	}
	return in, sig
}

func TestG734_SignInnerRejectsBadInput(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignInner(nil, priv); !errors.Is(err, ErrInner) {
		t.Fatalf("nil inner: want ErrInner, got %v", err)
	}
	in := Inner{Version: InnerVersion, Principal: "owner-1"}
	if _, err := SignInner(&in, priv[:10]); !errors.Is(err, ErrInner) {
		t.Fatalf("short key: want ErrInner, got %v", err)
	}
	sig, err := SignInner(&in, priv)
	if err != nil || sig.Alg != "ed25519" || len(sig.Sig) != ed25519.SignatureSize {
		t.Fatalf("good sign: %+v %v", sig.Alg, err)
	}
}

func TestG734_SealAndWrapRejectEmptyConversation(t *testing.T) {
	var key [contentcrypto.KeySize]byte
	if _, err := Seal("", 1, key, Inner{Version: InnerVersion}, Signature{}); !errors.Is(err, ErrBadRecord) {
		t.Fatalf("seal: want ErrBadRecord, got %v", err)
	}
	if _, err := WrapEpochKey(key, "", 1, key); !errors.Is(err, ErrBadWrap) {
		t.Fatalf("wrap: want ErrBadWrap, got %v", err)
	}
}

func TestG734_OpenSealedRejectsMalformed(t *testing.T) {
	f := newFixture(t, "session-1")
	in, sig := g734Signed(t, f, "hello")
	good, err := Seal(f.conv, 1, f.keys[1], in, sig)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := openSealed(f.keys[1], good); err != nil || got.Body != "hello" {
		t.Fatalf("good record: %q %v", got.Body, err)
	}
	bad := map[string]func(s Sealed) Sealed{
		"commitment not hex": func(s Sealed) Sealed { s.Commitment = "zz"; return s },
		"commitment short":   func(s Sealed) Sealed { s.Commitment = "00"; return s },
		"nonce not hex":      func(s Sealed) Sealed { s.Nonce = "zz"; return s },
		"nonce short":        func(s Sealed) Sealed { s.Nonce = "00"; return s },
		"ciphertext not hex": func(s Sealed) Sealed { s.Ciphertext = "zz"; return s },
		"ciphertext tampered": func(s Sealed) Sealed {
			// flip the first byte so the change is never a no-op
			if len(s.Ciphertext) >= 2 && s.Ciphertext[:2] == "00" {
				s.Ciphertext = "ff" + s.Ciphertext[2:]
			} else {
				s.Ciphertext = "00" + s.Ciphertext[2:]
			}
			return s
		},
		"other conversation": func(s Sealed) Sealed { s.Conversation = "conv-2"; return s },
		"other epoch":        func(s Sealed) Sealed { s.Epoch = 2; return s },
	}
	for name, mut := range bad {
		if _, _, err := openSealed(f.keys[1], mut(good)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, _, err := openSealed(f.keys[2], good); !errors.Is(err, ErrBadRecord) {
		t.Errorf("wrong key: want ErrBadRecord, got %v", err)
	}
}

func TestG734_UnwrapKeyRejectsMalformed(t *testing.T) {
	sk := testKey(t)
	k := testKey(t)
	w, err := WrapEpochKey(sk, testConv, 1, k)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := unwrapKey(sk, w); err != nil || got != k {
		t.Fatalf("good wrap: %v", err)
	}
	bad := map[string]func(w WrappedEpochKey) WrappedEpochKey{
		"no conversation":    func(w WrappedEpochKey) WrappedEpochKey { w.Conversation = ""; return w },
		"epoch zero":         func(w WrappedEpochKey) WrappedEpochKey { w.Epoch = 0; return w },
		"nonce not hex":      func(w WrappedEpochKey) WrappedEpochKey { w.Nonce = "zz"; return w },
		"nonce short":        func(w WrappedEpochKey) WrappedEpochKey { w.Nonce = "00"; return w },
		"ciphertext not hex": func(w WrappedEpochKey) WrappedEpochKey { w.Ciphertext = "zz"; return w },
		"ciphertext cut":     func(w WrappedEpochKey) WrappedEpochKey { w.Ciphertext = w.Ciphertext[:4]; return w },
		"other conversation": func(w WrappedEpochKey) WrappedEpochKey { w.Conversation = "conv-2"; return w },
	}
	for name, mut := range bad {
		if _, err := unwrapKey(sk, mut(w)); !errors.Is(err, ErrBadWrap) {
			t.Errorf("%s: want ErrBadWrap, got %v", name, err)
		}
	}
	if _, err := unwrapKey(testKey(t), w); !errors.Is(err, ErrBadWrap) {
		t.Errorf("other session key: want ErrBadWrap, got %v", err)
	}
}

func TestG734_KeyRingNilAndEmptySession(t *testing.T) {
	var nilRing *KeyRing
	if err := nilRing.Load("session-1", nil); !errors.Is(err, ErrZeroed) {
		t.Errorf("nil Load: want ErrZeroed, got %v", err)
	}
	if nilRing.Loaded() || nilRing.Zeroed() {
		t.Error("nil ring reports loaded or zeroed")
	}
	if _, ok := nilRing.EpochKey("session-1", testConv, 1); ok {
		t.Error("nil ring returned a key")
	}
	nilRing.Zero("session-1")
	ring := NewKeyRing(testKey(t))
	if err := ring.Load("", nil); !errors.Is(err, ErrNoSession) {
		t.Errorf("empty session: want ErrNoSession, got %v", err)
	}
	if ring.Loaded() {
		t.Error("fresh ring reports loaded")
	}
}

func TestG734_KeyRingLoadIsAllOrNothing(t *testing.T) {
	sk := testKey(t)
	ring := NewKeyRing(sk)
	w, err := WrapEpochKey(sk, testConv, 1, testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.Load("session-1", []WrappedEpochKey{w}); err != nil {
		t.Fatal(err)
	}
	broken := w
	broken.Ciphertext = "00"
	if err := ring.Load("session-1", []WrappedEpochKey{broken}); !errors.Is(err, ErrBadWrap) {
		t.Fatalf("bad wrap: want ErrBadWrap, got %v", err)
	}
	if _, ok := ring.EpochKey("session-1", testConv, 1); !ok {
		t.Fatal("a refused load dropped the keys the ring already held")
	}
	if err := ring.Load("session-1", nil); !errors.Is(err, ErrZeroed) && ring.Zeroed() {
		t.Fatal(err)
	}
	ring.Zero("session-1")
	if err := ring.Load("session-1", []WrappedEpochKey{w}); !errors.Is(err, ErrZeroed) {
		t.Fatalf("load after zero: want ErrZeroed, got %v", err)
	}
	if ring.Loaded() || !ring.Zeroed() {
		t.Fatal("zeroed ring reports keys")
	}
	if _, ok := ring.EpochKey("session-1", testConv, 1); ok {
		t.Fatal("zeroed ring returned a key")
	}
}

func TestG734_KeyRingEpochKeyMisses(t *testing.T) {
	f := newFixture(t, "session-1")
	ring, ok := f.rings.Get(f.session)
	if !ok {
		t.Fatal("no ring")
	}
	for _, c := range []struct {
		session, conv string
		epoch         uint64
	}{{"session-9", testConv, 1}, {f.session, "conv-9", 1}, {f.session, testConv, 9}} {
		if _, ok := ring.EpochKey(c.session, c.conv, c.epoch); ok {
			t.Errorf("%+v: want no key", c)
		}
	}
	if _, ok := ring.EpochKey(f.session, testConv, 1); !ok {
		t.Error("loaded key missing")
	}
	ring.Zero("session-other")
	if !ring.Loaded() {
		t.Error("zeroing an unknown session dropped the loaded keys")
	}
}

func TestG734_RingSetSessionsAndGuards(t *testing.T) {
	var nilSet *RingSet
	nilSet.Put("a", NewKeyRing(testKey(t)))
	nilSet.Zero("a")
	if _, ok := nilSet.Get("a"); ok {
		t.Error("nil set returned a ring")
	}
	if _, ok := nilSet.EpochKey("a", testConv, 1); ok {
		t.Error("nil set returned a key")
	}
	if nilSet.Sessions() != nil {
		t.Error("nil set listed sessions")
	}
	rs := NewRingSet()
	rs.Put("", NewKeyRing(testKey(t)))
	rs.Put("x", nil)
	if len(rs.Sessions()) != 0 {
		t.Fatal("empty ids or nil rings were registered")
	}
	rs.Put("session-b", NewKeyRing(testKey(t)))
	rs.Put("session-a", NewKeyRing(testKey(t)))
	if got := rs.Sessions(); !reflect.DeepEqual(got, []string{"session-a", "session-b"}) {
		t.Fatalf("sessions: %v", got)
	}
	if _, ok := rs.Get("session-z"); ok {
		t.Error("unknown session found")
	}
	if _, ok := rs.EpochKey("session-z", testConv, 1); ok {
		t.Error("unknown session returned a key")
	}
	rs.Zero("session-z")
	rs.Zero("session-a")
	if _, ok := rs.EpochKey("session-a", testConv, 1); ok {
		t.Error("zeroed session returned a key")
	}
}

func TestG734_MemoryStoreGuards(t *testing.T) {
	var nilStore *MemoryStore
	if _, err := nilStore.Append(Sealed{Conversation: testConv}); !errors.Is(err, ErrBadRecord) {
		t.Errorf("nil append: want ErrBadRecord, got %v", err)
	}
	if got, err := nilStore.Since(testConv, 0); err != nil || got != nil {
		t.Errorf("nil since: %v %v", got, err)
	}
	m := NewMemoryStore()
	if _, err := m.Append(Sealed{}); !errors.Is(err, ErrBadRecord) {
		t.Errorf("no conversation: want ErrBadRecord, got %v", err)
	}
	for i := 0; i < 3; i++ {
		seq, err := m.Append(Sealed{Conversation: testConv})
		if err != nil || seq != int64(i+1) {
			t.Fatalf("append %d: seq %d %v", i, seq, err)
		}
	}
	if seq, _ := m.Append(Sealed{Conversation: testConv, Seq: 7}); seq != 7 {
		t.Fatalf("explicit seq: %d", seq)
	}
	if seq, _ := m.Append(Sealed{Conversation: testConv}); seq != 8 {
		t.Fatalf("next seq after explicit: %d", seq)
	}
	got, _ := m.Since(testConv, 3)
	if len(got) != 2 || got[0].Seq != 7 || got[1].Seq != 8 {
		t.Fatalf("since 3: %+v", got)
	}
	if got, _ := m.Since("conv-none", 0); len(got) != 0 {
		t.Fatalf("unknown conversation: %d", len(got))
	}
}

func TestG734_TablesNilAndEmptyGuards(t *testing.T) {
	var nilEnt *EntitlementTable
	nilEnt.Allow("s", testConv)
	if nilEnt.Entitled("s", testConv) {
		t.Error("nil entitlement table entitled a session")
	}
	e := NewEntitlementTable()
	e.Allow("", testConv)
	e.Allow("s", "")
	if e.Entitled("", testConv) || e.Entitled("s", "") || e.Entitled("s", testConv) {
		t.Error("empty ids were entitled")
	}
	e.Allow("s", testConv)
	if !e.Entitled("s", testConv) || e.Entitled("s", "conv-2") {
		t.Error("allow did not entitle exactly one conversation")
	}
	var nilCut *CutTable
	nilCut.Cut(testConv, 1)
	if nilCut.IsCut(testConv, 1) {
		t.Error("nil cut table reports a cut")
	}
	c := NewCutTable()
	c.Cut("", 1)
	c.Cut(testConv, 1)
	if !c.IsCut(testConv, 1) || c.IsCut(testConv, 2) || c.IsCut("conv-2", 1) {
		t.Error("cut recorded wrongly")
	}
}

func TestG734_NewRequiresParts(t *testing.T) {
	ok := Config{Rings: NewRingSet(), Store: NewMemoryStore(), Ent: NewEntitlementTable()}
	if _, err := New(ok); err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]Config{
		"no rings": {Store: ok.Store, Ent: ok.Ent},
		"no store": {Rings: ok.Rings, Ent: ok.Ent},
		"no ent":   {Rings: ok.Rings, Store: ok.Store},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	var nilReader *Reader
	if _, err := nilReader.Read("s", testConv, 0); !errors.Is(err, ErrZeroed) {
		t.Errorf("nil read: want ErrZeroed, got %v", err)
	}
	if _, err := nilReader.Post("s", Inner{}, Signature{}, Sealed{Conversation: testConv}); !errors.Is(err, ErrZeroed) {
		t.Errorf("nil post: want ErrZeroed, got %v", err)
	}
}

func TestG734_CheckRefusals(t *testing.T) {
	f := newFixture(t, "session-1")
	if _, err := f.reader.Read("", f.conv, 0); !errors.Is(err, ErrNoSession) {
		t.Errorf("empty session: want ErrNoSession, got %v", err)
	}
	if _, err := f.reader.Read(f.session, "", 0); !errors.Is(err, ErrNoSession) {
		t.Errorf("empty conversation: want ErrNoSession, got %v", err)
	}
	if _, err := f.reader.Read("session-unknown", f.conv, 0); !errors.Is(err, ErrNoSession) {
		t.Errorf("unknown session: want ErrNoSession, got %v", err)
	}
	fresh := NewKeyRing(testKey(t))
	f.rings.Put("session-fresh", fresh)
	f.ent.Allow("session-fresh", f.conv)
	if _, err := f.reader.Read("session-fresh", f.conv, 0); !errors.Is(err, ErrNotLoaded) {
		t.Errorf("unloaded ring: want ErrNotLoaded, got %v", err)
	}
}

func TestG734_PostChecks(t *testing.T) {
	f := newFixture(t, "session-1")
	in, sig := g734Signed(t, f, "posted")
	sealed, err := Seal(f.conv, 1, f.keys[1], in, sig)
	if err != nil {
		t.Fatal(err)
	}
	seq, err := f.reader.Post(f.session, in, sig, sealed)
	if err != nil || seq != 1 {
		t.Fatalf("good post: seq %d %v", seq, err)
	}
	got, err := f.reader.Read(f.session, f.conv, 0)
	if err != nil || len(got) != 1 || got[0].Inner.Body != "posted" {
		t.Fatalf("read after post: %d %v", len(got), err)
	}
	if _, err := f.reader.Post(f.session, in, sig, Sealed{Conversation: f.conv, Epoch: 3}); !errors.Is(err, ErrNotLoaded) {
		t.Errorf("epoch without a key: want ErrNotLoaded, got %v", err)
	}
	tampered := sealed
	tampered.Ciphertext = "00" + tampered.Ciphertext[2:]
	if _, err := f.reader.Post(f.session, in, sig, tampered); !errors.Is(err, ErrBadRecord) {
		t.Errorf("tampered record: want ErrBadRecord, got %v", err)
	}
	badSig := sig
	badSig.Sig = bytes.Repeat([]byte{1}, len(sig.Sig))
	if _, err := f.reader.Post(f.session, in, badSig, sealed); !errors.Is(err, ErrInner) {
		t.Errorf("bad inner signature: want ErrInner, got %v", err)
	}
	f.cut.Cut(f.conv, 1)
	if _, err := f.reader.Post(f.session, in, sig, sealed); !errors.Is(err, ErrCut) {
		t.Errorf("cut epoch: want ErrCut, got %v", err)
	}
	if _, err := f.reader.Post("session-unknown", in, sig, sealed); !errors.Is(err, ErrNoSession) {
		t.Errorf("unknown session: want ErrNoSession, got %v", err)
	}
}

func TestG734_ReadDropsRecordsWithoutKeyAndKeepsLatestPerSeq(t *testing.T) {
	f := newFixture(t, "session-1")
	f.post(t, 1, 1, "first")
	in, sig := g734Signed(t, f, "nokey")
	other, err := Seal(f.conv, 5, testKey(t), in, sig)
	if err != nil {
		t.Fatal(err)
	}
	other.Seq = 2
	if _, err := f.store.Append(other); err != nil {
		t.Fatal(err)
	}
	f.post(t, 1, 3, "old")
	f.post(t, 1, 3, "new")
	got, err := f.reader.Read(f.session, f.conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Inner.Body != "first" || got[1].Inner.Body != "new" {
		bodies := []string{}
		for _, p := range got {
			bodies = append(bodies, p.Inner.Body)
		}
		t.Fatalf("read: %v", bodies)
	}
	if latestBySeq(nil) != nil {
		t.Error("latestBySeq of nothing is not nil")
	}
}
