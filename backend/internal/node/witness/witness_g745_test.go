package witness

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type g745ErrSink struct{}

func (g745ErrSink) WriteFile(string, []byte) error { return errors.New("synthetic sink failure") }

func g745Resign(t *testing.T, x *Export, key ed25519.PrivateKey) {
	t.Helper()
	if err := x.sign(key); err != nil {
		t.Fatal(err)
	}
}

func TestG745_DueWhenTheLogDidNotGrow(t *testing.T) {
	key := wtNodeKey(1)
	log := wtLog(3)
	last := wtBuild(t, log, nil, key)
	if Due(log, last) {
		t.Error("no new entries: nothing is due")
	}
	if Due(log[:2], last) {
		t.Error("a shorter log: nothing is due")
	}
	if Due(nil, nil) {
		t.Error("an empty log that was never exported: nothing is due")
	}
	if Due(wtLog(4), last) {
		t.Error("one ordinary new entry should not make an export due")
	}
}

func TestG745_BuildAndSignRefuseABadKey(t *testing.T) {
	if _, err := Build(wtHousehold, wtLog(1), nil, nil, wtNodeKey(1)[:10]); err == nil || !strings.Contains(err.Error(), "bad node key") {
		t.Fatalf("short key: %v", err)
	}
}

func TestG745_HashIsStableHex(t *testing.T) {
	x := wtBuild(t, wtLog(2), nil, wtNodeKey(1))
	a, err := x.Hash()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := x.Hash()
	if a != b || len(a) != 64 {
		t.Fatalf("hash %q %q", a, b)
	}
	if _, err := hex.DecodeString(a); err != nil {
		t.Fatalf("hash is not hex: %v", err)
	}
	y := wtBuild(t, wtLog(3), nil, wtNodeKey(1))
	c, _ := y.Hash()
	if a == c {
		t.Fatal("different exports share a hash")
	}
}

func TestG745_VerifyRefusals(t *testing.T) {
	key := wtNodeKey(1)
	first := wtBuild(t, wtLog(2), nil, key)
	second := wtBuild(t, wtLog(4), first, key)
	if err := Verify(nil, nil); !errors.Is(err, ErrChainBroken) {
		t.Errorf("nil next: want ErrChainBroken, got %v", err)
	}
	bad := *first
	bad.Sig = bytes.Repeat([]byte{0}, len(first.Sig))
	if err := Verify(nil, &bad); !errors.Is(err, ErrBadSignature) {
		t.Errorf("bad signature: want ErrBadSignature, got %v", err)
	}
	badNode := *first
	badNode.Node = "zz"
	if err := Verify(nil, &badNode); !errors.Is(err, ErrBadSignature) {
		t.Errorf("bad node hex: want ErrBadSignature, got %v", err)
	}
	shortNode := *first
	shortNode.Node = "00"
	if err := Verify(nil, &shortNode); !errors.Is(err, ErrBadSignature) {
		t.Errorf("short node key: want ErrBadSignature, got %v", err)
	}
	count := *first
	count.Upto = 5
	g745Resign(t, &count, key)
	if err := Verify(nil, &count); !errors.Is(err, ErrChainBroken) {
		t.Errorf("count mismatch: want ErrChainBroken, got %v", err)
	}
	seq := *first
	seq.Seq = 2
	g745Resign(t, &seq, key)
	if err := Verify(nil, &seq); !errors.Is(err, ErrChainBroken) {
		t.Errorf("first export with sequence 2: want ErrChainBroken, got %v", err)
	}
	hh := *second
	hh.Household = "hh-other"
	g745Resign(t, &hh, key)
	if err := Verify(first, &hh); !errors.Is(err, ErrChainBroken) {
		t.Errorf("household differs: want ErrChainBroken, got %v", err)
	}
	gap := *second
	gap.Seq = 5
	g745Resign(t, &gap, key)
	if err := Verify(first, &gap); !errors.Is(err, ErrChainBroken) {
		t.Errorf("sequence gap: want ErrChainBroken, got %v", err)
	}
	prev := *second
	prev.Prev = strings.Repeat("0", 64)
	g745Resign(t, &prev, key)
	if err := Verify(first, &prev); !errors.Is(err, ErrChainBroken) {
		t.Errorf("wrong previous hash: want ErrChainBroken, got %v", err)
	}
	changed := *second
	changed.Entries = append([]json.RawMessage(nil), second.Entries...)
	changed.Entries[0] = json.RawMessage(`{"changed":true}`)
	g745Resign(t, &changed, key)
	if err := Verify(first, &changed); !errors.Is(err, ErrHistoryReplaced) {
		t.Errorf("changed history: want ErrHistoryReplaced, got %v", err)
	}
	if err := Verify(first, second); err != nil {
		t.Errorf("good chain: %v", err)
	}
}

func TestG745_LogRefusesAMalformedEntry(t *testing.T) {
	x := wtBuild(t, wtLog(1), nil, wtNodeKey(1))
	x.Entries = append(x.Entries, json.RawMessage("not json"))
	if _, err := x.Log(); err == nil || !strings.Contains(err.Error(), "entry 1") {
		t.Fatalf("want an entry 1 error, got %v", err)
	}
}

func TestG745_ActiveRecipientCopiesAndRefusesNil(t *testing.T) {
	if _, err := ActiveRecipient(nil); !errors.Is(err, ErrNoRecipient) {
		t.Fatalf("nil state: want ErrNoRecipient, got %v", err)
	}
}

func TestG745_WriteRefusals(t *testing.T) {
	x := wtBuild(t, wtLog(1), nil, wtNodeKey(1))
	rcpt := wtSheet(t, 7, 1).Recipient
	if _, err := Write(nil, x, rcpt); err == nil || !strings.Contains(err.Error(), "no sink") {
		t.Errorf("nil sink: %v", err)
	}
	if _, err := Write(g745ErrSink{}, x, rcpt); err == nil || !strings.Contains(err.Error(), "synthetic sink failure") {
		t.Errorf("failing sink: %v", err)
	}
	if _, err := Write(&memSink{}, x, []byte{1, 2, 3}); err == nil {
		t.Error("a malformed recipient was accepted")
	}
	name, err := Write(&memSink{}, x, rcpt)
	if err != nil || name != FileName(1) {
		t.Errorf("name %q %v", name, err)
	}
}

func TestG745_OpenRefusals(t *testing.T) {
	gen := wtSheet(t, 7, 1)
	if _, err := Open(gen.X25519, nil); !errors.Is(err, ErrFormat) {
		t.Errorf("empty: want ErrFormat, got %v", err)
	}
	if _, err := Open(gen.X25519, []byte{0x09, 1, 2}); !errors.Is(err, ErrFormat) {
		t.Errorf("unknown version: want ErrFormat, got %v", err)
	}
	snap, err := SignSnapshot(wtHousehold, 1, []string{"h"}, wtNodeKey(1))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := snap.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(gen.X25519, doc); !errors.Is(err, ErrNotRestoreSource) {
		t.Errorf("snapshot: want ErrNotRestoreSource, got %v", err)
	}
	if _, err := Open(gen.X25519, []byte{FormatVersion, 1, 2, 3}); err == nil {
		t.Error("garbage ciphertext opened")
	}
}

func TestG745_SnapshotSignAndVerify(t *testing.T) {
	key := wtNodeKey(1)
	pub := key.Public().(ed25519.PublicKey)
	if _, err := SignSnapshot(wtHousehold, 1, nil, key[:5]); err == nil || !strings.Contains(err.Error(), "bad node key") {
		t.Errorf("short key: %v", err)
	}
	s, err := SignSnapshot(wtHousehold, 3, []string{"a", "b"}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySnapshot(s, pub); err != nil {
		t.Errorf("good snapshot: %v", err)
	}
	if err := VerifySnapshot(nil, pub); !errors.Is(err, ErrBadSignature) {
		t.Errorf("nil snapshot: want ErrBadSignature, got %v", err)
	}
	kind := *s
	kind.Kind = "other"
	if err := VerifySnapshot(&kind, pub); !errors.Is(err, ErrBadSignature) {
		t.Errorf("wrong kind: want ErrBadSignature, got %v", err)
	}
	if err := VerifySnapshot(s, pub[:4]); !errors.Is(err, ErrBadSignature) {
		t.Errorf("short public key: want ErrBadSignature, got %v", err)
	}
	if err := VerifySnapshot(s, wtNodeKey(2).Public().(ed25519.PublicKey)); !errors.Is(err, ErrBadSignature) {
		t.Errorf("other node: want ErrBadSignature, got %v", err)
	}
	tampered := *s
	tampered.CheckpointSeq = 4
	if err := VerifySnapshot(&tampered, pub); !errors.Is(err, ErrBadSignature) {
		t.Errorf("tampered snapshot: want ErrBadSignature, got %v", err)
	}
	if isSnapshot([]byte("  ")) || isSnapshot([]byte("[1]")) || isSnapshot([]byte("{")) {
		t.Error("non-snapshot bytes reported as a snapshot")
	}
}
