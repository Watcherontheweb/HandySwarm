package witness

// G3-26 tests: authority-log export (Due, chained Write/Verify, encryption to
// the active sheet generation) and the signed heads snapshot. The Sink is an
// in-memory fake defined here: Gate 3 has no production sink.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/sheet"
)

const wtHousehold = "hh-witness-test"

type memSink struct{ files map[string][]byte }

func (m *memSink) WriteFile(name string, b []byte) error {
	if m.files == nil {
		m.files = map[string][]byte{}
	}
	m.files[name] = append([]byte{}, b...)
	return nil
}

func wtNodeKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func wtSheet(t *testing.T, b byte, gen uint32) sheet.Keys {
	t.Helper()
	seed, err := sheet.NewSeed(bytes.NewReader(bytes.Repeat([]byte{b}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	k, err := sheet.Derive(seed, wtHousehold, gen)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func wtEntry(kind string, seq uint64) entry.Entry {
	return entry.Entry{V: 1, Kind: kind, Household: wtHousehold,
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-test"}, SignerSeq: seq,
		Parents: []string{}, Body: json.RawMessage(fmt.Sprintf(`{"n":%d}`, seq))}
}

func wtLog(n int) []entry.Entry {
	var out []entry.Entry
	for i := 0; i < n; i++ {
		out = append(out, wtEntry("principal.create", uint64(i+1)))
	}
	return out
}

func wtBuild(t *testing.T, log []entry.Entry, prev *Export, key ed25519.PrivateKey) *Export {
	t.Helper()
	x, err := Build(wtHousehold, log, []string{"head-" + fmt.Sprint(len(log))}, prev, key)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestG3Witness_DueAfterRevocationClass(t *testing.T) {
	log := wtLog(3)
	if !Due(log, nil) {
		t.Fatal("never exported: an export is due")
	}
	last := wtBuild(t, log, nil, wtNodeKey(1))
	if Due(log, last) {
		t.Fatal("nothing new since the export: not due")
	}
	log = append(log, wtEntry("principal.create", 9))
	if Due(log, last) {
		t.Fatal("one ordinary entry: not due")
	}
	log = append(log, wtEntry("sheet.rotate", 10))
	if !Due(log, last) {
		t.Fatal("a revocation-class entry since the export: due")
	}
}

func TestG3Witness_DueAfter50Entries(t *testing.T) {
	log := wtLog(1)
	last := wtBuild(t, log, nil, wtNodeKey(1))
	log = append(log, wtLog(49)...)
	if Due(log, last) {
		t.Fatal("49 authority entries: not due")
	}
	log = append(log, wtEntry("principal.create", 99))
	if !Due(log, last) {
		t.Fatal("50 authority entries: due")
	}
}

func TestG3Witness_ChainVerified(t *testing.T) {
	key := wtNodeKey(1)
	x1 := wtBuild(t, wtLog(2), nil, key)
	x2 := wtBuild(t, wtLog(5), x1, key)
	if x1.Seq != 1 || x2.Seq != 2 || x2.Prev == "" {
		t.Fatalf("sequence/chain: %d %d %q", x1.Seq, x2.Seq, x2.Prev)
	}
	if err := Verify(nil, x1); err != nil {
		t.Fatalf("first export: %v", err)
	}
	if err := Verify(x1, x2); err != nil {
		t.Fatalf("chained export: %v", err)
	}
	// A replacement node signs the next export with its own key: still a chain.
	x3 := wtBuild(t, wtLog(6), x2, wtNodeKey(2))
	if err := Verify(x2, x3); err != nil {
		t.Fatalf("export by a replacement node: %v", err)
	}
	// Negative: a skipped sequence number.
	bad := *x2
	bad.Seq = 3
	resign(t, &bad, key)
	if err := Verify(x1, &bad); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("skipped sequence: %v, want ErrChainBroken", err)
	}
	// Negative: a wrong previous hash.
	bad = *x2
	bad.Prev = "00"
	resign(t, &bad, key)
	if err := Verify(x1, &bad); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("wrong previous hash: %v, want ErrChainBroken", err)
	}
	// Negative: another household.
	bad = *x2
	bad.Household = "hh-other"
	resign(t, &bad, key)
	if err := Verify(x1, &bad); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("other household: %v, want ErrChainBroken", err)
	}
	// Negative: a first export that claims a predecessor.
	bad = *x2
	if err := Verify(nil, &bad); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("first export with a predecessor: %v, want ErrChainBroken", err)
	}
	// Negative: a bad signature.
	bad = *x2
	bad.Heads = []string{"other"}
	if err := Verify(x1, &bad); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("altered after signing: %v, want ErrBadSignature", err)
	}
}

func resign(t *testing.T, x *Export, key ed25519.PrivateKey) {
	t.Helper()
	if err := x.sign(key); err != nil {
		t.Fatal(err)
	}
}

func TestG3Witness_ReplacedHistoryDetected(t *testing.T) {
	key := wtNodeKey(1)
	log := wtLog(4)
	x1 := wtBuild(t, log, nil, key)
	// A later compromised node rewrites an exported entry and signs a valid
	// looking next export: the chain check refuses it.
	forged := append([]entry.Entry{}, log...)
	forged[1] = wtEntry("principal.create", 77)
	forged = append(forged, wtEntry("principal.create", 5))
	x2 := wtBuild(t, forged, x1, wtNodeKey(3))
	if err := Verify(x1, x2); !errors.Is(err, ErrHistoryReplaced) {
		t.Fatalf("rewritten history: %v, want ErrHistoryReplaced", err)
	}
	// Dropping an exported entry is a replacement too.
	x2 = wtBuild(t, log[:3], x1, key)
	if err := Verify(x1, x2); !errors.Is(err, ErrHistoryReplaced) {
		t.Fatalf("truncated history: %v, want ErrHistoryReplaced", err)
	}
}

func TestG3Witness_EncryptedToActiveSheet(t *testing.T) {
	gen1, gen2 := wtSheet(t, 7, 1), wtSheet(t, 7, 2)
	x := wtBuild(t, wtLog(3), nil, wtNodeKey(1))
	// The recipient is the active generation's, read from the fold state.
	st := fold.NewState()
	if _, err := ActiveRecipient(st); !errors.Is(err, ErrNoRecipient) {
		t.Fatalf("state without a sheet: %v, want ErrNoRecipient", err)
	}
	st.Sheet.Generation, st.Sheet.AgeRecipient = 2, gen2.Recipient
	rcpt, err := ActiveRecipient(st)
	if err != nil {
		t.Fatal(err)
	}
	var sink memSink
	name, err := Write(&sink, x, rcpt)
	if err != nil {
		t.Fatal(err)
	}
	blob := sink.files[name]
	if len(blob) == 0 {
		t.Fatal("nothing written to the sink")
	}
	if bytes.Contains(blob, []byte("principal.create")) || bytes.Contains(blob, []byte(wtHousehold)) {
		t.Fatal("plaintext in the written export")
	}
	got, err := Open(gen2.X25519, blob)
	if err != nil {
		t.Fatalf("open with the derived identity: %v", err)
	}
	if got.Seq != 1 || len(got.Entries) != 3 {
		t.Fatalf("opened export: seq %d, %d entries", got.Seq, len(got.Entries))
	}
	es, err := got.Log()
	if err != nil || len(es) != 3 || es[2].SignerSeq != 3 {
		t.Fatalf("restored log: %v %+v", err, es)
	}
	if _, err := Open(gen1.X25519, blob); err == nil {
		t.Fatal("an older generation's identity opened the export")
	}
	if _, err := Open(wtSheet(t, 8, 2).X25519, blob); err == nil {
		t.Fatal("another sheet's identity opened the export")
	}
	if _, err := Write(&sink, x, nil); !errors.Is(err, ErrNoRecipient) {
		t.Fatalf("no recipient: %v, want ErrNoRecipient", err)
	}
	if blob[0] != FormatVersion {
		t.Fatalf("format version byte %#x", blob[0])
	}
}

func TestG3Witness_SnapshotNotRestoreSource(t *testing.T) {
	key := wtNodeKey(1)
	s, err := SignSnapshot(wtHousehold, 12, []string{"h1", "h2"}, key)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	if err := VerifySnapshot(s, pub); err != nil {
		t.Fatalf("snapshot verify: %v", err)
	}
	bad := *s
	bad.Heads = []string{"h1"}
	if err := VerifySnapshot(&bad, pub); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("altered snapshot: %v, want ErrBadSignature", err)
	}
	if err := VerifySnapshot(s, wtNodeKey(2).Public().(ed25519.PublicKey)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("other node key: %v, want ErrBadSignature", err)
	}
	// It carries heads only: no entries to restore from.
	ty := reflect.TypeOf(Snapshot{})
	for i := 0; i < ty.NumField(); i++ {
		if ty.Field(i).Type == reflect.TypeOf([]entry.Entry{}) || ty.Field(i).Name == "Entries" {
			t.Fatalf("snapshot field %s carries entries", ty.Field(i).Name)
		}
	}
	raw, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(wtSheet(t, 7, 1).X25519, raw); !errors.Is(err, ErrNotRestoreSource) {
		t.Fatalf("opening a snapshot as an export: %v, want ErrNotRestoreSource", err)
	}
}

// R1 to R5: no clocks, sleeps, timers or randomness of our own in the
// package source.
func TestG3Witness_NoClockRead(t *testing.T) {
	for _, f := range []string{"export.go", "snapshot.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, pat := range []string{`"time"`, `time.`, `Sleep`, `go func`, `math/rand`} {
			if regexp.MustCompile(pat).Match(src) {
				t.Errorf("%s matches %s", f, pat)
			}
		}
	}
}
