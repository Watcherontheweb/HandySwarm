package authlog

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

func nodeKey(tag byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = tag
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

// cpEnv is a writer over a log with a controllable clock, sync flag and a
// record of what was published.
type cpEnv struct {
	t         *testing.T
	dir       string
	log       *Log
	pub       ed25519.PublicKey
	priv      ed25519.PrivateKey
	now       int64
	synced    bool
	published []Checkpoint
	w         *Writer
}

func newCPEnv(t *testing.T) *cpEnv {
	t.Helper()
	e := &cpEnv{t: t, dir: stateDir(t), now: 1_700_000_000_000, synced: true}
	e.pub, e.priv = nodeKey(1)
	e.reopen()
	return e
}

// reopen simulates a restart: a new Log and a new Writer over the same files.
func (e *cpEnv) reopen() {
	if e.log != nil {
		e.log.Close()
	}
	e.log = openLog(e.t, e.dir)
	e.w = &Writer{
		Log:        e.log,
		Household:  "household-1",
		NodeKey:    e.priv,
		Clock:      func() int64 { return e.now },
		TimeSynced: func() bool { return e.synced },
		Publish:    func(c Checkpoint) { e.published = append(e.published, c) },
	}
}

func (e *cpEnv) next(nonce string) Checkpoint {
	e.t.Helper()
	e.now += 1000
	c, err := e.w.Next(nonce)
	if err != nil {
		e.t.Fatalf("Next(%s): %v", nonce, err)
	}
	return c
}

func (e *cpEnv) savedSeqs() []uint64 {
	e.t.Helper()
	if err := e.log.ensureCheckpoints(); err != nil {
		e.t.Fatal(err)
	}
	rows, err := e.log.db.Query("SELECT seq FROM checkpoints ORDER BY seq")
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []uint64
	for rows.Next() {
		var s uint64
		if err := rows.Scan(&s); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func TestG2Checkpoint_SequenceOneToFiveVerifies(t *testing.T) {
	e := newCPEnv(t)
	var prev *Checkpoint
	for i := 1; i <= 5; i++ {
		c := e.next(fmt.Sprintf("nonce-%d", i))
		if c.Seq != uint64(i) {
			t.Fatalf("checkpoint %d has seq %d", i, c.Seq)
		}
		if i == 1 && c.PrevHash != "" {
			t.Fatal("the first checkpoint has a prev hash")
		}
		if err := Verify(prev, c, e.pub); err != nil {
			t.Fatalf("checkpoint %d: %v", i, err)
		}
		if c.Household != "household-1" || c.Nonce != fmt.Sprintf("nonce-%d", i) {
			t.Fatalf("checkpoint %d fields: %+v", i, c)
		}
		cc := c
		prev = &cc
	}
	if got := e.savedSeqs(); !reflect.DeepEqual(got, []uint64{1, 2, 3, 4, 5}) {
		t.Fatalf("saved seqs: %v", got)
	}
	if len(e.published) != 5 {
		t.Fatalf("published %d checkpoints", len(e.published))
	}
}

func TestG2Checkpoint_HashChainsToPrevious(t *testing.T) {
	e := newCPEnv(t)
	c1 := e.next("n1")
	c2 := e.next("n2")
	h1, err := c1.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if c2.PrevHash != h1 {
		t.Fatalf("prev hash %q, want %q", c2.PrevHash, h1)
	}
	h2, _ := c2.Hash()
	if h1 == h2 {
		t.Fatal("two checkpoints share a hash")
	}
}

func TestG2Checkpoint_HashIgnoresSigAndCoversFields(t *testing.T) {
	e := newCPEnv(t)
	c := e.next("n1")
	base, _ := c.Hash()
	d := c
	d.Sig = []byte{1}
	if h, _ := d.Hash(); h != base {
		t.Fatal("the signature changed the hash")
	}
	muts := map[string]func(*Checkpoint){
		"household": func(x *Checkpoint) { x.Household = "h2" },
		"seq":       func(x *Checkpoint) { x.Seq++ },
		"prev":      func(x *Checkpoint) { x.PrevHash = "ab" },
		"heads":     func(x *Checkpoint) { x.Heads = []string{"ab"} },
		"time":      func(x *Checkpoint) { x.NodeTimeMs++ },
		"nonce":     func(x *Checkpoint) { x.Nonce = "other" },
		"citations": func(x *Checkpoint) { x.Citations = map[string]string{"node-2": "ab"} },
	}
	for name, m := range muts {
		x := c
		m(&x)
		if h, _ := x.Hash(); h == base {
			t.Errorf("%s is not covered by the hash", name)
		}
	}
	nilCit := c
	nilCit.Citations = nil
	emptyCit := c
	emptyCit.Citations = map[string]string{}
	h1, _ := nilCit.Hash()
	h2, _ := emptyCit.Hash()
	if h1 != h2 {
		t.Fatal("nil and empty citations hash differently")
	}
}

func TestG2Checkpoint_CrashBetweenSignAndSaveResumesAtSameSeq(t *testing.T) {
	e := newCPEnv(t)
	e.next("n1")
	e.next("n2")
	crash := errors.New("simulated crash")
	e.w.afterSign = func() error { return crash }
	e.now += 1000
	if _, err := e.w.Next("n3-lost"); !errors.Is(err, crash) {
		t.Fatalf("want the simulated crash, got %v", err)
	}
	if got := e.savedSeqs(); !reflect.DeepEqual(got, []uint64{1, 2}) {
		t.Fatalf("a checkpoint was saved by a crashed Next: %v", got)
	}
	if len(e.published) != 2 {
		t.Fatal("a crashed Next published something")
	}
	e.reopen()
	last, err := e.w.Resume()
	if err != nil || last == nil || last.Seq != 2 {
		t.Fatalf("resume: %+v %v", last, err)
	}
	c := e.next("n3")
	if c.Seq != 3 {
		t.Fatalf("after a crash before save, want the SAME seq 3, got %d", c.Seq)
	}
	e.assertChainVerifies()
}

func TestG2Checkpoint_CrashBetweenSaveAndPublishResumesAtNext(t *testing.T) {
	e := newCPEnv(t)
	e.next("n1")
	crash := errors.New("simulated crash")
	e.w.afterSave = func() error { return crash }
	e.now += 1000
	if _, err := e.w.Next("n2-saved"); !errors.Is(err, crash) {
		t.Fatalf("want the simulated crash, got %v", err)
	}
	if got := e.savedSeqs(); !reflect.DeepEqual(got, []uint64{1, 2}) {
		t.Fatalf("the checkpoint was not on disk before the crash: %v", got)
	}
	if len(e.published) != 1 {
		t.Fatalf("a checkpoint was published after the crash point: %d", len(e.published))
	}
	e.reopen()
	last, err := e.w.Resume()
	if err != nil || last == nil || last.Seq != 2 || last.Nonce != "n2-saved" {
		t.Fatalf("resume: %+v %v", last, err)
	}
	c := e.next("n3")
	if c.Seq != 3 {
		t.Fatalf("after a crash after save, want seq 3, got %d", c.Seq)
	}
	h2, _ := last.Hash()
	if c.PrevHash != h2 {
		t.Fatal("the new checkpoint does not extend the saved one")
	}
	if got := e.savedSeqs(); !reflect.DeepEqual(got, []uint64{1, 2, 3}) {
		t.Fatalf("saved seqs: %v", got)
	}
	e.assertChainVerifies()
}

func (e *cpEnv) assertChainVerifies() {
	e.t.Helper()
	all, err := e.log.Checkpoints()
	if err != nil {
		e.t.Fatal(err)
	}
	var prev *Checkpoint
	for i := range all {
		if err := Verify(prev, all[i], e.pub); err != nil {
			e.t.Fatalf("saved checkpoint %d: %v", all[i].Seq, err)
		}
		prev = &all[i]
	}
}

func TestG2Checkpoint_SavedBeforePublish(t *testing.T) {
	e := newCPEnv(t)
	e.w.Publish = func(c Checkpoint) {
		got, err := e.log.CheckpointAt(c.Seq)
		if err != nil {
			t.Errorf("checkpoint %d was published before it was saved: %v", c.Seq, err)
			return
		}
		if !reflect.DeepEqual(got.Sig, c.Sig) {
			t.Error("the saved checkpoint differs from the published one")
		}
		e.published = append(e.published, c)
	}
	e.next("n1")
	e.next("n2")
	if len(e.published) != 2 {
		t.Fatalf("published %d", len(e.published))
	}
}

func TestG2Checkpoint_FailedSaveDoesNotPublish(t *testing.T) {
	a := newCPEnv(t)
	e := a
	e.next("n1")
	// A second writer over the same file takes seq 2 between A's sign and save.
	other := &Writer{Log: e.log, Household: "household-1", NodeKey: e.priv,
		Clock: func() int64 { return e.now + 5 }, TimeSynced: func() bool { return true }}
	e.w.afterSign = func() error {
		_, err := other.Next("other")
		return err
	}
	e.now += 1000
	_, err := e.w.Next("mine")
	if err == nil {
		t.Fatal("a second checkpoint with seq 2 was saved")
	}
	if len(e.published) != 1 {
		t.Fatalf("the losing writer published: %d", len(e.published))
	}
	if got := e.savedSeqs(); !reflect.DeepEqual(got, []uint64{1, 2}) {
		t.Fatalf("saved seqs: %v", got)
	}
	e.assertChainVerifies()
}

func TestG2Checkpoint_UnsyncedClockRefused(t *testing.T) {
	e := newCPEnv(t)
	e.synced = false
	if _, err := e.w.Next("n1"); !errors.Is(err, ErrUnsynced) {
		t.Fatalf("want ErrUnsynced, got %v", err)
	}
	if len(e.savedSeqs()) != 0 || len(e.published) != 0 {
		t.Fatal("an unsynced Next left a trace")
	}
	e.synced = true
	if c := e.next("n1"); c.Seq != 1 {
		t.Fatalf("seq after the refusal: %d", c.Seq)
	}
	e.w.TimeSynced = nil
	if _, err := e.w.Next("n2"); !errors.Is(err, ErrUnsynced) {
		t.Fatalf("a missing sync check must count as unsynced, got %v", err)
	}
}

func TestG2Checkpoint_ClockGoingBackwardsRefused(t *testing.T) {
	e := newCPEnv(t)
	c1 := e.next("n1")
	e.now = c1.NodeTimeMs - 1
	if _, err := e.w.Next("n2"); !errors.Is(err, ErrClockBackwards) {
		t.Fatalf("want ErrClockBackwards, got %v", err)
	}
	if got := e.savedSeqs(); !reflect.DeepEqual(got, []uint64{1}) {
		t.Fatalf("saved seqs: %v", got)
	}
	e.now = c1.NodeTimeMs // equal time is allowed
	if c := e.next("n2"); c.Seq != 2 {
		t.Fatalf("seq %d", c.Seq)
	}
}

func TestG2Checkpoint_ClockBackwardsAcrossRestartRefused(t *testing.T) {
	e := newCPEnv(t)
	c1 := e.next("n1")
	e.reopen()
	e.now = c1.NodeTimeMs - 500
	if _, err := e.w.Next("n2"); !errors.Is(err, ErrClockBackwards) {
		t.Fatalf("want ErrClockBackwards after restart, got %v", err)
	}
}

func TestG2Checkpoint_WriterRefusesMissingPieces(t *testing.T) {
	e := newCPEnv(t)
	build := func(edit func(*Writer)) *Writer {
		w := &Writer{Log: e.log, Household: "household-1", NodeKey: e.priv,
			Clock: func() int64 { return e.now }, TimeSynced: func() bool { return true }}
		edit(w)
		return w
	}
	if _, err := build(func(w *Writer) { w.Clock = nil }).Next("n"); err == nil {
		t.Fatal("a writer with no clock was accepted")
	}
	if _, err := build(func(w *Writer) { w.NodeKey = ed25519.PrivateKey([]byte{1}) }).Next("n"); err == nil {
		t.Fatal("a writer with a bad node key was accepted")
	}
	if _, err := build(func(w *Writer) { w.Log = nil }).Next("n"); err == nil {
		t.Fatal("a writer with no log was accepted")
	}
	if len(e.savedSeqs()) != 0 {
		t.Fatal("a refused writer saved a checkpoint")
	}
}

func signedCP(priv ed25519.PrivateKey, seq uint64, prevHash string, at int64) Checkpoint {
	c := Checkpoint{Household: "household-1", Seq: seq, PrevHash: prevHash, Heads: []string{}, NodeTimeMs: at, Nonce: "n"}
	h, err := c.hashBytes()
	if err != nil {
		panic(err)
	}
	c.Sig = ed25519.Sign(priv, h)
	return c
}

func faultReason(t *testing.T, err error) string {
	t.Helper()
	if !errors.Is(err, ErrNodeKeyDuplicate) {
		t.Fatalf("want ErrNodeKeyDuplicate, got %v", err)
	}
	var f *NodeKeyFault
	if !errors.As(err, &f) {
		t.Fatalf("no *NodeKeyFault in %v", err)
	}
	return f.Reason
}

func TestG2Checkpoint_VerifyRejections(t *testing.T) {
	pub, priv := nodeKey(1)
	_, otherPriv := nodeKey(2)
	c1 := signedCP(priv, 1, "", 100)
	h1, _ := c1.Hash()
	c2 := signedCP(priv, 2, h1, 200)

	if err := Verify(nil, c1, pub); err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := Verify(&c1, c2, pub); err != nil {
		t.Fatalf("second: %v", err)
	}

	// Tampered signature and wrong key.
	bad := c2
	bad.Sig = append([]byte(nil), c2.Sig...)
	bad.Sig[0] ^= 1
	if err := Verify(&c1, bad, pub); !errors.Is(err, ErrBadCheckpointSig) {
		t.Fatalf("tampered sig: %v", err)
	}
	tampered := c2
	tampered.Nonce = "changed"
	if err := Verify(&c1, tampered, pub); !errors.Is(err, ErrBadCheckpointSig) {
		t.Fatalf("tampered field: %v", err)
	}
	if err := Verify(&c1, signedCP(otherPriv, 2, h1, 200), pub); !errors.Is(err, ErrBadCheckpointSig) {
		t.Fatalf("wrong key: %v", err)
	}
	if err := Verify(&c1, c2, ed25519.PublicKey([]byte{1, 2})); !errors.Is(err, ErrBadCheckpointSig) {
		t.Fatalf("short key: %v", err)
	}

	// Gap.
	if r := faultReason(t, Verify(&c1, signedCP(priv, 3, h1, 300), pub)); r != "gap" {
		t.Fatalf("gap reason %q", r)
	}
	if r := faultReason(t, Verify(nil, signedCP(priv, 2, h1, 300), pub)); r != "gap" {
		t.Fatalf("first-not-1 reason %q", r)
	}
	// Repeat.
	if r := faultReason(t, Verify(&c2, signedCP(priv, 2, h1, 250), pub)); r != "repeat" {
		t.Fatalf("repeat reason %q", r)
	}
	if r := faultReason(t, Verify(&c2, c1, pub)); r != "repeat" {
		t.Fatalf("older reason %q", r)
	}
	// Fork: seq is right, but it extends a different previous checkpoint.
	if r := faultReason(t, Verify(&c1, signedCP(priv, 2, "00ff", 200), pub)); r != "fork" {
		t.Fatalf("fork reason %q", r)
	}
	if r := faultReason(t, Verify(nil, signedCP(priv, 1, "00ff", 100), pub)); r != "fork" {
		t.Fatalf("first-with-prev reason %q", r)
	}
	// Time going backwards.
	if err := Verify(&c2, signedCP(priv, 3, mustCPHash(t, c2), 199), pub); !errors.Is(err, ErrClockBackwards) {
		t.Fatalf("backwards: %v", err)
	}
	// A forged repeat that is not signed by the node key is not a fault.
	if err := Verify(&c2, signedCP(otherPriv, 2, h1, 250), pub); errors.Is(err, ErrNodeKeyDuplicate) {
		t.Fatal("an unsigned repeat was reported as a node key fault")
	}
}

func mustCPHash(t *testing.T, c Checkpoint) string {
	t.Helper()
	h, err := c.Hash()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestG2Checkpoint_TriggersRefuseUpdateAndDelete(t *testing.T) {
	e := newCPEnv(t)
	e.next("n1")
	if _, err := e.log.db.Exec("UPDATE checkpoints SET bytes = x'00'"); err == nil {
		t.Fatal("UPDATE on checkpoints was allowed")
	}
	if _, err := e.log.db.Exec("UPDATE checkpoints SET seq = 9"); err == nil {
		t.Fatal("UPDATE of seq was allowed")
	}
	if _, err := e.log.db.Exec("DELETE FROM checkpoints"); err == nil {
		t.Fatal("DELETE on checkpoints was allowed")
	}
	if got := e.savedSeqs(); !reflect.DeepEqual(got, []uint64{1}) {
		t.Fatalf("saved seqs: %v", got)
	}
}

func TestG2Checkpoint_HeadsSortedAndExcludeCited(t *testing.T) {
	e := newCPEnv(t)
	mk := func(id string, parents []string, adm []string) entry.Entry {
		x := mkEntry(id, 1, fmt.Sprintf(`{"id":%q}`, id))
		x.Parents = parents
		if adm != nil {
			x.Admission = &entry.Admission{Node: "node-1", Parents: adm, CheckpointSeq: 1, Nonce: id}
		}
		return x
	}
	a := mk("a", nil, nil)
	ha := hashOf(t, a)
	b := mk("b", []string{ha}, nil)
	hb := hashOf(t, b)
	c := mk("c", []string{ha, "ffffffff"}, nil) // cites A and an unknown hash
	hc := hashOf(t, c)
	d := mk("d", nil, []string{hb}) // cites B only through its admission block
	hd := hashOf(t, d)
	for _, x := range []entry.Entry{a, b, c, d} {
		if _, err := e.log.Append(x); err != nil {
			t.Fatal(err)
		}
	}
	heads, err := e.log.Heads()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{hc, hd}
	sort.Strings(want)
	if !reflect.DeepEqual(heads, want) {
		t.Fatalf("heads %v, want %v", heads, want)
	}
	cp := e.next("n1")
	if !reflect.DeepEqual(cp.Heads, want) {
		t.Fatalf("checkpoint heads %v, want %v", cp.Heads, want)
	}
	if !sort.StringsAreSorted(cp.Heads) {
		t.Fatal("heads are not sorted")
	}
	if cp.Citations == nil || len(cp.Citations) != 0 {
		t.Fatalf("citations must be an empty map in Gate 2, got %v", cp.Citations)
	}
	_ = hb
}

func TestG2Checkpoint_EmptyLogHasEmptyHeads(t *testing.T) {
	e := newCPEnv(t)
	c := e.next("n1")
	if c.Heads == nil || len(c.Heads) != 0 {
		t.Fatalf("heads of an empty log: %#v", c.Heads)
	}
}

func TestG2Checkpoint_ResumeOnEmptyTable(t *testing.T) {
	e := newCPEnv(t)
	last, err := e.w.Resume()
	if err != nil || last != nil {
		t.Fatalf("resume on an empty table: %+v %v", last, err)
	}
}

func TestG2Checkpoint_RestartKeepsChainAcrossManyRestarts(t *testing.T) {
	e := newCPEnv(t)
	for i := 1; i <= 4; i++ {
		e.next(fmt.Sprintf("n%d", i))
		e.reopen()
	}
	if c := e.next("n5"); c.Seq != 5 {
		t.Fatalf("seq %d", c.Seq)
	}
	e.assertChainVerifies()
}
