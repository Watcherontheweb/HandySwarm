package authlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"

	_ "skeinworks/shim/internal/sqlitedrv"
)

// The entries table is created by the log slice; admission tests create it
// with the same shape so heads and checkpoints can be exercised without the
// full log API.
const testEntriesSchema = `
CREATE TABLE IF NOT EXISTS entries (
	seq   INTEGER PRIMARY KEY,
	hash  TEXT NOT NULL UNIQUE,
	bytes BLOB NOT NULL
);
`

type testEnv struct {
	log     *Log
	db      *sql.DB
	nodeKey ed25519.PrivateKey
	nodePub ed25519.PublicKey
	author  ed25519.PrivateKey
	authorP ed25519.PublicKey
	sheet   ed25519.PrivateKey
	sheetP  ed25519.PublicKey
	nowMs   int64
	synced  bool
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(testEntriesSchema); err != nil {
		t.Fatalf("entries schema: %v", err)
	}
	l := &Log{db: db}
	if err := l.ensureCheckpoints(); err != nil {
		t.Fatalf("checkpoint schema: %v", err)
	}
	nodePub, nodeKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("node key: %v", err)
	}
	authorPub, author, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("author key: %v", err)
	}
	sheetPub, sheet, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("sheet key: %v", err)
	}
	return &testEnv{log: l, db: db, nodeKey: nodeKey, nodePub: nodePub, author: author, authorP: authorPub, sheet: sheet, sheetP: sheetPub, nowMs: 1000, synced: true}
}

func (env *testEnv) admitter(policy uint64) *Admitter {
	return &Admitter{Log: env.log, NodeKey: env.nodeKey, Node: "node-a.example", Policy: policy}
}

func (env *testEnv) writer() *Writer {
	return &Writer{
		Log:        env.log,
		Household:  "household-1",
		NodeKey:    env.nodeKey,
		Clock:      func() int64 { env.nowMs += 10; return env.nowMs },
		TimeSynced: func() bool { return env.synced },
	}
}

// advance writes n checkpoints through the Writer with the fake clock.
func (env *testEnv) advance(t *testing.T, n int) {
	t.Helper()
	w := env.writer()
	for i := 0; i < n; i++ {
		if _, err := w.Next("cp-nonce"); err != nil {
			t.Fatalf("checkpoint %d: %v", i, err)
		}
	}
}

// appendEntry stores an entry so it becomes a head.
func (env *testEnv) appendEntry(t *testing.T, e entry.Entry) string {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	_, err = env.db.Exec(`INSERT INTO entries(seq, hash, bytes)
		VALUES ((SELECT COALESCE(MAX(seq),0)+1 FROM entries), ?, ?)`, h, raw)
	if err != nil {
		t.Fatalf("append entry: %v", err)
	}
	return h
}

func signedEntry(t *testing.T, env *testEnv, kind string, body map[string]any, adm *entry.Admission) entry.Entry {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	e := entry.Entry{
		V:         1,
		Kind:      kind,
		Body:      raw,
		Admission: adm,
	}
	if err := entry.SignEd25519(&e, entry.Signer{Kind: entry.SignerCredential, ID: "owner-1"}, env.author); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return e
}

func TestG2Admission_TicketThenAdmitInsideWindow(t *testing.T) {
	env := newTestEnv(t)
	env.advance(t, 2)
	a := env.admitter(0)
	tk, err := a.IssueTicket()
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if tk.Node != "node-a.example" {
		t.Fatalf("ticket node = %q", tk.Node)
	}
	if tk.CheckpointSeq != 2 {
		t.Fatalf("ticket seq = %d, want 2", tk.CheckpointSeq)
	}
	if len(tk.Nonce) != 32 {
		t.Fatalf("nonce length = %d, want 32", len(tk.Nonce))
	}
	heads, err := env.log.Heads()
	if err != nil {
		t.Fatalf("heads: %v", err)
	}
	if len(tk.Parents) != len(heads) {
		t.Fatalf("ticket parents = %v, want heads %v", tk.Parents, heads)
	}
	adm := &entry.Admission{Node: tk.Node, Parents: tk.Parents, CheckpointSeq: tk.CheckpointSeq, Nonce: tk.Nonce}
	e := signedEntry(t, env, "policy.set", map[string]any{"level": 1}, adm)
	if err := a.VerifyAdmission(e, env.authorP); err != nil {
		t.Fatalf("verify: %v", err)
	}
	sig, err := a.Countersign(e)
	if err != nil {
		t.Fatalf("countersign: %v", err)
	}
	signed := e
	signed.Signatures = append(signed.Signatures, sig)
	if err := entry.VerifyEd25519(signed, sig, env.nodePub); err != nil {
		t.Fatalf("countersignature does not verify: %v", err)
	}
}

func TestG2Admission_WindowBoundary(t *testing.T) {
	env := newTestEnv(t)
	env.advance(t, 1) // latest checkpoint seq = 1
	a := env.admitter(2)
	tk, err := a.IssueTicket()
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if tk.CheckpointSeq != 1 {
		t.Fatalf("ticket seq = %d, want 1", tk.CheckpointSeq)
	}
	adm := &entry.Admission{Node: tk.Node, Parents: tk.Parents, CheckpointSeq: tk.CheckpointSeq, Nonce: tk.Nonce}
	e := signedEntry(t, env, "policy.set", map[string]any{"level": 1}, adm)
	// At s+K the window is still open: s = 1, K = 2, so latest = 3.
	env.advance(t, 2) // latest = 3 = s+K
	if _, err := a.Countersign(e); err != nil {
		t.Fatalf("countersign at s+K: %v", err)
	}
	// One checkpoint further the window is closed: latest = 4 = s+K+1.
	env.advance(t, 1)
	if _, err := a.Countersign(e); !errors.Is(err, ErrWindowClosed) {
		t.Fatalf("countersign at s+K+1: err = %v, want ErrWindowClosed", err)
	}
	if err := a.VerifyAdmission(e, env.authorP); !errors.Is(err, ErrWindowClosed) {
		t.Fatalf("verify at s+K+1: err = %v, want ErrWindowClosed", err)
	}
}

func TestG2Admission_NonceReuseRefused(t *testing.T) {
	env := newTestEnv(t)
	a := env.admitter(0)
	used := map[string]bool{}
	a.NonceUsed = func(n string) bool { return used[n] }
	tk, err := a.IssueTicket()
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	adm := &entry.Admission{Node: tk.Node, Parents: tk.Parents, CheckpointSeq: tk.CheckpointSeq, Nonce: tk.Nonce}
	e := signedEntry(t, env, "policy.set", map[string]any{"level": 1}, adm)
	if _, err := a.Countersign(e); err != nil {
		t.Fatalf("first countersign: %v", err)
	}
	used[tk.Nonce] = true
	if _, err := a.Countersign(e); !errors.Is(err, ErrNonceReused) {
		t.Fatalf("second countersign: err = %v, want ErrNonceReused", err)
	}
	if err := a.VerifyAdmission(e, env.authorP); !errors.Is(err, ErrNonceReused) {
		t.Fatalf("verify with used nonce: err = %v, want ErrNonceReused", err)
	}
}

func TestG2Admission_TamperAfterSigning(t *testing.T) {
	env := newTestEnv(t)
	a := env.admitter(0)
	tk, err := a.IssueTicket()
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	adm := &entry.Admission{Node: tk.Node, Parents: tk.Parents, CheckpointSeq: tk.CheckpointSeq, Nonce: tk.Nonce}
	e := signedEntry(t, env, "policy.set", map[string]any{"level": 1}, adm)
	if err := a.VerifyAdmission(e, env.authorP); err != nil {
		t.Fatalf("verify before tamper: %v", err)
	}
	tamper := func(mutate func(adm *entry.Admission)) {
		bad := e
		bad.Admission = &entry.Admission{Node: adm.Node, Parents: adm.Parents, CheckpointSeq: adm.CheckpointSeq, Nonce: adm.Nonce}
		mutate(bad.Admission)
		if err := a.VerifyAdmission(bad, env.authorP); !errors.Is(err, entry.ErrBadSignature) {
			t.Fatalf("tampered entry verified: err = %v, want ErrBadSignature", err)
		}
	}
	tamper(func(adm *entry.Admission) { adm.Nonce = "00000000000000000000000000000000" })
	tamper(func(adm *entry.Admission) { adm.Parents = append(append([]string{}, adm.Parents...), "deadbeef") })
	tamper(func(adm *entry.Admission) { adm.CheckpointSeq = adm.CheckpointSeq + 1 })
}

func TestG2Admission_MissingAdmissionRefused(t *testing.T) {
	env := newTestEnv(t)
	a := env.admitter(0)
	e := signedEntry(t, env, "policy.set", map[string]any{"level": 1}, nil)
	if err := a.VerifyAdmission(e, env.authorP); !errors.Is(err, ErrNoAdmission) {
		t.Fatalf("verify without admission: err = %v, want ErrNoAdmission", err)
	}
	if _, err := a.Countersign(e); !errors.Is(err, ErrNoAdmission) {
		t.Fatalf("countersign without admission: err = %v, want ErrNoAdmission", err)
	}
}

func TestG2Admission_SelfAdmissionRule(t *testing.T) {
	env := newTestEnv(t)
	a := env.admitter(0)
	tk, err := a.IssueTicket()
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	adm := &entry.Admission{Node: tk.Node, Parents: tk.Parents, CheckpointSeq: tk.CheckpointSeq, Nonce: tk.Nonce}
	body := map[string]any{"node": "node-a.example"}
	e := signedEntry(t, env, "node.revoke", body, adm)
	if err := a.VerifyAdmission(e, env.authorP); !errors.Is(err, ErrSelfAdmission) {
		t.Fatalf("revoke without sheet: err = %v, want ErrSelfAdmission", err)
	}
	if _, err := a.Countersign(e); !errors.Is(err, ErrSelfAdmission) {
		t.Fatalf("countersign revoke without sheet: err = %v, want ErrSelfAdmission", err)
	}
	// With a sheet signature and the marker the entry is admissible, and its
	// admission checkpoint is the first checkpoint that includes it.
	sheetEntry := signedEntry(t, env, "node.revoke", map[string]any{"node": "node-a.example", "self_admission": true}, adm)
	if err := entry.SignEd25519(&sheetEntry, entry.Signer{Kind: entry.SignerSheet, ID: "sheet-1"}, env.sheet); err != nil {
		t.Fatalf("sheet sign: %v", err)
	}
	if err := a.VerifyAdmission(sheetEntry, env.authorP); err != nil {
		t.Fatalf("marked revoke: %v", err)
	}
	h := env.appendEntry(t, sheetEntry)
	if _, ok := a.AdmissionCheckpoint(h); ok {
		t.Fatal("admission checkpoint found before any checkpoint was written")
	}
	env.advance(t, 2)
	seq, ok := a.AdmissionCheckpoint(h)
	if !ok || seq != 1 {
		t.Fatalf("admission checkpoint = (%d, %v), want (1, true)", seq, ok)
	}
}

func TestG2Admission_WindowIsCheckpointNumbersOnly(t *testing.T) {
	env := newTestEnv(t)
	a := env.admitter(2)
	tk, err := a.IssueTicket()
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if tk.CheckpointSeq != 0 {
		t.Fatalf("ticket seq = %d, want 0", tk.CheckpointSeq)
	}
	adm := &entry.Admission{Node: tk.Node, Parents: tk.Parents, CheckpointSeq: tk.CheckpointSeq, Nonce: tk.Nonce}
	e := signedEntry(t, env, "policy.set", map[string]any{"level": 1}, adm)
	// Jump the injected clock by days; the window must not notice.
	env.nowMs += 72 * 60 * 60 * 1000
	env.advance(t, 2) // latest = 2 = s+K with s = 0, K = 2
	if _, err := a.Countersign(e); err != nil {
		t.Fatalf("countersign after clock jump: %v", err)
	}
	env.nowMs += 72 * 60 * 60 * 1000
	env.advance(t, 1) // latest = 3 = s+K+1
	if _, err := a.Countersign(e); !errors.Is(err, ErrWindowClosed) {
		t.Fatalf("countersign after clock jump: err = %v, want ErrWindowClosed", err)
	}
}
