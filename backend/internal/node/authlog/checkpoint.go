package authlog

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"

	"skeinworks/shim/internal/node/canon"
)

// checkpointDomain is the hash domain prefix for checkpoints.
const checkpointDomain = "skein-checkpoint-v1:"

// Errors reported by the checkpoint code. Compare with errors.Is.
var (
	// ErrUnsynced reports that the node's clock is not known to be synced, so no
	// checkpoint may be written.
	ErrUnsynced = errors.New("authlog: node clock is not synced")
	// ErrClockBackwards reports a checkpoint time lower than the previous one.
	ErrClockBackwards = errors.New("authlog: checkpoint time went backwards")
	// ErrBadCheckpointSig reports a checkpoint signature that does not verify.
	ErrBadCheckpointSig = errors.New("authlog: bad checkpoint signature")
	// ErrNodeKeyDuplicate reports two checkpoints that the one node key should
	// never have produced: a repeated sequence number, a gap, or two checkpoints
	// extending one previous. It is a fault to be recorded by the fold slice; it
	// is only ever returned for a checkpoint whose signature verified. The error
	// is a *NodeKeyFault.
	ErrNodeKeyDuplicate = errors.New("authlog: node key duplicate checkpoint")
	// ErrKeyRetired reports a node key that has been retired: it may never
	// sign another checkpoint.
	ErrKeyRetired = errors.New("authlog: node key is retired")
	// ErrMissingCitation reports a peer checkpoint that cites a checkpoint this
	// node does not hold yet. Cited checkpoints are dependencies and must be
	// stored before the citing checkpoint (plan 4.3).
	ErrMissingCitation = errors.New("authlog: cited checkpoint is not stored")
	// ErrCitationRegressed reports a peer checkpoint whose citation of a member
	// is older than the one cited by the same node's previous checkpoint:
	// citations are monotone (plan 4.3).
	ErrCitationRegressed = errors.New("authlog: checkpoint citation regressed")
)

// NodeKeyFault is the concrete error behind ErrNodeKeyDuplicate. Reason is
// "gap", "repeat" or "fork" (the reasons of the fault.checkpoint entry).
type NodeKeyFault struct {
	Reason string
	Seq    uint64
}

func (f *NodeKeyFault) Error() string {
	return fmt.Sprintf("%v: %s at checkpoint %d", ErrNodeKeyDuplicate, f.Reason, f.Seq)
}

// Is makes errors.Is(err, ErrNodeKeyDuplicate) true.
func (f *NodeKeyFault) Is(target error) bool { return target == ErrNodeKeyDuplicate }

// Checkpoint is a node-signed statement of the authority heads at a node time.
// Node is the enrolled node id of the signing node and is covered by the
// signature; it is empty on Gate 2 checkpoints, which omitempty leaves out of
// the hash, so their hashes are unchanged. Citations maps the enrolled node id
// of every other member of the active quorum set to the hash of the latest
// checkpoint of that member this node holds; it is empty on Gate 2
// checkpoints.
type Checkpoint struct {
	Household  string            `json:"household"`
	Node       string            `json:"node,omitempty"`
	Seq        uint64            `json:"seq"`
	PrevHash   string            `json:"prev_hash"`
	Heads      []string          `json:"heads"`
	NodeTimeMs int64             `json:"node_time_ms"`
	Nonce      string            `json:"nonce"`
	Citations  map[string]string `json:"citations"`
	Sig        []byte            `json:"sig"`
}

// normalised returns c with nil Heads and Citations replaced by empty ones, so
// that nil and empty hash and store alike.
func (c Checkpoint) normalised() Checkpoint {
	if c.Heads == nil {
		c.Heads = []string{}
	}
	if c.Citations == nil {
		c.Citations = map[string]string{}
	}
	return c
}

// hashBytes returns the raw checkpoint hash: SHA-256 over the canonical
// checkpoint without its signature, under "skein-checkpoint-v1:". Node is
// covered; an empty Node is omitted, so a Gate 2 checkpoint hashes exactly as
// before.
func (c Checkpoint) hashBytes() ([]byte, error) {
	n := c.normalised()
	view := struct {
		Household  string            `json:"household"`
		Node       string            `json:"node,omitempty"`
		Seq        uint64            `json:"seq"`
		PrevHash   string            `json:"prev_hash"`
		Heads      []string          `json:"heads"`
		NodeTimeMs int64             `json:"node_time_ms"`
		Nonce      string            `json:"nonce"`
		Citations  map[string]string `json:"citations"`
	}{n.Household, n.Node, n.Seq, n.PrevHash, n.Heads, n.NodeTimeMs, n.Nonce, n.Citations}
	raw, err := json.Marshal(view)
	if err != nil {
		return nil, err
	}
	sum, err := canon.EntryHash(checkpointDomain, raw)
	if err != nil {
		return nil, fmt.Errorf("authlog: checkpoint hash: %w", err)
	}
	return sum[:], nil
}

// Hash returns the lower case hex checkpoint hash. The signature is not
// covered.
func (c Checkpoint) Hash() (string, error) {
	b, err := c.hashBytes()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Verify is the pure checkpoint rule. prev is the checkpoint c must extend, or
// nil when c should be the first. The signature is checked first, so a fault is
// only ever reported for a checkpoint the node key really signed.
//
//   - a bad signature is ErrBadCheckpointSig;
//   - a seq at or below prev's is a "repeat", above prev+1 is a "gap", and the
//     right seq with a PrevHash that is not prev's hash is a "fork"; all three
//     are ErrNodeKeyDuplicate;
//   - a node time below prev's is ErrClockBackwards.
func Verify(prev *Checkpoint, c Checkpoint, nodePub ed25519.PublicKey) error {
	if len(nodePub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: bad node public key", ErrBadCheckpointSig)
	}
	hb, err := c.hashBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(nodePub, hb, c.Sig) {
		return ErrBadCheckpointSig
	}
	if prev == nil {
		switch {
		case c.Seq != 1:
			return &NodeKeyFault{Reason: "gap", Seq: c.Seq}
		case c.PrevHash != "":
			return &NodeKeyFault{Reason: "fork", Seq: c.Seq}
		}
		return nil
	}
	switch {
	case c.Seq <= prev.Seq:
		return &NodeKeyFault{Reason: "repeat", Seq: c.Seq}
	case c.Seq > prev.Seq+1:
		return &NodeKeyFault{Reason: "gap", Seq: c.Seq}
	}
	ph, err := prev.Hash()
	if err != nil {
		return err
	}
	if c.PrevHash != ph {
		return &NodeKeyFault{Reason: "fork", Seq: c.Seq}
	}
	if c.NodeTimeMs < prev.NodeTimeMs {
		return ErrClockBackwards
	}
	return nil
}

// checkpointSchema keeps one checkpoint chain per node key (G2-FX4). Rows
// written before node keys were recorded carry the legacy key "" and belong to
// whichever key's signature they verify under.
const checkpointSchema = `
CREATE TABLE IF NOT EXISTS checkpoints (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	node_key TEXT NOT NULL,
	seq      INTEGER NOT NULL,
	hash     TEXT NOT NULL UNIQUE,
	bytes    BLOB NOT NULL,
	UNIQUE (node_key, seq)
);
CREATE TRIGGER IF NOT EXISTS checkpoints_no_update BEFORE UPDATE ON checkpoints
BEGIN SELECT RAISE(ABORT, 'checkpoints are append-only'); END;
CREATE TRIGGER IF NOT EXISTS checkpoints_no_delete BEFORE DELETE ON checkpoints
BEGIN SELECT RAISE(ABORT, 'checkpoints are append-only'); END;
`

// legacyNodeKey marks rows migrated from the single-chain table of G2-18.
const legacyNodeKey = ""

// migrateCheckpoints rebuilds a G2-18 checkpoints table (seq as the primary
// key, no node key) into the per-key table, in one transaction. Every old row
// is kept, in sequence order, under the legacy key.
const migrateCheckpoints = `
CREATE TABLE checkpoints_fx4 (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	node_key TEXT NOT NULL,
	seq      INTEGER NOT NULL,
	hash     TEXT NOT NULL UNIQUE,
	bytes    BLOB NOT NULL,
	UNIQUE (node_key, seq)
);
INSERT INTO checkpoints_fx4(node_key, seq, hash, bytes)
	SELECT '', seq, hash, bytes FROM checkpoints ORDER BY seq;
DROP TRIGGER IF EXISTS checkpoints_no_update;
DROP TRIGGER IF EXISTS checkpoints_no_delete;
DROP TABLE checkpoints;
ALTER TABLE checkpoints_fx4 RENAME TO checkpoints;
`

func (l *Log) ensureCheckpoints() error {
	var cols, keyed int
	if err := l.db.QueryRow("SELECT COUNT(*), COALESCE(SUM(name = 'node_key'), 0) FROM pragma_table_info('checkpoints')").Scan(&cols, &keyed); err != nil {
		return fmt.Errorf("authlog: checkpoint schema: %w", err)
	}
	if cols > 0 && keyed == 0 {
		tx, err := l.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.Exec(migrateCheckpoints); err != nil {
			return fmt.Errorf("authlog: checkpoint migration: %w", err)
		}
		if _, err := tx.Exec(checkpointSchema); err != nil {
			return fmt.Errorf("authlog: checkpoint migration: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	if _, err := l.db.Exec(checkpointSchema); err != nil {
		return fmt.Errorf("authlog: checkpoint schema: %w", err)
	}
	return nil
}

func decodeCheckpoint(seq int64, hash string, raw []byte) (Checkpoint, error) {
	var c Checkpoint
	if err := json.Unmarshal(raw, &c); err != nil {
		return Checkpoint{}, &TamperError{Seq: seq, Reason: "stored checkpoint is not a checkpoint"}
	}
	if got, err := c.Hash(); err != nil || got != hash || int64(c.Seq) != seq {
		return Checkpoint{}, &TamperError{Seq: seq, Reason: "stored checkpoint does not match its hash"}
	}
	return c, nil
}

// Checkpoints returns every saved checkpoint, of every node key, in the order
// they were saved.
func (l *Log) Checkpoints() ([]Checkpoint, error) {
	if err := l.ensureCheckpoints(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query("SELECT seq, hash, bytes FROM checkpoints ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Checkpoint
	for rows.Next() {
		var seq int64
		var hash string
		var raw []byte
		if err := rows.Scan(&seq, &hash, &raw); err != nil {
			return nil, err
		}
		c, err := decodeCheckpoint(seq, hash, raw)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CheckpointAt returns the most recently saved checkpoint with the given
// sequence number (on a single node: the current key's chain), or ErrNotFound.
func (l *Log) CheckpointAt(seq uint64) (Checkpoint, error) {
	if err := l.ensureCheckpoints(); err != nil {
		return Checkpoint{}, err
	}
	var hash string
	var raw []byte
	err := l.db.QueryRow("SELECT hash, bytes FROM checkpoints WHERE seq = ? ORDER BY id DESC LIMIT 1", int64(seq)).Scan(&hash, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Checkpoint{}, ErrNotFound
	}
	if err != nil {
		return Checkpoint{}, err
	}
	return decodeCheckpoint(int64(seq), hash, raw)
}

// latestCheckpoint returns the most recently saved checkpoint of any key, or
// nil. On a single node that is the head of the current key's chain.
func (l *Log) latestCheckpoint() (*Checkpoint, error) {
	if err := l.ensureCheckpoints(); err != nil {
		return nil, err
	}
	var seq int64
	var hash string
	var raw []byte
	err := l.db.QueryRow("SELECT seq, hash, bytes FROM checkpoints ORDER BY id DESC LIMIT 1").Scan(&seq, &hash, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c, err := decodeCheckpoint(seq, hash, raw)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// latestFor returns the head of pub's chain: the most recent row saved under
// pub, or a legacy row that pub signed; nil when pub has no checkpoint yet.
func (l *Log) latestFor(pub ed25519.PublicKey) (*Checkpoint, error) {
	if err := l.ensureCheckpoints(); err != nil {
		return nil, err
	}
	key := hex.EncodeToString(pub)
	rows, err := l.db.Query("SELECT node_key, seq, hash, bytes FROM checkpoints WHERE node_key IN (?, ?) ORDER BY id DESC", key, legacyNodeKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var nk, hash string
		var seq int64
		var raw []byte
		if err := rows.Scan(&nk, &seq, &hash, &raw); err != nil {
			return nil, err
		}
		c, err := decodeCheckpoint(seq, hash, raw)
		if err != nil {
			return nil, err
		}
		if nk == key {
			return &c, nil
		}
		if hb, err := c.hashBytes(); err == nil && ed25519.Verify(pub, hb, c.Sig) {
			return &c, nil
		}
	}
	return nil, rows.Err()
}

// Heads returns the authority heads: the hashes of the log entries that no
// later entry cites, sorted. An entry cites another through its Parents or
// through the parents of its admission block. Citations of hashes not in the
// log are ignored. The result is never nil.
func (l *Log) Heads() ([]string, error) {
	rows, err := l.db.Query("SELECT seq, hash, bytes FROM entries ORDER BY seq")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seqOf := map[string]int64{}
	type cite struct {
		by   int64
		hash string
	}
	var cites []cite
	for rows.Next() {
		var seq int64
		var hash string
		var raw []byte
		if err := rows.Scan(&seq, &hash, &raw); err != nil {
			return nil, err
		}
		var e struct {
			Parents   []string `json:"parents"`
			Admission *struct {
				Parents []string `json:"parents"`
			} `json:"admission"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, &TamperError{Seq: seq, Reason: "stored bytes are not an entry"}
		}
		seqOf[hash] = seq
		for _, p := range e.Parents {
			cites = append(cites, cite{seq, p})
		}
		if e.Admission != nil {
			for _, p := range e.Admission.Parents {
				cites = append(cites, cite{seq, p})
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	cited := map[string]bool{}
	for _, c := range cites {
		if s, ok := seqOf[c.hash]; ok && c.by > s {
			cited[c.hash] = true
		}
	}
	heads := []string{}
	for h := range seqOf {
		if !cited[h] {
			heads = append(heads, h)
		}
	}
	sort.Strings(heads)
	return heads, nil
}

// Writer produces the node's checkpoints. Each one is written to disk and
// committed (synchronous FULL) before Publish sees it, so a restart can never
// repeat a published sequence number. All fields except Publish are required;
// a nil TimeSynced counts as unsynced.
type Writer struct {
	Log        *Log
	Household  string
	Node       string // the enrolled node id this node signs as
	NodeKey    ed25519.PrivateKey
	Quorum     []string     // the active quorum set; citations name its other members
	Clock      func() int64 // Unix milliseconds
	TimeSynced func() bool
	Publish    func(Checkpoint)
	// Retired, when set, reports whether a node key has been retired (for
	// example by a re-enrolment). Next refuses a retired key with
	// ErrKeyRetired before it signs anything.
	Retired func(pub ed25519.PublicKey) bool

	mu sync.Mutex
	// Fault hooks for tests: an error from either one stops Next at that point,
	// as a crash would.
	afterSign  func() error // between sign and save
	beforeSave func() error // before the save: an error stops Next as a failing fsync would
	afterSave  func() error // between save and publish
}

// Resume loads the head of the writer key's own chain, or nil when the key
// has saved none, and
// checks its signature against the writer's node key. Next always continues
// from the saved table, so Resume is a check and a way to read the position,
// not a required step.
func (w *Writer) Resume() (*Checkpoint, error) {
	if w.Log == nil {
		return nil, errors.New("authlog: writer has no log")
	}
	if len(w.NodeKey) != ed25519.PrivateKeySize {
		return nil, errors.New("authlog: writer has no valid node key")
	}
	pub := w.NodeKey.Public().(ed25519.PublicKey)
	last, err := w.Log.latestFor(pub)
	if err != nil || last == nil {
		return nil, err
	}
	hb, err := last.hashBytes()
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, hb, last.Sig) {
		return nil, fmt.Errorf("%w: saved checkpoint %d", ErrBadCheckpointSig, last.Seq)
	}
	return last, nil
}

// Next builds, signs, saves and then publishes the next checkpoint.
//
// It refuses with ErrUnsynced when the clock is not synced and with
// ErrClockBackwards when the node time is lower than the previous
// checkpoint's. The sequence number is the saved one plus one (the first is 1
// with an empty PrevHash). Node is the writer's enrolled node id and Citations
// names, for every other member of the active quorum set, the hash of the
// latest checkpoint of that member this node holds. The row is committed before
// Publish is called, and a failed save publishes nothing.
func (w *Writer) Next(nonce string) (Checkpoint, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.Log == nil || w.Clock == nil {
		return Checkpoint{}, errors.New("authlog: writer needs a log and a clock")
	}
	if len(w.NodeKey) != ed25519.PrivateKeySize {
		return Checkpoint{}, errors.New("authlog: writer has no valid node key")
	}
	if w.TimeSynced == nil || !w.TimeSynced() {
		return Checkpoint{}, ErrUnsynced
	}
	pub := w.NodeKey.Public().(ed25519.PublicKey)
	if w.Retired != nil && w.Retired(pub) {
		return Checkpoint{}, ErrKeyRetired
	}
	prev, err := w.Log.latestFor(pub)
	if err != nil {
		return Checkpoint{}, err
	}
	if prev != nil {
		// Never continue a chain whose head this key did not sign.
		phb, err := prev.hashBytes()
		if err != nil {
			return Checkpoint{}, err
		}
		if !ed25519.Verify(pub, phb, prev.Sig) {
			return Checkpoint{}, fmt.Errorf("%w: chain head %d is not signed by this node key", ErrBadCheckpointSig, prev.Seq)
		}
	}
	now := w.Clock()
	c := Checkpoint{Household: w.Household, Node: w.Node, Seq: 1, NodeTimeMs: now, Nonce: nonce, Citations: map[string]string{}}
	if prev != nil {
		if now < prev.NodeTimeMs {
			return Checkpoint{}, ErrClockBackwards
		}
		if c.PrevHash, err = prev.Hash(); err != nil {
			return Checkpoint{}, err
		}
		c.Seq = prev.Seq + 1
	}
	if c.Heads, err = w.Log.Heads(); err != nil {
		return Checkpoint{}, err
	}
	if c.Citations, err = w.citations(); err != nil {
		return Checkpoint{}, err
	}
	hb, err := c.hashBytes()
	if err != nil {
		return Checkpoint{}, err
	}
	c.Sig = ed25519.Sign(w.NodeKey, hb)
	if err := Verify(prev, c, pub); err != nil {
		return Checkpoint{}, err
	}
	if w.afterSign != nil {
		if err := w.afterSign(); err != nil {
			return Checkpoint{}, err
		}
	}
	if w.beforeSave != nil {
		if err := w.beforeSave(); err != nil {
			return Checkpoint{}, err
		}
	}
	if err := w.Log.saveCheckpointFor(hex.EncodeToString(pub), c); err != nil {
		return Checkpoint{}, err
	}
	if w.afterSave != nil {
		if err := w.afterSave(); err != nil {
			return Checkpoint{}, err
		}
	}
	if w.Publish != nil {
		w.Publish(c)
	}
	return c, nil
}

// citations returns the checkpoint hashes this node cites: for every other
// member of the active quorum set, the hash of the latest checkpoint of that
// member this node holds. A member this node holds no checkpoint for is left
// out; the writer's own node is never cited.
func (w *Writer) citations() (map[string]string, error) {
	cits := map[string]string{}
	for _, m := range w.Quorum {
		if m == "" || m == w.Node {
			continue
		}
		if _, seen := cits[m]; seen {
			continue
		}
		last, err := w.Log.LatestFrom(m)
		if err != nil {
			return nil, err
		}
		if last == nil {
			continue
		}
		h, err := last.Hash()
		if err != nil {
			return nil, err
		}
		cits[m] = h
	}
	return cits, nil
}

// saveCheckpointFor writes and commits one checkpoint row under a node key.
// UNIQUE(node_key, seq) makes a second row with one key and one sequence
// number fail.
func (l *Log) saveCheckpointFor(nodeKey string, c Checkpoint) error {
	if err := l.ensureCheckpoints(); err != nil {
		return err
	}
	hash, err := c.Hash()
	if err != nil {
		return err
	}
	raw, err := canon.Marshal(c.normalised())
	if err != nil {
		return fmt.Errorf("authlog: encode checkpoint: %w", err)
	}
	if _, err := l.db.Exec("INSERT INTO checkpoints(node_key, seq, hash, bytes) VALUES (?, ?, ?, ?)", nodeKey, int64(c.Seq), hash, raw); err != nil {
		return fmt.Errorf("authlog: save checkpoint %d: %w", c.Seq, err)
	}
	return nil
}
