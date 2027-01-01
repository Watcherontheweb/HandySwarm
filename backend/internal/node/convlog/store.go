package convlog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	_ "skeinworks/shim/internal/sqlitedrv" // pure-Go SQLite: CGO_ENABLED=0 builds work

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/keystore"

	"skeinworks/shim/internal/node/fsperm"
)

const (
	dbMode        = os.FileMode(0o600)
	schemaVersion = "1"
	maxConvID     = 256
	fileDomain    = "skein-conv-file-v1:"
)

// Errors reported by this package. Compare with errors.Is. None of them carries a body, a key or a plaintext.
var (
	// ErrUnsafeFile reports a log file that is a symlink, is not a regular file, has a mode other than 0600 or belongs
	// to another user.
	ErrUnsafeFile = errors.New("convlog: unsafe conversation log file")
	// ErrNotFound reports an entry hash that is not in the log.
	ErrNotFound = errors.New("convlog: entry not found")
	// ErrTampered reports a stored row that does not match its own bytes, or a missing row. The error is a
	// *TamperError.
	ErrTampered = errors.New("convlog: log has been tampered with")

	// ErrConversation: an empty or unusable conversation id, or an entry of another conversation.
	ErrConversation = errors.New("convlog: wrong or invalid conversation")
	// ErrVersion: an entry version this code does not know.
	ErrVersion = errors.New("convlog: unknown entry version")
	// ErrKind: an entry kind that is not a conversation log kind.
	ErrKind = errors.New("convlog: unknown entry kind")
	// ErrEpoch: an entry with no epoch.
	ErrEpoch = errors.New("convlog: entry has no epoch")
	// ErrSignerKind: a signer that is not an epoch, node or session signer.
	ErrSignerKind = errors.New("convlog: unknown signer")
	// ErrBadParents: an empty or repeated parent hash.
	ErrBadParents = errors.New("convlog: malformed parents")
	// ErrNoParents: an entry other than epoch.create with no parents.
	ErrNoParents = errors.New("convlog: entry has no parents")
	// ErrMissingParent: a parent is not stored yet. A dependency to fetch first; the entry may be appended later.
	ErrMissingParent = errors.New("convlog: parent not stored")
	// ErrBadSeq: a signer sequence number of 0.
	ErrBadSeq = errors.New("convlog: signer sequence numbers start at 1")
	// ErrBadPrev: a previous-signer hash that is not this signer's entry one sequence number below.
	ErrBadPrev = errors.New("convlog: previous signer hash mismatch")
	// ErrMissingPrev: the previous entry of the signer's chain is not stored yet. A dependency to fetch first.
	ErrMissingPrev = errors.New("convlog: previous signer entry not stored")
	// ErrUnsigned: no signature by the entry's signer.
	ErrUnsigned = errors.New("convlog: entry is not signed by its signer")
	// ErrNoJoin: an epoch-key signature with no epoch.join of that key, in that epoch, among the entry's ancestors.
	ErrNoJoin = errors.New("convlog: no ancestor join for the epoch signing key")
	// ErrNoVerifier: a node or session signature and no verifier to check it with (fail closed).
	ErrNoVerifier = errors.New("convlog: no verifier for node and session signers")
	// ErrJoinSigner: an epoch.join that is not signed by a session or node key.
	ErrJoinSigner = errors.New("convlog: a join must be signed by a session or node key")
	// ErrJoinBody: an epoch.join whose body does not publish an Ed25519 signing key for the entry's epoch.
	ErrJoinBody = errors.New("convlog: malformed join body")
)

// MissingError is the concrete error behind ErrMissingParent and ErrMissingPrev. Hashes are the entries to fetch.
type MissingError struct {
	Err    error
	Hashes []string
}

func (m *MissingError) Error() string { return fmt.Sprintf("%v (%d)", m.Err, len(m.Hashes)) }

// Is makes errors.Is(err, ErrMissingParent) or errors.Is(err, ErrMissingPrev) true.
func (m *MissingError) Is(target error) bool { return target == m.Err }

// TamperError is the concrete error behind ErrTampered. Seq is the sequence number of the first bad row.
type TamperError struct {
	Seq    int64
	Reason string
}

func (e *TamperError) Error() string {
	return fmt.Sprintf("%v: sequence %d: %s", ErrTampered, e.Seq, e.Reason)
}

// Is makes errors.Is(err, ErrTampered) true.
func (e *TamperError) Is(target error) bool { return target == ErrTampered }

// SignerVerifier checks a signature by a node or session signer, which the log cannot check alone: node keys and
// session certificates live in the authority projection. hash is the hex entry hash.
type SignerVerifier interface {
	VerifySigner(e Entry, hash string, sig Signature) error
}

const schema = `
CREATE TABLE IF NOT EXISTS entries (
	seq         INTEGER PRIMARY KEY AUTOINCREMENT,
	hash        TEXT NOT NULL UNIQUE,
	kind        TEXT NOT NULL,
	epoch       TEXT NOT NULL,
	signer_kind TEXT NOT NULL,
	signer_id   TEXT NOT NULL,
	signer_seq  INTEGER NOT NULL,
	bytes       BLOB NOT NULL
);
CREATE TRIGGER IF NOT EXISTS entries_no_update BEFORE UPDATE ON entries
BEGIN SELECT RAISE(ABORT, 'conversation log entries are append-only'); END;
CREATE TRIGGER IF NOT EXISTS entries_no_delete BEFORE DELETE ON entries
BEGIN SELECT RAISE(ABORT, 'conversation log entries are append-only'); END;
CREATE TABLE IF NOT EXISTS edges (
	child  TEXT NOT NULL,
	parent TEXT NOT NULL,
	PRIMARY KEY (child, parent)
);
CREATE INDEX IF NOT EXISTS edges_parent ON edges(parent);
CREATE TRIGGER IF NOT EXISTS edges_no_update BEFORE UPDATE ON edges
BEGIN SELECT RAISE(ABORT, 'conversation log edges are append-only'); END;
CREATE TRIGGER IF NOT EXISTS edges_no_delete BEFORE DELETE ON edges
BEGIN SELECT RAISE(ABORT, 'conversation log edges are append-only'); END;
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// Log is one conversation's log. It is safe for concurrent use: every append is one transaction on one connection.
type Log struct {
	db       *sql.DB
	conv     string
	path     string
	verifier SignerVerifier
}

// Record is a stored entry with its position.
type Record struct {
	Seq   int64
	Hash  string
	Entry Entry
}

func validConversation(id string) bool {
	if id == "" || len(id) > maxConvID {
		return false
	}
	for _, r := range id {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

// fileName is the log file of a conversation: a hash of its id, so the file name neither carries the id nor can be
// steered by it.
func fileName(conversation string) string {
	sum := sha256.Sum256([]byte(fileDomain + conversation))
	return "conv-" + hex.EncodeToString(sum[:]) + ".db"
}

// Open opens or creates the log of conversation in the node state directory dir, with no verifier for node and
// session signers: entries signed by them are refused. The directory must pass the keystore checks and the file must
// be a regular 0600 file owned by this user.
func Open(dir, conversation string) (*Log, error) {
	return OpenWithVerifier(dir, conversation, nil)
}

// OpenWithVerifier is Open with the verifier for node and session signatures.
func OpenWithVerifier(dir, conversation string, v SignerVerifier) (*Log, error) {
	if !validConversation(conversation) {
		return nil, ErrConversation
	}
	ks, err := keystore.Open(dir)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(ks.Dir(), fileName(conversation))
	if err := prepareFile(path); err != nil {
		return nil, err
	}
	esc := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
	dsn := "file:" + esc + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)" +
		"&_pragma=trusted_schema(0)&_pragma=synchronous(FULL)&_pragma=journal_mode(WAL)&_txlock=immediate"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	l := &Log{db: db, conv: conversation, path: path, verifier: v}
	if err := l.init(); err != nil {
		db.Close()
		return nil, err
	}
	return l, nil
}

func prepareFile(path string) error {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, dbMode)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		return os.Chmod(path, dbMode)
	case err != nil:
		return err
	}
	if !info.Mode().IsRegular() || !fsperm.ModeIs(path, info, dbMode) {
		return ErrUnsafeFile
	}
	if ok, err := fsperm.OwnerIsCurrentUser(path); err != nil || !ok {
		return ErrUnsafeFile
	}
	return nil
}

func (l *Log) init() error {
	var mode string
	if err := l.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil {
		return err
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("convlog: journal mode is %q, want wal", mode)
	}
	if _, err := l.db.Exec(schema); err != nil {
		return fmt.Errorf("convlog: schema: %w", err)
	}
	if _, err := l.db.Exec("INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?), ('conversation', ?)",
		schemaVersion, l.conv); err != nil {
		return err
	}
	var conv string
	if err := l.db.QueryRow("SELECT value FROM meta WHERE key = 'conversation'").Scan(&conv); err != nil {
		return err
	}
	if conv != l.conv {
		return ErrConversation
	}
	return nil
}

// Close closes the database.
func (l *Log) Close() error { return l.db.Close() }

// Path is the log file.
func (l *Log) Path() string { return l.path }

// Conversation is the conversation this log holds.
func (l *Log) Conversation() string { return l.conv }

type joinBody struct {
	Epoch      string `json:"epoch"`
	SigningPub string `json:"signing_pub"`
}

// joinKey returns the signing key a join publishes, or false.
func joinKey(e Entry) (string, bool) {
	var b joinBody
	if json.Unmarshal(e.Body, &b) != nil || b.Epoch != e.Epoch {
		return "", false
	}
	pub, err := base64.RawURLEncoding.Strict().DecodeString(b.SigningPub)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return "", false
	}
	return b.SigningPub, true
}

// check runs the rules that need nothing stored.
func (l *Log) check(e Entry) error {
	switch {
	case e.V != Version:
		return ErrVersion
	case !kinds[e.Kind]:
		return ErrKind
	case e.Conversation != l.conv:
		return ErrConversation
	case e.Epoch == "":
		return ErrEpoch
	case e.Signer.ID == "" || (e.Signer.Kind != SignerEpoch && e.Signer.Kind != SignerNode && e.Signer.Kind != SignerSession):
		return ErrSignerKind
	case e.SignerSeq == 0:
		return ErrBadSeq
	}
	seen := make(map[string]bool, len(e.Parents))
	for _, p := range e.Parents {
		if p == "" || seen[p] {
			return ErrBadParents
		}
		seen[p] = true
	}
	if len(e.Parents) == 0 && e.Kind != KindEpochCreate {
		return ErrNoParents
	}
	if e.Kind == KindEpochJoin {
		if e.Signer.Kind == SignerEpoch {
			return ErrJoinSigner
		}
		if _, ok := joinKey(e); !ok {
			return ErrJoinBody
		}
	}
	if e.Signer.Kind != SignerEpoch && l.verifier == nil {
		return ErrNoVerifier
	}
	return nil
}

// Append verifies e and stores it, returning its sequence number. Before anything is stored: its parents are present,
// its per-signer chain holds (sequence 1 has no previous hash; a later entry names this signer's stored entry one
// below), and its outer signature verifies: an epoch-key signature against an epoch.join of that key, in the same
// epoch, that is a causal ancestor of the entry; a node or session signature through the verifier. An identical
// re-append changes nothing and returns the stored sequence number. A second, different entry at a used sequence
// number of a signer is stored too, so arrival order never decides what a node keeps (plan 3.5).
func (l *Log) Append(e Entry) (int64, error) {
	if err := l.check(e); err != nil {
		return 0, err
	}
	hash, err := Hash(e)
	if err != nil {
		return 0, err
	}
	raw, err := canon.Marshal(e)
	if err != nil {
		return 0, fmt.Errorf("convlog: encode entry: %w", err)
	}
	tx, err := l.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var seq int64
	switch err := tx.QueryRow("SELECT seq FROM entries WHERE hash = ?", hash).Scan(&seq); {
	case err == nil:
		return seq, nil
	case !errors.Is(err, sql.ErrNoRows):
		return 0, err
	}
	var missing []string
	for _, p := range e.Parents {
		ok, err := exists(tx, p)
		if err != nil {
			return 0, err
		}
		if !ok {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		return 0, &MissingError{Err: ErrMissingParent, Hashes: missing}
	}
	if err := checkChain(tx, e); err != nil {
		return 0, err
	}
	if err := l.checkSignature(tx, e, hash); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`INSERT INTO entries(hash, kind, epoch, signer_kind, signer_id, signer_seq, bytes)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, hash, e.Kind, e.Epoch, e.Signer.Kind, e.Signer.ID, int64(e.SignerSeq), raw)
	if err != nil {
		return 0, err
	}
	for _, p := range e.Parents {
		if _, err := tx.Exec("INSERT INTO edges(child, parent) VALUES (?, ?)", hash, p); err != nil {
			return 0, err
		}
	}
	if seq, err = res.LastInsertId(); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return seq, nil
}

func exists(tx *sql.Tx, hash string) (bool, error) {
	var one int
	err := tx.QueryRow("SELECT 1 FROM entries WHERE hash = ?", hash).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func checkChain(tx *sql.Tx, e Entry) error {
	if e.SignerSeq == 1 {
		if e.PrevSignerHash != "" {
			return ErrBadPrev
		}
		return nil
	}
	if e.PrevSignerHash == "" {
		return ErrBadPrev
	}
	var sk, sid string
	var sseq int64
	err := tx.QueryRow("SELECT signer_kind, signer_id, signer_seq FROM entries WHERE hash = ?", e.PrevSignerHash).Scan(&sk, &sid, &sseq)
	if errors.Is(err, sql.ErrNoRows) {
		return &MissingError{Err: ErrMissingPrev, Hashes: []string{e.PrevSignerHash}}
	}
	if err != nil {
		return err
	}
	if sk != e.Signer.Kind || sid != e.Signer.ID || uint64(sseq) != e.SignerSeq-1 {
		return ErrBadPrev
	}
	return nil
}

func (l *Log) checkSignature(tx *sql.Tx, e Entry, hash string) error {
	var sigs []Signature
	for _, s := range e.Signatures {
		if s.Signer == e.Signer {
			sigs = append(sigs, s)
		}
	}
	if len(sigs) == 0 {
		return ErrUnsigned
	}
	if e.Signer.Kind != SignerEpoch {
		for _, s := range sigs {
			if err := l.verifier.VerifySigner(e, hash, s); err == nil {
				return nil
			}
		}
		return ErrBadSignature
	}
	pub, err := base64.RawURLEncoding.Strict().DecodeString(e.Signer.ID)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return ErrBadSignature
	}
	joined, err := ancestorJoin(tx, e.Parents, e.Epoch, e.Signer.ID)
	if err != nil {
		return err
	}
	if !joined {
		return ErrNoJoin
	}
	for _, s := range sigs {
		if VerifyEd25519(e, s, ed25519.PublicKey(pub)) == nil {
			return nil
		}
	}
	return ErrBadSignature
}

// ancestorJoin reports whether an epoch.join of epoch publishing key is among the stored ancestors reachable from
// parents.
func ancestorJoin(tx *sql.Tx, parents []string, epoch, key string) (bool, error) {
	seen := map[string]bool{}
	queue := append([]string(nil), parents...)
	for len(queue) > 0 {
		h := queue[0]
		queue = queue[1:]
		if seen[h] {
			continue
		}
		seen[h] = true
		var kind, ep string
		var raw []byte
		if err := tx.QueryRow("SELECT kind, epoch, bytes FROM entries WHERE hash = ?", h).Scan(&kind, &ep, &raw); err != nil {
			return false, err
		}
		if kind == KindEpochJoin && ep == epoch {
			if je, err := decode(raw); err == nil {
				if k, ok := joinKey(je); ok && k == key {
					return true, nil
				}
			}
		}
		rows, err := tx.Query("SELECT parent FROM edges WHERE child = ?", h)
		if err != nil {
			return false, err
		}
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				rows.Close()
				return false, err
			}
			queue = append(queue, p)
		}
		if err := rows.Close(); err != nil {
			return false, err
		}
	}
	return false, nil
}

func decode(raw []byte) (Entry, error) {
	var e Entry
	if err := json.Unmarshal(raw, &e); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// Get returns the entry with the given hash (a message id), or ErrNotFound.
func (l *Log) Get(hash string) (Entry, error) {
	var raw []byte
	err := l.db.QueryRow("SELECT bytes FROM entries WHERE hash = ?", hash).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Entry{}, ErrNotFound
	}
	if err != nil {
		return Entry{}, err
	}
	return decode(raw)
}

// Since returns the entries stored after sequence number after, in sequence order. Since(0) is the whole log, every
// entry after its parents.
func (l *Log) Since(after int64) ([]Record, error) {
	rows, err := l.db.Query("SELECT seq, hash, bytes FROM entries WHERE seq > ? ORDER BY seq", after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var r Record
		var raw []byte
		if err := rows.Scan(&r.Seq, &r.Hash, &raw); err != nil {
			return nil, err
		}
		if r.Entry, err = decode(raw); err != nil {
			return nil, fmt.Errorf("convlog: stored entry: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Heads returns the hashes of the stored entries that no stored entry names as a parent, sorted.
func (l *Log) Heads() ([]string, error) {
	rows, err := l.db.Query("SELECT hash FROM entries WHERE hash NOT IN (SELECT parent FROM edges)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	sort.Strings(out)
	return out, rows.Err()
}

// Verify recomputes every stored hash from its bytes, checks that the columns and parent edges agree with the bytes
// and that no sequence number is missing. The first bad row is reported as a *TamperError.
func (l *Log) Verify() error {
	rows, err := l.db.Query("SELECT seq, hash, kind, epoch, signer_kind, signer_id, signer_seq, bytes FROM entries ORDER BY seq")
	if err != nil {
		return err
	}
	type row struct {
		seq               int64
		hash, kind, epoch string
		sk, sid           string
		sseq              int64
		raw               []byte
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.seq, &r.hash, &r.kind, &r.epoch, &r.sk, &r.sid, &r.sseq, &r.raw); err != nil {
			rows.Close()
			return err
		}
		all = append(all, r)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	var prev int64
	for _, r := range all {
		if r.seq != prev+1 {
			return &TamperError{Seq: prev + 1, Reason: "row missing or out of order"}
		}
		prev = r.seq
		e, err := decode(r.raw)
		if err != nil {
			return &TamperError{Seq: r.seq, Reason: "stored bytes are not an entry"}
		}
		got, err := Hash(e)
		if err != nil || got != r.hash {
			return &TamperError{Seq: r.seq, Reason: "hash does not match the stored bytes"}
		}
		if e.Kind != r.kind || e.Epoch != r.epoch || e.Signer.Kind != r.sk || e.Signer.ID != r.sid || int64(e.SignerSeq) != r.sseq {
			return &TamperError{Seq: r.seq, Reason: "columns do not match the stored bytes"}
		}
		edges, err := l.parentsOf(r.hash)
		if err != nil {
			return err
		}
		want := append([]string(nil), e.Parents...)
		sort.Strings(want)
		if strings.Join(edges, ",") != strings.Join(want, ",") {
			return &TamperError{Seq: r.seq, Reason: "parent edges do not match the stored bytes"}
		}
	}
	return nil
}

func (l *Log) parentsOf(hash string) ([]string, error) {
	rows, err := l.db.Query("SELECT parent FROM edges WHERE child = ? ORDER BY parent", hash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
