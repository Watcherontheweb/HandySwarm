// adapters.go (G6-17) holds the production implementations of the interfaces
// the backup pipeline (G6-05) takes: a VACUUM INTO snapshotter over a SQLite
// database file, a checker that runs integrity_check, foreign_key_check and,
// when the snapshot is an authority log, verifies every stored entry, an age
// encrypter to the sheet generation's recipient, and a directory target
// writer that never replaces an existing backup.
//
// Nothing here reads a clock, and no error carries a path, a key or
// plaintext. The plaintext snapshot exists only in the runtime directory and
// the pipeline removes it on every path.
package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	_ "skeinworks/shim/internal/sqlitedrv"

	"skeinworks/shim/internal/node/entry"
)

// SnapshotName is the fixed file name of the plaintext snapshot in the
// runtime directory.
const SnapshotName = "backup-snapshot.sqlite"

var (
	// ErrSnapshotSource reports a snapshotter without a readable source database.
	ErrSnapshotSource = errors.New("backup: the source database cannot be snapshotted")
	// ErrIntegrity reports a snapshot that fails integrity_check.
	ErrIntegrity = errors.New("backup: snapshot fails integrity_check")
	// ErrForeignKey reports a snapshot that fails foreign_key_check.
	ErrForeignKey = errors.New("backup: snapshot fails foreign_key_check")
	// ErrLogVerify reports an authority-log snapshot whose entries do not verify.
	ErrLogVerify = errors.New("backup: snapshot authority log does not verify")
	// ErrBadRecipientKey reports an encrypter without a 32-byte recipient.
	ErrBadRecipientKey = errors.New("backup: encrypter needs a 32-byte recipient")
	// ErrTargetExists reports a backup name that already exists at the target.
	ErrTargetExists = errors.New("backup: a backup of that name already exists at the target")
	// ErrTargetKind reports a target this writer does not support.
	ErrTargetKind = errors.New("backup: only a directory target is supported")
	// ErrTargetWrite reports a target write that failed.
	ErrTargetWrite = errors.New("backup: writing the backup to the target failed")
)

func sqliteURI(path string, ro bool) string {
	esc := ""
	for _, c := range path {
		switch c {
		case '%':
			esc += "%25"
		case '?':
			esc += "%3f"
		case '#':
			esc += "%23"
		default:
			esc += string(c)
		}
	}
	if ro {
		return "file:" + esc + "?mode=ro"
	}
	return "file:" + esc
}

// SQLiteSnapshotter snapshots one SQLite database file (the GUI database or
// the authority log) into the runtime directory.
type SQLiteSnapshotter struct {
	Source string
}

// Snapshot writes the VACUUM INTO copy and returns its path.
func (s SQLiteSnapshotter) Snapshot(dir string) (string, error) {
	if s.Source == "" {
		return "", ErrSnapshotSource
	}
	if _, err := os.Stat(s.Source); err != nil {
		return "", ErrSnapshotSource
	}
	dst := filepath.Join(dir, SnapshotName)
	_ = os.Remove(dst)
	db, err := sql.Open("sqlite3", sqliteURI(s.Source, true))
	if err != nil {
		return "", fmt.Errorf("open %w: %v", ErrSnapshotSource, err)
	}
	defer db.Close()
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", ErrSnapshotSource
	}
	f.Close()
	if _, err := db.ExecContext(context.Background(), "VACUUM INTO ?", dst); err != nil {
		_ = os.Remove(dst)
		return "", ErrSnapshotSource
	}
	if err := os.Chmod(dst, 0o600); err != nil {
		_ = os.Remove(dst)
		return "", ErrSnapshotSource
	}
	return dst, nil
}

// SQLiteChecker checks a plaintext snapshot before it is encrypted.
type SQLiteChecker struct{}

// Check runs integrity_check and foreign_key_check, and verifies the
// authority log when the snapshot holds one.
func (SQLiteChecker) Check(path string) error {
	db, err := sql.Open("sqlite3", sqliteURI(path, true))
	if err != nil {
		return ErrIntegrity
	}
	defer db.Close()
	var res string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&res); err != nil || res != "ok" {
		return ErrIntegrity
	}
	rows, err := db.Query("PRAGMA foreign_key_check")
	if err != nil {
		return ErrForeignKey
	}
	bad := rows.Next()
	rows.Close()
	if bad {
		return ErrForeignKey
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'entries'").Scan(&n); err != nil {
		return ErrIntegrity
	}
	if n == 1 {
		return verifyLogSnapshot(db)
	}
	return nil
}

// verifyLogSnapshot checks that the stored authority log is contiguous from
// seq 1 and that every row's hash and columns match its stored entry.
func verifyLogSnapshot(db *sql.DB) error {
	rows, err := db.Query("SELECT seq, hash, kind, signer_kind, signer_id, signer_seq, bytes FROM entries ORDER BY seq")
	if err != nil {
		return ErrLogVerify
	}
	defer rows.Close()
	var prev int64
	for rows.Next() {
		var (
			seq                 int64
			hash, kind, sk, sid string
			sseq                int64
			raw                 []byte
		)
		if err := rows.Scan(&seq, &hash, &kind, &sk, &sid, &sseq, &raw); err != nil {
			return ErrLogVerify
		}
		if seq != prev+1 {
			return ErrLogVerify
		}
		prev = seq
		var e entry.Entry
		if err := json.Unmarshal(raw, &e); err != nil {
			return ErrLogVerify
		}
		got, err := entry.Hash(e)
		if err != nil || got != hash {
			return ErrLogVerify
		}
		if e.Kind != kind || e.Signer.Kind != sk || e.Signer.ID != sid || int64(e.SignerSeq) != sseq {
			return ErrLogVerify
		}
	}
	if rows.Err() != nil {
		return ErrLogVerify
	}
	return nil
}

// AgeEncrypter encrypts to one X25519 recipient, the sheet generation's
// derived recipient.
type AgeEncrypter struct {
	Recipient []byte
}

// Encrypt writes src to dst in the age v1 format.
func (a AgeEncrypter) Encrypt(dst io.Writer, src io.Reader) error {
	if len(a.Recipient) != 32 {
		return ErrBadRecipientKey
	}
	return Encrypt(dst, src, a.Recipient)
}

// DirTarget writes backups into a directory target (G6-06). It never
// replaces an existing backup.
type DirTarget struct {
	Dir string
}

// NewDirTarget returns a writer for a parsed target, refusing anything but a
// directory target.
func NewDirTarget(t Target) (*DirTarget, error) {
	if t.Kind != KindDir {
		return nil, ErrTargetKind
	}
	return &DirTarget{Dir: t.Location}, nil
}

// Write stores the encrypted backup and its manifest beside it. Both files
// are created exclusively with mode 0600.
func (d *DirTarget) Write(name string, encrypted io.Reader, m Manifest) error {
	if name == "" || filepath.Base(name) != name {
		return ErrTargetWrite
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return ErrTargetWrite
	}
	path := filepath.Join(d.Dir, name)
	mpath := path + ".manifest.json"
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return ErrTargetExists
		}
		return ErrTargetWrite
	}
	if _, err := io.Copy(f, encrypted); err != nil {
		f.Close()
		_ = os.Remove(path)
		return ErrTargetWrite
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return ErrTargetWrite
	}
	mf, err := os.OpenFile(mpath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_ = os.Remove(path)
		if os.IsExist(err) {
			return ErrTargetExists
		}
		return ErrTargetWrite
	}
	_, werr := mf.Write(append(raw, '\n'))
	if err := mf.Close(); err != nil || werr != nil {
		_ = os.Remove(path)
		_ = os.Remove(mpath)
		return ErrTargetWrite
	}
	return nil
}
