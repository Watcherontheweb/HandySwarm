// Package exittest6 holds the Gate 6 exit tests (G6-16): one TestG6Exit_ per
// item of the Gate 6 plan, over the landed backup, update, export and
// packaging code, plus a backup and restore in a fresh tree. Nothing here
// skips: a missing piece is a failure.
package exittest6

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/backup"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/export"

	_ "skeinworks/shim/internal/sqlitedrv"
)

func key(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("g6-exit-" + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func sheetKeys(t *testing.T) (recipient, identity []byte) {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x44}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes(), k.Bytes()
}

// authorityLog makes a state directory holding an authority log of n entries
// and returns the log file path.
func authorityLog(t *testing.T, n int) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := authlog.OpenWithClock(dir, func() int64 { return 1 })
	if err != nil {
		t.Fatalf("authority log fixture: %v", err)
	}
	priv := key("node")
	var parents []string
	for i := 0; i < n; i++ {
		e := entry.Entry{V: 1, Kind: "test.thing", Household: "household-1", SignerSeq: uint64(i), Parents: parents, Body: json.RawMessage("{}")}
		if err := entry.SignEd25519(&e, entry.Signer{Kind: entry.SignerNode, ID: "node-a"}, priv); err != nil {
			t.Fatal(err)
		}
		if _, err := l.Append(e); err != nil {
			t.Fatalf("append: %v", err)
		}
		h, _ := entry.Hash(e)
		parents = []string{h}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "authority.db")
}

func countEntries(t *testing.T, path string) int {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT count(*) FROM entries").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestG6Exit_ManifestSignedByNode(t *testing.T) {
	priv := key("node")
	file := []byte("encrypted backup bytes")
	sum := sha256.Sum256(file)
	m, err := backup.Sign(backup.Manifest{Node: hex.EncodeToString(priv.Public().(ed25519.PublicKey)), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(file)), SheetGeneration: 1, CreatedMs: 5}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Verify(m, priv.Public().(ed25519.PublicKey), bytes.NewReader(file)); err != nil {
		t.Fatalf("good manifest refused: %v", err)
	}
	other := key("other")
	if err := backup.Verify(m, other.Public().(ed25519.PublicKey), bytes.NewReader(file)); err == nil {
		t.Fatal("manifest accepted under another node's key")
	}
	bad := m
	bad.SheetGeneration = 2
	if err := backup.Verify(bad, priv.Public().(ed25519.PublicKey), bytes.NewReader(file)); err == nil {
		t.Fatal("altered manifest accepted")
	}
	changed := append([]byte(nil), file...)
	changed[0] ^= 1
	if err := backup.Verify(m, priv.Public().(ed25519.PublicKey), bytes.NewReader(changed)); err == nil {
		t.Fatal("manifest accepted for a changed file")
	}
}

func TestG6Exit_AgeBackupToSheetRecipient(t *testing.T) {
	rec, id := sheetKeys(t)
	for _, n := range []int{0, 1, 64*1024 + 1} {
		plain := bytes.Repeat([]byte{0x5a}, n)
		var enc bytes.Buffer
		if err := backup.Encrypt(&enc, bytes.NewReader(plain), rec); err != nil {
			t.Fatalf("encrypt: %v", err)
		}
		var out bytes.Buffer
		if err := backup.Decrypt(&out, bytes.NewReader(enc.Bytes()), id); err != nil || !bytes.Equal(out.Bytes(), plain) {
			t.Fatalf("n=%d round trip: %v", n, err)
		}
		if _, err := backup.CheckHeader(bytes.NewReader(enc.Bytes())); err != nil {
			t.Fatalf("n=%d header check without a key: %v", n, err)
		}
	}
	var enc bytes.Buffer
	if err := backup.Encrypt(&enc, bytes.NewReader(bytes.Repeat([]byte{1}, 64*1024+10)), rec); err != nil {
		t.Fatal(err)
	}
	file := enc.Bytes()
	var out bytes.Buffer
	if err := backup.Decrypt(&out, bytes.NewReader(file[:len(file)-5]), id); err == nil {
		t.Fatal("truncated backup decrypted")
	}
	if _, err := backup.CheckHeader(bytes.NewReader(file[:20])); err == nil {
		t.Fatal("header check passed a cut file")
	}
	mod := append([]byte(nil), file...)
	mod[len(mod)-1] ^= 1
	if err := backup.Decrypt(&out, bytes.NewReader(mod), id); err == nil {
		t.Fatal("modified backup decrypted")
	}
	hdr := append([]byte(nil), file...)
	i := bytes.Index(hdr, []byte("\n--- ")) + 5
	hdr[i] ^= 1
	if err := backup.Decrypt(&out, bytes.NewReader(hdr), id); err == nil {
		t.Fatal("modified header decrypted")
	}
}

func TestG6Exit_TargetParsingAndWarning(t *testing.T) {
	for _, s := range []string{"dir:/srv/backup", "s3://bucket-1/prefix"} {
		if _, err := backup.ParseTarget(s); err != nil {
			t.Fatalf("%s refused: %v", s, err)
		}
	}
	for _, s := range []string{"", "dir:relative/path", "dir:/srv/../etc", "ftp://bucket-1/x", "s3://user:secret@bucket-1/x", "dir:/srv/backup?token=secret"} {
		if _, err := backup.ParseTarget(s); err == nil {
			t.Fatalf("%q accepted", s)
		}
	}
	want := "No off-host backup is set. If this computer is lost, history not on another device is lost too."
	if got := backup.Warning(nil); got != want {
		t.Fatalf("no-target warning = %q", got)
	}
}

func TestG6Exit_BackupCheckWithoutSheet(t *testing.T) {
	rec, _ := sheetKeys(t)
	priv := key("node")
	var enc bytes.Buffer
	if err := backup.Encrypt(&enc, bytes.NewReader([]byte("snapshot")), rec); err != nil {
		t.Fatal(err)
	}
	file := enc.Bytes()
	sum := sha256.Sum256(file)
	m, err := backup.Sign(backup.Manifest{Node: hex.EncodeToString(priv.Public().(ed25519.PublicKey)), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(file)), SheetGeneration: 1}, priv)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if err := backup.CheckBackup(bytes.NewReader(file), m, pub); err != nil {
		t.Fatalf("good backup refused: %v", err)
	}
	if err := backup.CheckBackup(bytes.NewReader(file[:len(file)-3]), m, pub); err == nil {
		t.Fatal("truncated backup passed the check")
	}
	if err := backup.CheckBackup(bytes.NewReader([]byte("plain text, not age")), m, pub); err == nil {
		t.Fatal("non-age file passed the check")
	}
	if err := backup.CheckBackup(bytes.NewReader(file), m, key("other").Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("manifest of another node passed the check")
	}
	day := int64(24 * 60 * 60 * 1000)
	if backup.Due(0, 29*day) || !backup.Due(0, 30*day) {
		t.Fatal("monthly check boundary wrong")
	}
	if backup.RestoreTestDue(0, 364*day) || !backup.RestoreTestDue(0, 365*day) {
		t.Fatal("yearly restore test boundary wrong")
	}
}

func exportChain(t *testing.T, priv ed25519.PrivateKey, n int) ([]entry.Entry, []string) {
	t.Helper()
	var es []entry.Entry
	var hashes []string
	for i := 0; i < n; i++ {
		var parents []string
		if len(hashes) > 0 {
			parents = []string{hashes[len(hashes)-1]}
		}
		e := entry.Entry{V: 1, Kind: "test.thing", Household: "household-1", SignerSeq: uint64(i), Parents: parents, Body: json.RawMessage("{}")}
		if err := entry.SignEd25519(&e, entry.Signer{Kind: entry.SignerNode, ID: "node-a"}, priv); err != nil {
			t.Fatal(err)
		}
		h, _ := entry.Hash(e)
		es = append(es, e)
		hashes = append(hashes, h)
	}
	return es, hashes
}

func TestG6Exit_IncrementalExport(t *testing.T) {
	priv := key("node")
	pub := priv.Public().(ed25519.PublicKey)
	es, hashes := exportChain(t, priv, 4)
	after, err := export.After(es, hashes[1])
	if err != nil || len(after) != 2 {
		t.Fatalf("After: %d %v", len(after), err)
	}
	if _, err := export.After(es, "unknown-head"); err == nil {
		t.Fatal("unknown head accepted")
	}
	var buf bytes.Buffer
	if err := export.Write(&buf, after, hashes[1], priv); err != nil {
		t.Fatal(err)
	}
	base, got, err := export.Read(bytes.NewReader(buf.Bytes()), pub)
	if err != nil || base != hashes[1] || len(got) != 2 {
		t.Fatalf("incremental read: base %s, %d entries, %v", base, len(got), err)
	}
	if _, _, err := export.Read(bytes.NewReader(buf.Bytes()), key("other").Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("export accepted under another key")
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("lines = %d", len(lines))
	}
	reordered := strings.Join([]string{lines[0], lines[2], lines[1], lines[3]}, "\n") + "\n"
	if _, _, err := export.Read(strings.NewReader(reordered), pub); err == nil {
		t.Fatal("reordered export accepted")
	}
	flipped := []byte(buf.String())
	flipped[bytes.Index(flipped, []byte("test.thing"))] = 'T'
	if _, _, err := export.Read(bytes.NewReader(flipped), pub); err == nil {
		t.Fatal("flipped byte accepted")
	}
	var full bytes.Buffer
	if err := export.Write(&full, es, "", priv); err != nil {
		t.Fatal(err)
	}
	if base, got, err := export.Read(bytes.NewReader(full.Bytes()), pub); err != nil || base != "" || len(got) != 4 {
		t.Fatalf("full read: %v", err)
	}
}

func TestG6Exit_SystemdUnitsHardening(t *testing.T) {
	dir := "../../../../packaging/systemd"
	want := map[string][]string{
		"skein-node":   {"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "NoNewPrivileges=yes", "CapabilityBoundingSet=", "SystemCallFilter=@system-service", "RestrictNamespaces=yes", "MemoryDenyWriteExecute=yes", "DevicePolicy=closed"},
		"skein-runner": {"ProtectSystem=strict", "ProtectHome=yes", "NoNewPrivileges=yes", "RestrictAddressFamilies=AF_UNIX"},
		"skein-egress": {"ProtectSystem=strict", "ProtectHome=yes", "NoNewPrivileges=yes", "RestrictNamespaces=yes", "MemoryDenyWriteExecute=yes"},
		"skein-model":  {"ProtectSystem=strict", "ProtectHome=yes", "NoNewPrivileges=yes", "DevicePolicy=closed", "DeviceAllow=/dev/nvidia*", "DeviceAllow=/dev/dri", "ReadOnlyPaths=%S/skein/weights"},
	}
	for name, lines := range want {
		raw, err := os.ReadFile(filepath.Join(dir, name+".service"))
		if err != nil {
			t.Fatalf("%s unit: %v", name, err)
		}
		have := map[string]bool{}
		for _, l := range strings.Split(string(raw), "\n") {
			have[strings.TrimSpace(l)] = true
		}
		for _, l := range lines {
			if !have[l] {
				t.Errorf("%s unit lacks %s", name, l)
			}
		}
		if strings.Contains(string(raw), "/ho"+"me/") {
			t.Errorf("%s unit names a literal home path", name)
		}
	}
}

func TestG6Exit_BackupAndRestoreFreshTree(t *testing.T) {
	src := authorityLog(t, 4)
	fresh := t.TempDir()
	runtime := filepath.Join(fresh, "runtime")
	target := filepath.Join(fresh, "offhost")
	restored := filepath.Join(fresh, "restored")
	for _, d := range []string{runtime, target, restored} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rec, id := sheetKeys(t)
	priv := key("node")
	pub := priv.Public().(ed25519.PublicKey)
	p, err := backup.NewPipeline(runtime)
	if err != nil {
		t.Fatal(err)
	}
	dt, err := backup.NewDirTarget(backup.Target{Kind: backup.KindDir, Location: target})
	if err != nil {
		t.Fatal(err)
	}
	m, err := p.Run(backup.SQLiteSnapshotter{Source: src}, backup.SQLiteChecker{}, backup.AgeEncrypter{Recipient: rec}, priv, 1, dt, 1000)
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	files, _ := filepath.Glob(filepath.Join(target, "*.skbw"))
	if len(files) != 1 {
		t.Fatalf("backup files = %v", files)
	}
	enc, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.CheckBackup(bytes.NewReader(enc), m, pub); err != nil {
		t.Fatalf("check without the sheet: %v", err)
	}
	if err := backup.CheckBackup(bytes.NewReader(enc), m, key("other").Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("backup accepted with another node's key")
	}
	var plain bytes.Buffer
	if err := backup.Decrypt(&plain, bytes.NewReader(enc), id); err != nil {
		t.Fatalf("decrypt with the sheet identity: %v", err)
	}
	out := filepath.Join(restored, "authority.db")
	if err := os.WriteFile(out, plain.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (backup.SQLiteChecker{}).Check(out); err != nil {
		t.Fatalf("restored copy: %v", err)
	}
	if a, b := countEntries(t, src), countEntries(t, out); a != 4 || b != a {
		t.Fatalf("entries source %d restored %d", a, b)
	}
	if _, err := os.Stat(filepath.Join(runtime, backup.SnapshotName)); !os.IsNotExist(err) {
		t.Fatal("plaintext snapshot left in the runtime directory")
	}
	if left, _ := filepath.Glob(filepath.Join(runtime, "*")); len(left) != 0 {
		t.Fatalf("runtime directory not empty after the backup: %d files", len(left))
	}
}
