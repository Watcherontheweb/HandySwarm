//go:build devnode

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/export"
	"skeinworks/shim/internal/node/keystore"
)

// exportDevState builds a state dir with a node key and an authority log
// holding n chained entries; it returns the dir, the node key and the hashes.
func exportDevState(t *testing.T, n int) (string, ed25519.PrivateKey, []string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ks, err := keystore.Open(dir)
	if err != nil {
		t.Fatalf("keystore: %v", err)
	}
	if _, err := ks.CreateNodeKey(); err != nil {
		t.Fatalf("create node key: %v", err)
	}
	priv, err := ks.LoadNodeKey()
	if err != nil {
		t.Fatalf("load node key: %v", err)
	}
	lg, err := authlog.Open(dir)
	if err != nil {
		t.Fatalf("authlog: %v", err)
	}
	hashes := make([]string, 0, n)
	for i := 0; i < n; i++ {
		e := entry.Entry{Kind: "test.entry", Body: json.RawMessage(fmt.Sprintf(`{"i":%d}`, i))}
		if len(hashes) > 0 {
			e.Parents = []string{hashes[len(hashes)-1]}
		}
		if _, err := lg.Append(e); err != nil {
			t.Fatalf("append: %v", err)
		}
		h, err := entry.Hash(e)
		if err != nil {
			t.Fatalf("hash: %v", err)
		}
		hashes = append(hashes, h)
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return dir, priv, hashes
}

func TestG6Export_Full(t *testing.T) {
	dir, priv, hashes := exportDevState(t, 3)
	out := filepath.Join(t.TempDir(), "export.skw")
	var stdout bytes.Buffer
	if code := runExportWriters([]string{"-state", dir, "-out", out}, &stdout, io.Discard); code != 0 {
		t.Fatalf("exit %d", code)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	base, entries, err := export.Read(f, priv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if base != "" {
		t.Fatalf("full export base = %q, want empty", base)
	}
	if len(entries) != len(hashes) {
		t.Fatalf("got %d entries, want %d", len(entries), len(hashes))
	}
	for i, e := range entries {
		h, err := entry.Hash(e)
		if err != nil {
			t.Fatalf("hash: %v", err)
		}
		if h != hashes[i] {
			t.Fatalf("entry %d hash %q, want %q", i, h, hashes[i])
		}
	}
}

func TestG6Export_Incremental(t *testing.T) {
	dir, priv, hashes := exportDevState(t, 3)
	out := filepath.Join(t.TempDir(), "export.skw")
	var stdout bytes.Buffer
	args := []string{"-state", dir, "-out", out, "-after", hashes[0]}
	if code := runExportWriters(args, &stdout, io.Discard); code != 0 {
		t.Fatalf("exit %d", code)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	base, entries, err := export.Read(f, priv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if base != hashes[0] {
		t.Fatalf("base = %q, want %q", base, hashes[0])
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
	for i, want := range hashes[1:] {
		h, err := entry.Hash(entries[i])
		if err != nil {
			t.Fatalf("hash: %v", err)
		}
		if h != want {
			t.Fatalf("entry %d hash %q, want %q", i, h, want)
		}
	}
}

func TestG6Export_UnknownHead(t *testing.T) {
	dir, _, _ := exportDevState(t, 2)
	out := filepath.Join(t.TempDir(), "export.skw")
	var stderr bytes.Buffer
	args := []string{"-state", dir, "-out", out, "-after", "0000000000000000000000000000000000000000000000000000000000000000"}
	if code := runExportWriters(args, io.Discard, &stderr); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatalf("export file exists after refusal: %v", err)
	}
}

func TestG6Export_ExistingOutNotReplaced(t *testing.T) {
	dir, _, _ := exportDevState(t, 2)
	out := filepath.Join(t.TempDir(), "export.skw")
	if err := os.WriteFile(out, []byte("keep"), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	var stderr bytes.Buffer
	args := []string{"-state", dir, "-out", out}
	if code := runExportWriters(args, io.Discard, &stderr); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(data) != "keep" {
		t.Fatalf("existing file was replaced: %q", data)
	}
}

func TestG6Export_Mode0600(t *testing.T) {
	dir, _, _ := exportDevState(t, 1)
	out := filepath.Join(t.TempDir(), "export.skw")
	var stdout bytes.Buffer
	if code := runExportWriters([]string{"-state", dir, "-out", out}, &stdout, io.Discard); code != 0 {
		t.Fatalf("exit %d", code)
	}
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0600 {
		t.Fatalf("mode = %o, want 0600", perm)
	}
}

func TestG6Export_OutInsideStateRefuses(t *testing.T) {
	dir, _, _ := exportDevState(t, 1)
	out := filepath.Join(dir, "export.skw")
	var stderr bytes.Buffer
	args := []string{"-state", dir, "-out", out}
	if code := runExportWriters(args, io.Discard, &stderr); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatalf("export file exists after refusal: %v", err)
	}
}

func TestG6Export_OutRequired(t *testing.T) {
	dir, _, _ := exportDevState(t, 1)
	var stderr bytes.Buffer
	if code := runExportWriters([]string{"-state", dir}, io.Discard, &stderr); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}
