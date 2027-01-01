package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"skeinworks/shim/internal/node/backup"
	"skeinworks/shim/internal/node/keystore"
)

// backupChecksFile is the name, inside the state directory, of the JSON object
// that maps a backup file name to the time of its last successful check, in
// milliseconds. A missing file means no check has ever run.
const backupChecksFile = "backup-checks"

// Fixed messages. A missed or failed check only warns: nothing is unlocked,
// refused or scheduled by them, and no timer runs (R1).
const (
	backupCheckDueMsg   = "skein-node: a monthly backup check is due"
	backupRestoreDueMsg = "skein-node: a yearly restore test is due"
)

// runBackupCheck is the subcommand entry point for `skein-node backup-check`.
func runBackupCheck(args []string) int {
	return backupCheckMain(args, os.Stdout, os.Stderr)
}

// backupCheckMain implements
// `skein-node backup-check -state <dir> -file <backup.skbw> [-manifest <path>]`.
//
// It reads the manifest (default <file>.manifest.json), runs backup.CheckBackup
// over the backup file with the node public key (no backupKey is needed), and
// prints whether a monthly check is due and whether the yearly restore test is
// due (the last restore test is recorded as 0 until one exists). On success it
// records the check time for that file. A failed check prints the fixed backup
// error, records nothing and exits 1. The due warnings are printed only;
// nothing is unlocked, refused or scheduled by them, and no timer runs.
func backupCheckMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backup-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var stateDir, file, manifestPath string
	fs.StringVar(&stateDir, "state", "", "state directory (required)")
	fs.StringVar(&file, "file", "", "backup file to check (required)")
	fs.StringVar(&manifestPath, "manifest", "", "manifest file (default <file>.manifest.json)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if stateDir == "" || file == "" {
		fmt.Fprintln(stderr, "skein-node: -state and -file are required")
		return 2
	}
	if manifestPath == "" {
		manifestPath = file + ".manifest.json"
	}
	store, err := keystore.Open(stateDir)
	if err != nil {
		fmt.Fprintln(stderr, "skein-node: the state directory could not be opened")
		return 1
	}
	priv, err := store.LoadNodeKey()
	if err != nil {
		fmt.Fprintln(stderr, "skein-node: the node key could not be loaded")
		return 1
	}
	nodeKey, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		fmt.Fprintln(stderr, "skein-node: the node key could not be loaded")
		return 1
	}
	manifestRaw, rerr := os.ReadFile(manifestPath)
	if rerr != nil {
		fmt.Fprintln(stderr, "skein-node: the manifest could not be read")
		return 1
	}
	var m backup.Manifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		fmt.Fprintln(stderr, "skein-node: the manifest could not be read")
		return 1
	}
	f, oerr := os.Open(file)
	if oerr != nil {
		fmt.Fprintln(stderr, "skein-node: the backup file could not be opened")
		return 1
	}
	defer func() { _ = f.Close() }()
	if cerr := backup.CheckBackup(f, m, nodeKey); cerr != nil {
		// Fixed error only; it carries no part of the backup or the manifest.
		fmt.Fprintln(stderr, cerr.Error())
		return 1
	}
	nowMs := time.Now().UnixMilli()
	checks, _ := readBackupChecks(store)
	name := filepath.Base(file)
	if backup.Due(checks[name], nowMs) {
		fmt.Fprintln(stdout, backupCheckDueMsg)
	}
	if backup.RestoreTestDue(0, nowMs) {
		fmt.Fprintln(stdout, backupRestoreDueMsg)
	}
	checks[name] = nowMs
	data, merr := json.Marshal(checks)
	if merr != nil {
		fmt.Fprintln(stderr, "skein-node: the check record could not be written")
		return 1
	}
	if werr := store.AtomicWrite(backupChecksFile, data, 0o600); werr != nil {
		fmt.Fprintln(stderr, "skein-node: the check record could not be written")
		return 1
	}
	return 0
}

// readBackupChecks reads <state>/backup-checks. A missing file means no check
// has ever run, so it yields an empty map.
func readBackupChecks(store *keystore.Store) (map[string]int64, error) {
	checks := map[string]int64{}
	data, err := store.ReadFile(backupChecksFile)
	if err != nil {
		return checks, nil
	}
	if err := json.Unmarshal(data, &checks); err != nil {
		return map[string]int64{}, err
	}
	return checks, nil
}

// warnBackupTarget is the serve-start backup target check (G6-19). It reads
// <state>/backup-target (the file G6-18 writes) and, when no target is stored
// or the stored one does not parse or is not append-only, writes the fixed
// backup.Warning sentence to stderr once. A stored target that does not parse
// is treated as none. Serve never runs a backup and starts no timer.
func warnBackupTarget(stateDir string, stderr io.Writer) {
	data, err := os.ReadFile(filepath.Join(stateDir, backupTargetFile))
	if err != nil {
		fmt.Fprintln(stderr, backup.Warning(nil))
		return
	}
	t, perr := backup.ParseTarget(strings.TrimSpace(string(data)))
	if perr != nil {
		fmt.Fprintln(stderr, backup.Warning(nil))
		return
	}
	if w := backup.Warning(&t); w != "" {
		fmt.Fprintln(stderr, w)
	}
}
