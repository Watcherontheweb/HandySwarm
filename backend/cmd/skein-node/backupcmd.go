package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/backup"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/restore"
	"skeinworks/shim/internal/node/witness"
)

// backupTargetFile is the name, inside the state directory, of the file that
// stores the configured off-host backup target. It is written through
// keystore.AtomicWrite with mode 0600.
const backupTargetFile = "backup-target"

// authorityDB is the authority log database file inside the state directory
// that a backup snapshots.
const authorityDB = "authority.db"

// errS3NotSupported is the fixed refusal for an s3 backup target. It carries
// no part of the target string, so a target that holds a credential is never
// echoed.
var errS3NotSupported = errors.New("skein-node: s3 backup targets are not supported yet")

// errNoBackupKey is reported when the folded authority log holds no active
// backup key generation, so there is no recipient to encrypt to.
var errNoBackupKey = errors.New("skein-node: the authority log holds no active backup key generation")

// runBackupTarget is the subcommand entry point: it prints to the process
// streams and returns the exit code.
func runBackupTarget(args []string) int {
	return backupTargetMain(args, os.Stdout, os.Stderr)
}

// backupTargetMain implements `skein-node backup-target -state <dir> [-set <target>]`.
//
// With no -set it prints the stored target, or the fixed no-target warning when
// none is stored. With -set it parses the value with backup.ParseTarget and
// stores it; a refused target stores nothing and prints the fixed backup error
// only, never the target text. A stored target that is not append-only also
// prints the fixed warning.
func backupTargetMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backup-target", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var stateDir, set string
	fs.StringVar(&stateDir, "state", "", "state directory (required)")
	fs.StringVar(&set, "set", "", "backup target to store")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if stateDir == "" {
		fmt.Fprintln(stderr, "skein-node: -state is required")
		return 2
	}
	store, err := keystore.Open(stateDir)
	if err != nil {
		fmt.Fprintln(stderr, "skein-node: the state directory could not be opened")
		return 1
	}
	if set != "" {
		t, perr := backup.ParseTarget(set)
		if perr != nil {
			// Fixed error only; the target text may carry a credential.
			fmt.Fprintln(stderr, perr.Error())
			return 2
		}
		if werr := store.AtomicWrite(backupTargetFile, []byte(set), 0o600); werr != nil {
			fmt.Fprintln(stderr, "skein-node: the backup target could not be stored")
			return 1
		}
		printStoredTarget(stdout, set, &t)
		return 0
	}
	data, rerr := store.ReadFile(backupTargetFile)
	if rerr != nil {
		fmt.Fprintln(stdout, backup.Warning(nil))
		return 0
	}
	stored := strings.TrimSpace(string(data))
	t, perr := backup.ParseTarget(stored)
	if perr != nil {
		// A stored value that no longer parses is treated as unset.
		fmt.Fprintln(stdout, backup.Warning(nil))
		return 0
	}
	printStoredTarget(stdout, stored, &t)
	return 0
}

// printStoredTarget prints the target string and, when it is not append-only,
// the fixed warning.
func printStoredTarget(stdout io.Writer, stored string, t *backup.Target) {
	fmt.Fprintln(stdout, stored)
	if w := backup.Warning(t); w != "" {
		fmt.Fprintln(stdout, w)
	}
}

// runBackup is the subcommand entry point for `skein-node backup`.
func runBackup(args []string) int {
	return backupMain(args, os.Stdout, os.Stderr)
}

// backupMain implements `skein-node backup -state <dir> [-target <target>] [-runtime-dir <dir>]`.
//
// It takes one encrypted backup of the authority log through backup.Pipeline.
// The target is -target when given, else the stored target; there is no default
// destination, so when neither is set the command refuses. An s3 target is
// refused. The recipient and sheet generation come from the folded authority
// log. On success it prints the backup file name and nothing else.
func backupMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var stateDir, targetFlag, runtimeFlag string
	fs.StringVar(&stateDir, "state", "", "state directory (required)")
	fs.StringVar(&targetFlag, "target", "", "backup target (else the stored target)")
	fs.StringVar(&runtimeFlag, "runtime-dir", "", "runtime directory (else <state>/backup-runtime)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if stateDir == "" {
		fmt.Fprintln(stderr, "skein-node: -state is required")
		return 2
	}
	store, err := keystore.Open(stateDir)
	if err != nil {
		fmt.Fprintln(stderr, "skein-node: the state directory could not be opened")
		return 1
	}

	// Resolve the target: -target when given, else the stored target. There is
	// no default destination.
	targetStr := targetFlag
	if targetStr == "" {
		data, rerr := store.ReadFile(backupTargetFile)
		if rerr != nil {
			fmt.Fprintln(stderr, backup.Warning(nil))
			return 2
		}
		targetStr = strings.TrimSpace(string(data))
	}
	t, perr := backup.ParseTarget(targetStr)
	if perr != nil {
		// Fixed error only; never echo the target text.
		fmt.Fprintln(stderr, perr.Error())
		return 2
	}
	if t.Kind == backup.KindS3 {
		fmt.Fprintln(stderr, errS3NotSupported.Error())
		return 2
	}
	dirTarget, derr := backup.NewDirTarget(t)
	if derr != nil {
		fmt.Fprintln(stderr, derr.Error())
		return 2
	}

	// Runtime directory: -runtime-dir when given, else <state>/backup-runtime.
	runtimeDir := runtimeFlag
	if runtimeDir == "" {
		runtimeDir = filepath.Join(stateDir, "backup-runtime")
	}
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		fmt.Fprintln(stderr, "skein-node: the runtime directory could not be created")
		return 1
	}
	_ = os.Chmod(runtimeDir, 0o700)

	// Node signing key.
	priv, kerr := store.LoadNodeKey()
	if kerr != nil {
		fmt.Fprintln(stderr, "skein-node: the node key could not be loaded")
		return 1
	}

	// Recipient and sheet generation from the folded authority log.
	gen, recipient, ferr := activeBackupKey(stateDir)
	if ferr != nil {
		fmt.Fprintln(stderr, ferr.Error())
		return 1
	}

	pipeline, perr := backup.NewPipeline(runtimeDir)
	if perr != nil {
		fmt.Fprintln(stderr, perr.Error())
		return 1
	}
	nowMs := time.Now().UnixMilli()
	m, runErr := pipeline.Run(
		backup.SQLiteSnapshotter{Source: filepath.Join(stateDir, authorityDB)},
		backup.SQLiteChecker{},
		backup.AgeEncrypter{Recipient: recipient},
		priv,
		gen,
		dirTarget,
		nowMs,
	)
	if runErr != nil {
		fmt.Fprintln(stderr, runErr.Error())
		return 1
	}
	name := fmt.Sprintf("backup-%020d-g%d.skbw", m.CreatedMs, m.SheetGeneration)
	fmt.Fprintln(stdout, name)
	return 0
}

// activeBackupKey reads every entry of the authority log, folds it with
// restore.Reverify and the node's verifier, and returns the active backup key
// generation's number and age recipient, using exported fields and methods only.
func activeBackupKey(stateDir string) (int, []byte, error) {
	log, err := authlog.Open(stateDir)
	if err != nil {
		return 0, nil, errors.New("skein-node: the authority log could not be opened")
	}
	defer func() { _ = log.Close() }()
	entries, err := log.All()
	if err != nil {
		return 0, nil, errors.New("skein-node: the authority log could not be read")
	}
	st, err := restore.Reverify(entries, fold.Verifier(foldVerifier{}))
	if err != nil {
		return 0, nil, errors.New("skein-node: the authority log did not reverify")
	}
	// st.Sheet is the current backupKey generation: genesis sets it and every
	// rotation replaces it.
	recipient, rerr := witness.ActiveRecipient(st)
	if rerr != nil || len(recipient) != 32 || st.Sheet.Generation == 0 {
		return 0, nil, errNoBackupKey
	}
	return int(st.Sheet.Generation), recipient, nil
}

// foldVerifier is the node's permissive verifier for reverifying its own
// authority log. Signatures were checked when the entries were admitted; here
// the fold only rebuilds state, so authorization is not re-run.
type foldVerifier struct{}

func (foldVerifier) Authorize(_ *fold.State, _ entry.Entry) error { return nil }
