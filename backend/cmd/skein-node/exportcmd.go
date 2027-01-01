package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/export"
	"skeinworks/shim/internal/node/keystore"
)

// runExport implements `skein-node export -state <dir> -out <file> [-after <head>]`
// (G6-20): it opens the authority log in the state dir, reads every entry
// (log.All) and writes a node-signed export with export.Write, signed by the
// node key (keystore.LoadNodeKey). Without -after it writes a full export
// (base ""); with -after it writes export.After(all, head) with base = head
// and refuses an unknown head. The output file is created exclusively with
// mode 0600 and never replaces an existing file. -out is required and must
// not be inside the state dir. Exit codes: 0 ok, 1 failure, 2 refused.
func runExport(args []string) int { return runExportWriters(args, os.Stdout, os.Stderr) }

func runExportWriters(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var stateDir, out, after string
	fs.StringVar(&stateDir, "state", "", "state directory (required)")
	fs.StringVar(&out, "out", "", "export file to create (required)")
	fs.StringVar(&after, "after", "", "entry hash to export after (optional)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	err := writeExport(stateDir, out, after, stdout)
	if err != nil {
		var refusal *exportRefusal
		if errors.As(err, &refusal) {
			fmt.Fprintf(stderr, "skein-node: %v\n", err)
			return 2
		}
		fmt.Fprintf(stderr, "skein-node: %v\n", err)
		return 1
	}
	return 0
}

// exportRefusal marks a refusal: the command exits 2 and writes no export.
type exportRefusal struct{ msg string }

func (e *exportRefusal) Error() string { return e.msg }

func writeExport(stateDir, out, after string, stdout io.Writer) error {
	if stateDir == "" || out == "" {
		return &exportRefusal{"-state and -out are required"}
	}
	absState, err := filepath.Abs(stateDir)
	if err != nil {
		return err
	}
	absOut, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	if rel, relErr := filepath.Rel(absState, absOut); relErr == nil && !filepath.IsAbs(rel) &&
		rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return &exportRefusal{"-out must not be inside the state directory"}
	}
	if _, err := os.Lstat(absOut); err == nil {
		return &exportRefusal{"-out already exists"}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ks, err := keystore.Open(stateDir)
	if err != nil {
		return err
	}
	priv, err := ks.LoadNodeKey()
	if err != nil {
		return err
	}
	lg, err := authlog.Open(stateDir)
	if err != nil {
		return err
	}
	defer lg.Close()
	all, err := lg.All()
	if err != nil {
		return err
	}
	entries, base := all, ""
	if after != "" {
		entries, err = export.After(all, after)
		if err != nil {
			if errors.Is(err, export.ErrUnknownHead) {
				return &exportRefusal{"unknown head"}
			}
			return err
		}
		base = after
	}
	f, err := os.OpenFile(absOut, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return &exportRefusal{"-out already exists"}
		}
		return err
	}
	werr := export.Write(f, entries, base, priv)
	cerr := f.Close()
	if werr != nil {
		os.Remove(absOut)
		return werr
	}
	if cerr != nil {
		os.Remove(absOut)
		return cerr
	}
	head := ""
	if len(entries) > 0 {
		head, err = entry.Hash(entries[len(entries)-1])
		if err != nil {
			os.Remove(absOut)
			return err
		}
	}
	fmt.Fprintf(stdout, "wrote %d entries, head %s\n", len(entries), head)
	return nil
}
