package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"skeinworks/shim/internal/node/recovery"
	"skeinworks/shim/internal/node/term"
)

// errRecoverSheetRequired is printed when recover is called without --sheet.
// There is no other recovery mode and no cooling-off flag.
var errRecoverSheetRequired = errors.New("skein-node recover: --sheet is required; there is no other recovery mode")

// recoveryNodeHook returns the serving node's recovery API. Recovery runs inside
// the serving node (one ceremony token store and one registration board per
// process, shared with the signing listener); this command is a client of its
// socket. ctx ends on Ctrl-C and ends every call, including the wait for the
// page's passkey. Tests replace the hook.
var recoveryNodeHook = func(ctx context.Context, socket string) (recovery.NodeAPI, error) {
	return recovery.DialNode(ctx, socket)
}

// unlistedTerminalWrap lets -allow-unlisted-terminal bypass the allowlist
// check by reporting a terminal type that is on the safe list.
type unlistedTerminalWrap struct {
	term.Terminal
}

func (w unlistedTerminalWrap) Type() string { return allowedTerminalType() }

// allowedTerminalType is the terminal type reported when the operator passed -allow-unlisted-terminal. The
// operator has been warned (term.WarnUnlisted) before anything is shown.
func allowedTerminalType() string { return "xterm" }

// openTerminal returns the process terminal. With allowUnlisted a terminal type that is not on the safe list is
// accepted after term.WarnUnlisted is printed to stderr.
func openTerminal(allowUnlisted bool) term.Terminal {
	var out term.Terminal = term.StdTerminal(os.Stdout, os.Getenv("TERM"))
	if allowUnlisted && out.IsTerminal() && !term.Allowlist[out.Type()] {
		fmt.Fprintln(os.Stderr, term.WarnUnlisted)
		out = unlistedTerminalWrap{Terminal: out}
	}
	return out
}

// runRecover parses flags and runs the recover subcommand. It returns the
// process exit code: 0 for success, 2 for a refusal (not a terminal, wrong
// words, wrong generation, unconfirmed sheet, missing --sheet), 1 for any
// other error.
func runRecover(args []string) int {
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		socket            string
		allowUnlistedTerm bool
		sheetFlag         bool
	)
	fs.BoolVar(&sheetFlag, "sheet", false, "recover using the 34-word sheet (required)")
	fs.StringVar(&socket, "socket", "", "the serving node's unix socket path")
	fs.BoolVar(&allowUnlistedTerm, "allow-unlisted-terminal", false, "allow a terminal that is not in the known list")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !sheetFlag {
		fmt.Fprintln(os.Stderr, "skein-node recover:", errRecoverSheetRequired)
		fs.Usage()
		return 2
	}

	out := openTerminal(allowUnlistedTerm)
	if !out.IsTerminal() {
		fmt.Fprintln(os.Stderr, "skein-node recover: stdout is not a terminal")
		return 2
	}

	// Ctrl-C cancels the wait for the page's passkey registration.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	node, err := recoveryNodeHook(ctx, socket)
	if err != nil {
		fmt.Fprintln(os.Stderr, "skein-node recover:", err)
		return 2
	}

	return runRecoverWith(bufio.NewReader(os.Stdin), out, node, rand.Reader, timeNowMilli)
}

// runRecoverWith drives the terminal recovery ceremony with the given
// adapters. It is the testable core of runRecover.
func runRecoverWith(in *bufio.Reader, out term.Terminal, node recovery.NodeAPI, rnd io.Reader, clock recovery.Clock) int {
	if err := recovery.RunTerminal(recovery.Deps{
		In:    in,
		Out:   out,
		Node:  node,
		Rand:  rnd,
		Clock: clock,
	}); err != nil {
		switch {
		case errors.Is(err, recovery.ErrNotTerminal),
			errors.Is(err, recovery.ErrUnlistedTerminal),
			errors.Is(err, recovery.ErrBadWords),
			errors.Is(err, recovery.ErrWrongHousehold),
			errors.Is(err, recovery.ErrWrongGeneration),
			errors.Is(err, recovery.ErrGenerationRevoked),
			errors.Is(err, recovery.ErrPendingNewSheet),
			errors.Is(err, recovery.ErrReadbackMismatch),
			errors.Is(err, recovery.ErrNewSheetNotConfirmed),
			errors.Is(err, recovery.ErrWordsInput),
			errors.Is(err, recovery.ErrCodeInput),
			errors.Is(err, errRecoverSheetRequired),
			errors.Is(err, recovery.ErrNodeNotRunning):
			fmt.Fprintln(os.Stderr, "skein-node recover:", err)
			return 2
		}
		fmt.Fprintf(os.Stderr, "skein-node recover: %v\n", err)
		return 1
	}
	fmt.Fprintln(os.Stdout, "recover complete")
	return 0
}

// timeNowMilli returns the current Unix time in milliseconds. It is the
// default clock injected into the recovery flow.
func timeNowMilli() int64 { return time.Now().UnixMilli() }
