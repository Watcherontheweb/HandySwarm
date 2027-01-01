package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/readback"
	"skeinworks/shim/internal/node/recovery"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/term"
)

// errRotateAssertionRequired is printed when the owner passkey assertion is
// missing or invalid.
var errRotateAssertionRequired = errors.New("skein-node rotate-sheet: a fresh owner passkey assertion is required")

// errRotateNodeNotWired is the default-build refusal of the in-process node
// adapter for rotation.
var errRotateNodeNotWired = errors.New("skein-node rotate-sheet: the in-process node adapter is not built into this binary")

// rotateNodeHook is overridden in devnode builds and in tests to supply the
// real (or fake) in-process node adapter for rotation.
var rotateNodeHook = func(stateDir, signingHost string) (rotateNodeAPI, error) {
	return nil, errRotateNodeNotWired
}

// ownerAssertionHook is overridden in devnode builds and in tests to supply
// the real (or fake) owner passkey assertion handler.
var ownerAssertionHook = func(signingHost string) (ownerAssertionAPI, error) {
	return nil, errRotateAssertionRequired
}

// rotateNodeAPI is the node face the rotate-sheet command drives.
type rotateNodeAPI interface {
	// ActiveSheet returns the active sheet and the next entry's envelope.
	ActiveSheet() (recovery.Active, error)
	// OwnerCredential is the id of the owner passkey (on a personal device) that signs the rotation.
	OwnerCredential() (string, error)
	// SubmitRotate appends a signed sheet.rotate entry and returns its fold
	// position. The assertion is the webauthn.get signature over the entry.
	SubmitRotate(e entry.Entry, assertion []byte) (uint64, error)
}

// ownerAssertionAPI is the signing handler face for the owner passkey
// assertion. It performs webauthn.get on the signing hostname, typed
// EntrySign, over the sheet.rotate entry.
type ownerAssertionAPI interface {
	// Get returns a fresh assertion over payload, the canonical bytes of the
	// entry to be signed.
	Get(payload []byte) ([]byte, error)
}

// runRotateSheet parses flags and runs the rotate-sheet subcommand. It returns
// the process exit code: 0 for success, 2 for a refusal (not a terminal,
// missing assertion, unconfirmed sheet), 1 for any other error.
func runRotateSheet(args []string) int {
	fs := flag.NewFlagSet("rotate-sheet", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		stateDir          string
		allowUnlistedTerm bool
		signingHost       string
	)
	fs.StringVar(&stateDir, "state", "", "state directory")
	fs.BoolVar(&allowUnlistedTerm, "allow-unlisted-terminal", false, "allow a terminal that is not in the known list")
	fs.StringVar(&signingHost, "signing-host", "", "signing hostname for the passkey ceremony")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	out := openTerminal(allowUnlistedTerm)
	if !out.IsTerminal() {
		fmt.Fprintln(os.Stderr, "skein-node rotate-sheet: stdout is not a terminal")
		return 2
	}

	node, err := rotateNodeHook(stateDir, signingHost)
	if err != nil {
		fmt.Fprintln(os.Stderr, "skein-node rotate-sheet:", err)
		return 2
	}

	assertion, err := ownerAssertionHook(signingHost)
	if err != nil {
		fmt.Fprintln(os.Stderr, "skein-node rotate-sheet:", err)
		return 2
	}

	return runRotateWith(bufio.NewReader(os.Stdin), out, node, assertion, rand.Reader, timeNowMilli)
}

// runRotateWith drives the rotate-sheet ceremony with the given adapters. It
// is the testable core of runRotateSheet.
func runRotateWith(in *bufio.Reader, out term.Terminal, node rotateNodeAPI, assertion ownerAssertionAPI, rnd io.Reader, clock recovery.Clock) int {
	if err := runRotate(rotateDeps{
		In:        in,
		Out:       out,
		Node:      node,
		Assertion: assertion,
		Rand:      rnd,
		Clock:     clock,
	}); err != nil {
		switch {
		case errors.Is(err, term.ErrNotTerminal),
			errors.Is(err, term.ErrUnlistedTerminal),
			errors.Is(err, errRotateAssertionRequired),
			errors.Is(err, errRotateNodeNotWired),
			errors.Is(err, recovery.ErrNewSheetNotConfirmed):
			fmt.Fprintln(os.Stderr, "skein-node rotate-sheet:", err)
			return 2
		}
		fmt.Fprintf(os.Stderr, "skein-node rotate-sheet: %v\n", err)
		return 1
	}
	fmt.Fprintln(os.Stdout, "rotate-sheet complete")
	return 0
}

// rotateDeps is everything runRotate uses.
type rotateDeps struct {
	In        *bufio.Reader
	Out       term.Terminal
	Node      rotateNodeAPI
	Assertion ownerAssertionAPI
	Rand      io.Reader
	Clock     recovery.Clock
}

// runRotate runs the rotate-sheet ceremony. It generates a new seed, shows the
// new sheet, reads back a few of its words, then commits. The rotation takes
// effect instantly and kills the old generation.
func runRotate(d rotateDeps) error {
	if d.In == nil || d.Out == nil || d.Node == nil || d.Assertion == nil || d.Rand == nil || d.Clock == nil {
		return errors.New("rotate-sheet: missing dependency")
	}
	if !d.Out.IsTerminal() {
		return term.ErrNotTerminal
	}
	if !term.Allowlist[d.Out.Type()] {
		return term.ErrUnlistedTerminal
	}

	act, err := d.Node.ActiveSheet()
	if err != nil {
		return fmt.Errorf("rotate-sheet: the node could not answer: %v", err)
	}

	newSeed, err := sheet.NewSeed(d.Rand)
	if err != nil {
		return fmt.Errorf("rotate-sheet: random source: %v", err)
	}
	defer newSeed.Zero()

	next := act.Generation + 1
	newKeys, err := sheet.Derive(newSeed, act.Household, next)
	if err != nil {
		return fmt.Errorf("rotate-sheet: new sheet keys: %v", err)
	}

	body := fold.SheetSpec{
		Generation:   next,
		SignPub:      append([]byte{}, newKeys.SignPub...),
		AgeRecipient: append([]byte{}, newKeys.Recipient...),
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("rotate-sheet: body: %v", err)
	}

	credID, err := d.Node.OwnerCredential()
	if err != nil || credID == "" {
		return fmt.Errorf("rotate-sheet: the node has no owner passkey to sign with")
	}
	// The owner passkey signs, not the sheet: only an active owner passkey on a personal device rotates the sheet.
	signer := entry.Signer{Kind: entry.SignerCredential, ID: credID}
	e := entry.Entry{
		V:              1,
		Kind:           fold.KindSheetRotate,
		Household:      act.Household,
		Signer:         signer,
		SignerSeq:      act.SignerSeq,
		PrevSignerHash: act.PrevSignerHash,
		Parents:        append([]string{}, act.Parents...),
		Body:           raw,
	}
	if act.Admission != nil {
		a := *act.Admission
		a.Parents = append([]string{}, a.Parents...)
		e.Admission = &a
	}

	hashHex, err := entry.Hash(e)
	if err != nil {
		return fmt.Errorf("rotate-sheet: entry hash: %v", err)
	}
	payload, err := hex.DecodeString(hashHex)
	if err != nil {
		return fmt.Errorf("rotate-sheet: entry hash: %v", err)
	}

	assertion, err := d.Assertion.Get(payload)
	if err != nil {
		return fmt.Errorf("%w: %v", errRotateAssertionRequired, err)
	}
	if len(assertion) == 0 {
		return errRotateAssertionRequired
	}

	e.Signatures = append(e.Signatures, entry.Signature{Signer: signer, Alg: "ES256", Sig: assertion})

	words := sheet.Encode(newSeed, next, sheet.HouseholdFingerprint(act.Household))
	defer func() { clear(words) }()

	waitDone := func() error {
		line, err := d.In.ReadString('\n')
		if err != nil && line == "" {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	if err := term.ShowSheet(d.Out, words, term.Options{WaitDone: waitDone}); err != nil {
		return fmt.Errorf("rotate-sheet: the new sheet was not shown: %v", err)
	}

	at, err := readback.PickPositions(d.Rand, 3, len(words))
	if err != nil {
		return fmt.Errorf("rotate-sheet: the new sheet was not confirmed: %v", err)
	}
	if err := term.ReadBack(d.In, d.Out, words, at); err != nil {
		return fmt.Errorf("rotate-sheet: the new sheet was not confirmed: %v", err)
	}

	pos, err := d.Node.SubmitRotate(e, assertion)
	if err != nil {
		return fmt.Errorf("rotate-sheet: the node refused the entry: %v", err)
	}

	_, _ = fmt.Fprintf(d.Out, "Rotated. The new sheet is active (log position %d).\n", pos)
	return nil
}
