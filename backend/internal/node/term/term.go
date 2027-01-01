// Package term shows the sheet words only on a real terminal of a known type, on the alternate screen buffer, and
// asks for the read-back. The words never go to a pipe, a file, /dev/null or a terminal type nobody has vetted
// unless the operator says so in plain words; nothing here reads the clock or starts a goroutine.
package term

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"skeinworks/shim/internal/node/readback"
)

// Terminal is what the sheet display writes to. Implementations say, truthfully, whether they are a terminal.
type Terminal interface {
	io.Writer
	IsTerminal() bool
	Type() string
}

type stdTerminal struct {
	f   *os.File
	typ string
}

// StdTerminal wraps f (normally os.Stdout) with the TERM value the caller read from the environment. IsTerminal asks
// the kernel (TCGETS on Linux); a character device such as /dev/null, a file and a pipe are not terminals. On other
// systems it is always false, so the words are refused.
func StdTerminal(f *os.File, termEnv string) Terminal { return stdTerminal{f: f, typ: termEnv} }

func (s stdTerminal) Write(p []byte) (int, error) {
	if s.f == nil {
		return 0, errors.New("term: no output file")
	}
	return s.f.Write(p)
}
func (s stdTerminal) IsTerminal() bool { return isTerminal(s.f) }
func (s stdTerminal) Type() string     { return s.typ }

// Allowlist is the set of TERM values the words may be shown on without a warning. These are terminals whose
// alternate screen is not kept in a scrollback buffer by default.
var Allowlist = map[string]bool{
	"xterm": true, "xterm-256color": true, "xterm-color": true, "xterm-kitty": true,
	"screen": true, "screen-256color": true, "tmux": true, "tmux-256color": true,
	"linux": true, "vt100": true, "vt220": true,
	"rxvt": true, "rxvt-unicode": true, "rxvt-unicode-256color": true,
	"alacritty": true, "foot": true, "wezterm": true,
}

// WarnUnlisted is printed (once, before anything else) when the operator allowed a terminal type that is not on the list.
const WarnUnlisted = "This terminal type is not on the safe list. Clear your scrollback and stop any screen recording before and after the words are shown."

// Errors of the sheet display and the read-back.
var (
	// ErrNotTerminal: the output is not a terminal; nothing was written.
	ErrNotTerminal = errors.New("term: output is not a terminal")
	// ErrUnlistedTerminal: the terminal type is not on the allowlist and AllowUnlisted was not set; nothing was written.
	ErrUnlistedTerminal = errors.New("term: terminal type is not on the safe list")
	// ErrNoWaitDone: there was no way to wait for the operator, so the words would flash and vanish; nothing was written.
	ErrNoWaitDone = errors.New("term: no WaitDone given")
	// ErrReadbackMismatch: an answer did not match the word at that position. It names neither word.
	ErrReadbackMismatch = errors.New("term: read-back answer does not match")
)

// Options of ShowSheet.
type Options struct {
	// AllowUnlisted shows the words on a terminal type that is not on the allowlist, after printing WarnUnlisted.
	AllowUnlisted bool
	// WaitDone blocks until the operator has finished reading (for example until Enter). It is required.
	WaitDone func() error
}

const (
	escEnterAlt = "\x1b[?1049h"
	escLeaveAlt = "\x1b[?1049l"
	escClear    = "\x1b[2J\x1b[H"
)

// ShowSheet shows words, numbered from 1, on the alternate screen of t. If t is not a terminal it returns
// ErrNotTerminal and writes nothing at all, whatever the options. The checks all happen before the first byte is
// written; after that the screen is always cleared and the alternate screen left, whether WaitDone returns, fails or
// panics. No word is written before the enter sequence.
func ShowSheet(t Terminal, words []string, opts Options) error {
	if !t.IsTerminal() {
		return ErrNotTerminal
	}
	if opts.WaitDone == nil {
		return ErrNoWaitDone
	}
	if !Allowlist[t.Type()] {
		if !opts.AllowUnlisted {
			return ErrUnlistedTerminal
		}
		if _, err := io.WriteString(t, WarnUnlisted+"\n"); err != nil {
			return err
		}
	}
	_, enterErr := io.WriteString(t, escEnterAlt)
	defer func() {
		// best effort on every exit path after the enter was attempted: wipe the screen, then go back
		_, _ = io.WriteString(t, escClear)
		_, _ = io.WriteString(t, escLeaveAlt)
	}()
	if enterErr != nil {
		return enterErr
	}
	if _, err := io.WriteString(t, escClear); err != nil {
		return err
	}
	for i, w := range words {
		if _, err := fmt.Fprintf(t, "%d. %s\n", i+1, w); err != nil {
			return err
		}
	}
	return opts.WaitDone()
}

// ReadBack asks for the word at each position (positions are 0-based indexes into words, as readback.PickPositions
// returns them; the prompt shows them 1-based) and compares each answer with readback.CheckWords. The first mismatch
// returns ErrReadbackMismatch at once: there is no retry. The prompt never shows a word, and neither does an error.
func ReadBack(in *bufio.Reader, out io.Writer, words []string, positions []int) error {
	for _, p := range positions {
		if p < 0 || p >= len(words) {
			return fmt.Errorf("term: read-back position %d is outside the word list", p)
		}
	}
	for _, p := range positions {
		if _, err := fmt.Fprintf(out, "Word number %d: ", p+1); err != nil {
			return err
		}
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return fmt.Errorf("term: read-back input ended: %w", err)
		}
		answer := strings.TrimRight(line, "\r\n")
		if cerr := readback.CheckWords(words, []int{p}, []string{answer}); cerr != nil {
			_, _ = io.WriteString(out, "\n")
			return ErrReadbackMismatch
		}
	}
	return nil
}
