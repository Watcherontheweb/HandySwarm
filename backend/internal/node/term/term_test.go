package term

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeTerm records every byte written and every Write call, and says what it was told to say about itself.
type fakeTerm struct {
	buf    bytes.Buffer
	writes int
	tty    bool
	typ    string
}

func (f *fakeTerm) Write(p []byte) (int, error) { f.writes++; return f.buf.Write(p) }
func (f *fakeTerm) IsTerminal() bool            { return f.tty }
func (f *fakeTerm) Type() string                { return f.typ }

const (
	enterAlt = "\x1b[?1049h"
	leaveAlt = "\x1b[?1049l"
	clearAll = "\x1b[2J\x1b[H"
)

var testWords = []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot"}

func okTerm() *fakeTerm { return &fakeTerm{tty: true, typ: "xterm-256color"} }

func waitOK(called *int) func() error {
	return func() error { *called++; return nil }
}

func TestG2Term_NotATerminalWritesNothingWhateverTheFlags(t *testing.T) {
	for _, typ := range []string{"xterm", "dumb", ""} {
		for _, allow := range []bool{false, true} {
			ft := &fakeTerm{tty: false, typ: typ}
			waited := 0
			err := ShowSheet(ft, testWords, Options{AllowUnlisted: allow, WaitDone: waitOK(&waited)})
			if !errors.Is(err, ErrNotTerminal) {
				t.Errorf("type %q allow=%v: err = %v, want ErrNotTerminal", typ, allow, err)
			}
			if ft.writes != 0 || ft.buf.Len() != 0 {
				t.Errorf("type %q allow=%v: %d writes, %d bytes; want nothing at all", typ, allow, ft.writes, ft.buf.Len())
			}
			if waited != 0 {
				t.Errorf("type %q allow=%v: WaitDone was called", typ, allow)
			}
		}
	}
}

func TestG2Term_UnlistedTypeIsRefusedWithoutTheFlag(t *testing.T) {
	ft := &fakeTerm{tty: true, typ: "dumb"}
	waited := 0
	err := ShowSheet(ft, testWords, Options{WaitDone: waitOK(&waited)})
	if !errors.Is(err, ErrUnlistedTerminal) {
		t.Fatalf("err = %v, want ErrUnlistedTerminal", err)
	}
	if ft.writes != 0 || ft.buf.Len() != 0 {
		t.Errorf("an unlisted terminal got %d bytes before the refusal", ft.buf.Len())
	}
	if waited != 0 {
		t.Error("WaitDone was called")
	}
}

func TestG2Term_UnlistedTypeAllowedByFlagPrintsTheWarningFirst(t *testing.T) {
	ft := &fakeTerm{tty: true, typ: "vt52"}
	waited := 0
	if err := ShowSheet(ft, testWords, Options{AllowUnlisted: true, WaitDone: waitOK(&waited)}); err != nil {
		t.Fatal(err)
	}
	out := ft.buf.String()
	warn := strings.Index(out, WarnUnlisted)
	enter := strings.Index(out, enterAlt)
	first := strings.Index(out, "alpha")
	if warn < 0 || enter < 0 || first < 0 || !(warn < enter && enter < first) {
		t.Errorf("order warning=%d enter=%d first word=%d, want warning < enter < words", warn, enter, first)
	}
	if strings.Count(out, WarnUnlisted) != 1 {
		t.Errorf("the warning was printed %d times, want once", strings.Count(out, WarnUnlisted))
	}
	if waited != 1 {
		t.Errorf("WaitDone called %d times, want 1", waited)
	}
	want := "This terminal type is not on the safe list. Clear your scrollback and stop any screen recording before and after the words are shown."
	if WarnUnlisted != want {
		t.Errorf("WarnUnlisted = %q", WarnUnlisted)
	}
}

func TestG2Term_ListedTypeGetsNoWarning(t *testing.T) {
	ft := okTerm()
	waited := 0
	if err := ShowSheet(ft, testWords, Options{AllowUnlisted: true, WaitDone: waitOK(&waited)}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ft.buf.String(), WarnUnlisted) {
		t.Error("a listed terminal got the unlisted warning")
	}
}

func TestG2Term_ByteOrderEnterWordsClearLeave(t *testing.T) {
	ft := okTerm()
	var atWait string
	waited := func() error { atWait = ft.buf.String(); return nil }
	if err := ShowSheet(ft, testWords, Options{WaitDone: waited}); err != nil {
		t.Fatal(err)
	}
	out := ft.buf.String()
	enter := strings.Index(out, enterAlt)
	if enter != 0 {
		t.Errorf("the enter sequence is at byte %d, want 0 (nothing before it)", enter)
	}
	if strings.Count(out, enterAlt) != 1 || strings.Count(out, leaveAlt) != 1 {
		t.Errorf("enter written %d times and leave %d times, want once each", strings.Count(out, enterAlt), strings.Count(out, leaveAlt))
	}
	lastWord := 0
	for i, w := range testWords {
		line := strings.Index(out, w)
		if line < 0 {
			t.Fatalf("word %q was never written", w)
		}
		if line < enter+len(enterAlt) {
			t.Errorf("word %q written before the enter sequence", w)
		}
		if lastWord > line {
			t.Errorf("word %d is out of order", i)
		}
		lastWord = line
	}
	finalClear := strings.LastIndex(out, clearAll)
	leave := strings.Index(out, leaveAlt)
	if !(enter < strings.Index(out, "alpha") && lastWord < finalClear && finalClear < leave) {
		t.Errorf("order enter=%d last word=%d final clear=%d leave=%d, want enter < words < clear < leave", enter, lastWord, finalClear, leave)
	}
	if !strings.HasSuffix(out, leaveAlt) {
		t.Error("the leave sequence is not the last thing written")
	}
	// a clear came right after entering, before any word
	firstClear := strings.Index(out, clearAll)
	if !(enter < firstClear && firstClear < strings.Index(out, "alpha")) {
		t.Errorf("no clear between enter and the first word (clear at %d)", firstClear)
	}
	// the words were on screen while WaitDone ran, and the clear and leave had not been written yet
	if !strings.Contains(atWait, "foxtrot") || strings.Contains(atWait, leaveAlt) {
		t.Errorf("at WaitDone the screen held %q", atWait)
	}
	// numbered, one per line
	for i, w := range testWords {
		line := string(rune('1'+i)) + ". " + w + "\n"
		if !strings.Contains(out, line) {
			t.Errorf("missing numbered line %q", line)
		}
	}
}

func TestG2Term_LeaveAndClearAreWrittenWhenWaitDoneFails(t *testing.T) {
	ft := okTerm()
	boom := errors.New("boom")
	err := ShowSheet(ft, testWords, Options{WaitDone: func() error { return boom }})
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want the WaitDone error", err)
	}
	out := ft.buf.String()
	if !strings.HasSuffix(out, clearAll+leaveAlt) {
		t.Errorf("a failed WaitDone left the screen as %q; want it to end with clear then leave", out)
	}
	if strings.Count(out, leaveAlt) != 1 {
		t.Errorf("leave written %d times", strings.Count(out, leaveAlt))
	}
}

func TestG2Term_LeaveAndClearAreWrittenWhenWaitDonePanics(t *testing.T) {
	ft := okTerm()
	func() {
		defer func() {
			if r := recover(); r != "oops" {
				t.Errorf("recovered %v, want the panic to propagate", r)
			}
		}()
		_ = ShowSheet(ft, testWords, Options{WaitDone: func() error { panic("oops") }})
	}()
	if !strings.HasSuffix(ft.buf.String(), clearAll+leaveAlt) {
		t.Errorf("a panic left the screen as %q; want it to end with clear then leave", ft.buf.String())
	}
}

type failAfter struct {
	fakeTerm
	okWrites int
}

func (f *failAfter) Write(p []byte) (int, error) {
	if f.writes >= f.okWrites {
		f.writes++
		return 0, errors.New("write failed")
	}
	return f.fakeTerm.Write(p)
}

func TestG2Term_AWriteFailureStillLeavesTheScreen(t *testing.T) {
	// enter and the first clear succeed, then the words cannot be written
	ft := &failAfter{fakeTerm: fakeTerm{tty: true, typ: "xterm"}, okWrites: 2}
	waited := 0
	err := ShowSheet(ft, testWords, Options{WaitDone: waitOK(&waited)})
	if err == nil {
		t.Fatal("a failing terminal reported success")
	}
	if waited != 0 {
		t.Error("WaitDone ran although the words were never shown")
	}
	if strings.Contains(ft.buf.String(), "alpha") {
		t.Error("a word reached a terminal whose write failed")
	}
}

func TestG2Term_WithoutWaitDoneNothingIsWritten(t *testing.T) {
	ft := okTerm()
	err := ShowSheet(ft, testWords, Options{})
	if !errors.Is(err, ErrNoWaitDone) {
		t.Errorf("err = %v, want ErrNoWaitDone", err)
	}
	if ft.writes != 0 {
		t.Errorf("%d writes without a way to wait", ft.writes)
	}
}

func TestG2Term_Allowlist(t *testing.T) {
	listed := []string{"xterm", "xterm-256color", "xterm-color", "xterm-kitty", "screen", "screen-256color", "tmux", "tmux-256color",
		"linux", "vt100", "vt220", "rxvt", "rxvt-unicode", "rxvt-unicode-256color", "alacritty", "foot", "wezterm"}
	if len(Allowlist) != len(listed) {
		t.Errorf("allowlist has %d entries, want %d", len(Allowlist), len(listed))
	}
	for _, typ := range listed {
		if !Allowlist[typ] {
			t.Errorf("%q is not on the allowlist", typ)
		}
		ft := &fakeTerm{tty: true, typ: typ}
		w := 0
		if err := ShowSheet(ft, testWords, Options{WaitDone: waitOK(&w)}); err != nil {
			t.Errorf("%q refused: %v", typ, err)
		}
	}
	for _, typ := range []string{"", "dumb", "vt52", "ansi", "xterm-foo", "XTERM", "Xterm", "xterm ", "tmux-direct", "screen.xterm-256color", "cygwin", "unknown"} {
		ft := &fakeTerm{tty: true, typ: typ}
		w := 0
		err := ShowSheet(ft, testWords, Options{WaitDone: waitOK(&w)})
		if !errors.Is(err, ErrUnlistedTerminal) || ft.writes != 0 {
			t.Errorf("%q: err = %v, writes = %d; want ErrUnlistedTerminal and no writes", typ, err, ft.writes)
		}
	}
}

// ------------------------------------------------------------------ ReadBack

func TestG2Term_ReadBackRight(t *testing.T) {
	in := bufio.NewReader(strings.NewReader("bravo\n  DELTA \nfoxtrot\n"))
	var out bytes.Buffer
	if err := ReadBack(in, &out, testWords, []int{1, 3, 5}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"2", "4", "6"} {
		if !strings.Contains(out.String(), n) {
			t.Errorf("no prompt for word number %s in %q", n, out.String())
		}
	}
	for _, w := range testWords {
		if strings.Contains(out.String(), w) {
			t.Errorf("the prompts echo the word %q", w)
		}
	}
	if strings.Contains(out.String(), "1") || strings.Contains(out.String(), "3") || strings.Contains(out.String(), "5") {
		t.Errorf("prompts mention positions that were not asked: %q", out.String())
	}
}

func TestG2Term_ReadBackWrongStopsAtTheFirstMismatch(t *testing.T) {
	in := bufio.NewReader(strings.NewReader("bravo\nwrong\nfoxtrot\n"))
	var out bytes.Buffer
	err := ReadBack(in, &out, testWords, []int{1, 3, 5})
	if !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("err = %v, want ErrReadbackMismatch", err)
	}
	if strings.Count(out.String(), "Word number") != 2 {
		t.Errorf("%d prompts were written, want 2 (no third prompt, no retry): %q", strings.Count(out.String(), "Word number"), out.String())
	}
	rest, _ := in.ReadString(0)
	if rest != "foxtrot\n" {
		t.Errorf("the reader was consumed past the failing answer: %q left", rest)
	}
	for _, w := range testWords {
		if strings.Contains(out.String(), w) || strings.Contains(err.Error(), w) {
			t.Errorf("the word %q leaked into the output or the error", w)
		}
	}
	// the typed wrong answer is not echoed back in the error either
	if strings.Contains(err.Error(), "wrong") {
		t.Errorf("the error repeats the typed answer: %v", err)
	}
}

func TestG2Term_ReadBackFirstAnswerWrong(t *testing.T) {
	in := bufio.NewReader(strings.NewReader("nope\nbravo\n"))
	var out bytes.Buffer
	if err := ReadBack(in, &out, testWords, []int{1, 3}); !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("err = %v, want ErrReadbackMismatch", err)
	}
	if strings.Count(out.String(), "Word number") != 1 {
		t.Errorf("prompts written: %q", out.String())
	}
}

func TestG2Term_ReadBackEdgeCases(t *testing.T) {
	var out bytes.Buffer
	// no positions: nothing to ask
	if err := ReadBack(bufio.NewReader(strings.NewReader("")), &out, testWords, nil); err != nil {
		t.Errorf("no positions: %v", err)
	}
	// input ends before an answer: not a mismatch, and not success
	err := ReadBack(bufio.NewReader(strings.NewReader("bravo\n")), &out, testWords, []int{1, 3})
	if err == nil || errors.Is(err, ErrReadbackMismatch) {
		t.Errorf("end of input after one answer: %v, want an input error that is not a mismatch", err)
	}
	// a final answer without a newline still counts
	if err := ReadBack(bufio.NewReader(strings.NewReader("bravo")), &out, testWords, []int{1}); err != nil {
		t.Errorf("answer without a trailing newline: %v", err)
	}
	// CRLF line ends
	if err := ReadBack(bufio.NewReader(strings.NewReader("bravo\r\n")), &out, testWords, []int{1}); err != nil {
		t.Errorf("CRLF answer: %v", err)
	}
	// positions outside the list are refused before anything is asked
	for _, bad := range [][]int{{-1}, {6}, {0, 99}} {
		var o bytes.Buffer
		if err := ReadBack(bufio.NewReader(strings.NewReader("alpha\nalpha\n")), &o, testWords, bad); err == nil || errors.Is(err, ErrReadbackMismatch) {
			t.Errorf("positions %v: %v, want an out-of-range error", bad, err)
		}
		if o.Len() != 0 {
			t.Errorf("positions %v: prompts were written before the check: %q", bad, o.String())
		}
	}
	// an empty answer is wrong
	if err := ReadBack(bufio.NewReader(strings.NewReader("\n")), &out, testWords, []int{0}); !errors.Is(err, ErrReadbackMismatch) {
		t.Errorf("empty answer: %v, want ErrReadbackMismatch", err)
	}
}

// ------------------------------------------------------------------ the real terminal check

func TestG2Term_DevNullAndFilesAreNotTerminals(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the TCGETS check is Linux only; other systems refuse everything")
	}
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Skipf("no /dev/null: %v", err)
	}
	defer f.Close()
	if StdTerminal(f, "xterm").IsTerminal() {
		t.Error("/dev/null is reported as a terminal")
	}
	g, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if StdTerminal(g, "xterm").IsTerminal() {
		t.Error("a regular file is reported as a terminal")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if StdTerminal(w, "xterm").IsTerminal() {
		t.Error("a pipe is reported as a terminal")
	}
	// and ShowSheet on /dev/null writes nothing and refuses
	n, _ := os.OpenFile("/dev/null", os.O_WRONLY, 0)
	defer n.Close()
	waited := 0
	if err := ShowSheet(StdTerminal(n, "xterm"), testWords, Options{AllowUnlisted: true, WaitDone: waitOK(&waited)}); !errors.Is(err, ErrNotTerminal) || waited != 0 {
		t.Errorf("ShowSheet on /dev/null: %v (waited %d)", err, waited)
	}
}

func TestG2Term_StdTerminalReportsItsTypeAndClosedFilesAreNotTerminals(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	st := StdTerminal(f, "tmux-256color")
	if st.Type() != "tmux-256color" {
		t.Errorf("Type() = %q", st.Type())
	}
	f.Close()
	if st.IsTerminal() {
		t.Error("a closed file is reported as a terminal")
	}
	if StdTerminal(nil, "xterm").IsTerminal() {
		t.Error("a nil file is reported as a terminal")
	}
}
