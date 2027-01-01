package term

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// g753Terminal is a fake Terminal that records what ShowSheet writes and can fail at a chosen write.
type g753Terminal struct {
	buf    bytes.Buffer
	isTerm bool
	typ    string
	failAt int // 1-based write number at which Write fails; 0 never fails
	err    error
	writes int
}

func (t *g753Terminal) Write(p []byte) (int, error) {
	t.writes++
	if t.failAt > 0 && t.writes == t.failAt {
		return 0, t.err
	}
	return t.buf.Write(p)
}

func (t *g753Terminal) IsTerminal() bool { return t.isTerm }
func (t *g753Terminal) Type() string     { return t.typ }

type g753FailWriter struct{ err error }

func (w g753FailWriter) Write(p []byte) (int, error) { return 0, w.err }

var g753Words = []string{"alpha", "beta", "gamma"}

const (
	g753EnterAlt = "\x1b[?1049h"
	g753Clear    = "\x1b[2J\x1b[H"
	g753LeaveAlt = "\x1b[?1049l"
)

func TestG3Term_ShowSheetRefusesNonTerminal(t *testing.T) {
	ft := &g753Terminal{isTerm: false, typ: "xterm"}
	err := ShowSheet(ft, g753Words, Options{AllowUnlisted: true, WaitDone: func() error {
		t.Error("WaitDone ran even though the output is not a terminal")
		return nil
	}})
	if !errors.Is(err, ErrNotTerminal) {
		t.Fatalf("ShowSheet = %v, want ErrNotTerminal", err)
	}
	if ft.buf.Len() != 0 {
		t.Fatalf("ShowSheet wrote %q, want nothing", ft.buf.String())
	}
}

func TestG3Term_ShowSheetRequiresWaitDone(t *testing.T) {
	ft := &g753Terminal{isTerm: true, typ: "xterm"}
	err := ShowSheet(ft, g753Words, Options{})
	if !errors.Is(err, ErrNoWaitDone) {
		t.Fatalf("ShowSheet = %v, want ErrNoWaitDone", err)
	}
	if ft.buf.Len() != 0 {
		t.Fatalf("ShowSheet wrote %q, want nothing", ft.buf.String())
	}
}

func TestG3Term_ShowSheetRefusesUnlisted(t *testing.T) {
	ft := &g753Terminal{isTerm: true, typ: "not-a-real-term"}
	err := ShowSheet(ft, g753Words, Options{WaitDone: func() error {
		t.Error("WaitDone ran even though the terminal type was refused")
		return nil
	}})
	if !errors.Is(err, ErrUnlistedTerminal) {
		t.Fatalf("ShowSheet = %v, want ErrUnlistedTerminal", err)
	}
	if ft.buf.Len() != 0 {
		t.Fatalf("ShowSheet wrote %q, want nothing", ft.buf.String())
	}
}

func TestG3Term_ShowSheetWarnsOnUnlisted(t *testing.T) {
	ft := &g753Terminal{isTerm: true, typ: "not-a-real-term"}
	err := ShowSheet(ft, g753Words, Options{AllowUnlisted: true, WaitDone: func() error { return nil }})
	if err != nil {
		t.Fatalf("ShowSheet = %v, want nil", err)
	}
	want := WarnUnlisted + "\n" + g753EnterAlt + g753Clear + "1. alpha\n2. beta\n3. gamma\n" + g753Clear + g753LeaveAlt
	got := ft.buf.String()
	if got != want {
		t.Fatalf("ShowSheet wrote %q, want %q", got, want)
	}
}

func TestG3Term_ShowSheetAllowlistedOutput(t *testing.T) {
	ft := &g753Terminal{isTerm: true, typ: "xterm-256color"}
	err := ShowSheet(ft, g753Words, Options{WaitDone: func() error { return nil }})
	if err != nil {
		t.Fatalf("ShowSheet = %v, want nil", err)
	}
	want := g753EnterAlt + g753Clear + "1. alpha\n2. beta\n3. gamma\n" + g753Clear + g753LeaveAlt
	got := ft.buf.String()
	if got != want {
		t.Fatalf("ShowSheet wrote %q, want %q", got, want)
	}
	if strings.Contains(got, WarnUnlisted) {
		t.Fatal("the unlisted warning was printed for an allowlisted type")
	}
}

func TestG3Term_ShowSheetReturnsWaitDoneError(t *testing.T) {
	sentinel := errors.New("g753: wait failed")
	ft := &g753Terminal{isTerm: true, typ: "xterm"}
	err := ShowSheet(ft, g753Words, Options{WaitDone: func() error { return sentinel }})
	if !errors.Is(err, sentinel) {
		t.Fatalf("ShowSheet = %v, want the WaitDone error", err)
	}
	if !strings.HasSuffix(ft.buf.String(), g753Clear+g753LeaveAlt) {
		t.Fatalf("ShowSheet output %q does not end with the clear and leave sequences", ft.buf.String())
	}
}

func TestG3Term_ShowSheetWriteErrors(t *testing.T) {
	injected := errors.New("g753: write failed")
	cases := []struct {
		name   string
		typ    string
		allow  bool
		failAt int
	}{
		{"warn", "not-a-real-term", true, 1},
		{"enter", "xterm", false, 1},
		{"clear", "xterm", false, 2},
		{"word", "xterm", false, 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ft := &g753Terminal{isTerm: true, typ: c.typ, failAt: c.failAt, err: injected}
			err := ShowSheet(ft, g753Words, Options{AllowUnlisted: c.allow, WaitDone: func() error {
				t.Error("WaitDone ran even though a write failed")
				return nil
			}})
			if !errors.Is(err, injected) {
				t.Fatalf("ShowSheet = %v, want the injected write error", err)
			}
		})
	}
}

func TestG3Term_ShowSheetAcceptsEveryAllowlistedType(t *testing.T) {
	types := make([]string, 0, len(Allowlist))
	for k := range Allowlist {
		types = append(types, k)
	}
	sort.Strings(types)
	if len(types) == 0 {
		t.Fatal("Allowlist is empty")
	}
	for _, typ := range types {
		t.Run(typ, func(t *testing.T) {
			ft := &g753Terminal{isTerm: true, typ: typ}
			err := ShowSheet(ft, g753Words, Options{WaitDone: func() error { return nil }})
			if err != nil {
				t.Fatalf("ShowSheet on %q = %v, want nil", typ, err)
			}
			if strings.Contains(ft.buf.String(), WarnUnlisted) {
				t.Fatalf("the unlisted warning was printed for allowlisted type %q", typ)
			}
		})
	}
}

func TestG3Term_StdTerminalWritesToTheFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "out.txt")
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("os.Create = %v", err)
	}
	defer func() { _ = f.Close() }()
	term := StdTerminal(f, "xterm")
	if term.Type() != "xterm" {
		t.Fatalf("Type = %q, want %q", term.Type(), "xterm")
	}
	if term.IsTerminal() {
		t.Fatal("a regular file is not a terminal")
	}
	n, err := term.Write([]byte("hello"))
	if err != nil {
		t.Fatalf("Write = %v, want nil", err)
	}
	if n != 5 {
		t.Fatalf("Write returned %d, want 5", n)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile = %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("file holds %q, want %q", string(got), "hello")
	}
}

func TestG3Term_StdTerminalNilFile(t *testing.T) {
	var f *os.File
	term := StdTerminal(f, "xterm")
	if term.Type() != "xterm" {
		t.Fatalf("Type = %q, want %q", term.Type(), "xterm")
	}
	_, err := term.Write([]byte("hello"))
	if err == nil || err.Error() != "term: no output file" {
		t.Fatalf("Write on a nil file = %v, want \"term: no output file\"", err)
	}
}

func TestG3Term_ReadBackAsksAndAccepts(t *testing.T) {
	var out bytes.Buffer
	in := bufio.NewReader(strings.NewReader("alpha\r\ngamma\n"))
	err := ReadBack(in, &out, g753Words, []int{0, 2})
	if err != nil {
		t.Fatalf("ReadBack = %v, want nil", err)
	}
	got := out.String()
	if got != "Word number 1: Word number 3: " {
		t.Fatalf("ReadBack wrote %q, want %q", got, "Word number 1: Word number 3: ")
	}
	if strings.Contains(got, "alpha") || strings.Contains(got, "gamma") {
		t.Fatal("the prompt leaked a word")
	}
}

func TestG3Term_ReadBackMismatch(t *testing.T) {
	var out bytes.Buffer
	in := bufio.NewReader(strings.NewReader("beta\n"))
	err := ReadBack(in, &out, g753Words, []int{0})
	if !errors.Is(err, ErrReadbackMismatch) {
		t.Fatalf("ReadBack = %v, want ErrReadbackMismatch", err)
	}
	if !strings.Contains(out.String(), "Word number 1: ") {
		t.Fatalf("ReadBack wrote %q, want the first prompt", out.String())
	}
	if strings.Contains(out.String(), "beta") {
		t.Fatal("the mismatch output leaked the wrong answer")
	}
}

func TestG3Term_ReadBackPositionOutside(t *testing.T) {
	cases := []struct {
		pos  int
		want string
	}{
		{3, "term: read-back position 3 is outside the word list"},
		{-1, "term: read-back position -1 is outside the word list"},
	}
	for _, c := range cases {
		t.Run(strings.ReplaceAll(c.want, " ", "_"), func(t *testing.T) {
			var out bytes.Buffer
			in := bufio.NewReader(strings.NewReader(""))
			err := ReadBack(in, &out, g753Words, []int{c.pos})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("ReadBack = %v, want an error containing %q", err, c.want)
			}
			if out.Len() != 0 {
				t.Fatalf("ReadBack wrote %q before checking the position", out.String())
			}
		})
	}
}

func TestG3Term_ReadBackInputEnded(t *testing.T) {
	var out bytes.Buffer
	in := bufio.NewReader(strings.NewReader(""))
	err := ReadBack(in, &out, g753Words, []int{0})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadBack = %v, want an error wrapping io.ErrUnexpectedEOF", err)
	}
	if !strings.Contains(err.Error(), "term: read-back input ended") {
		t.Fatalf("ReadBack = %v, want an error mentioning the ended input", err)
	}
}

func TestG3Term_ReadBackOutputError(t *testing.T) {
	injected := errors.New("g753: output failed")
	in := bufio.NewReader(strings.NewReader("alpha\n"))
	err := ReadBack(in, g753FailWriter{err: injected}, g753Words, []int{0})
	if !errors.Is(err, injected) {
		t.Fatalf("ReadBack = %v, want the injected output error", err)
	}
}

func TestG3Term_ReadBackNoPositions(t *testing.T) {
	var out bytes.Buffer
	in := bufio.NewReader(strings.NewReader(""))
	if err := ReadBack(in, &out, g753Words, nil); err != nil {
		t.Fatalf("ReadBack = %v, want nil", err)
	}
	if out.Len() != 0 {
		t.Fatalf("ReadBack wrote %q, want nothing", out.String())
	}
}
