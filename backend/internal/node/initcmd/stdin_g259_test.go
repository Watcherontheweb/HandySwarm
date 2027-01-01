package initcmd

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSharedBufferPromptAuthKeyThenReadBack verifies that PromptAuthKey and
// TerminalDisplay.ReadBack share a single *bufio.Reader so that piped input
// (paste, script) is consumed correctly: the auth key line is read first, then
// the read-back lines follow without EOF.
func TestSharedBufferPromptAuthKeyThenReadBack(t *testing.T) {
	// Input: auth key, then two read-back words (positions 1 and 4 of 5 words).
	input := "key\nw2\nw5\n"
	shared := bufio.NewReader(strings.NewReader(input))
	var out strings.Builder

	// PromptAuthKey reads through the shared reader.
	prompt := PromptAuthKey(shared, &out)
	key, err := prompt()
	if err != nil {
		t.Fatalf("PromptAuthKey: %v", err)
	}
	if key != "key" {
		t.Fatalf("PromptAuthKey: got %q, want %q", key, "key")
	}

	// TerminalDisplay.ReadBack reads through the same shared reader.
	// bufio.NewReader of a *bufio.Reader returns the same reader.
	display := &TerminalDisplay{Stdin: shared, Stdout: &out, AllowUnlisted: true}
	words := []string{"w1", "w2", "w3", "w4", "w5"}
	err = display.ReadBack(words, []int{1, 4})
	if err != nil {
		t.Fatalf("ReadBack: %v", err)
	}
}

// TestPlainReaderFailsButBufferedPasses documents the bug: two independent
// bufio.Readers over the same strings.Reader each read ahead, so the second
// reader sees EOF. Wrapping the input once with bufio.NewReader fixes it.
func TestPlainReaderFailsButBufferedPasses(t *testing.T) {
	input := "key\nw2\nw5\n"
	words := []string{"w1", "w2", "w3", "w4", "w5"}

	// --- Without shared buffer: each call site creates its own bufio.Reader ---
	// PromptAuthKey creates bufio.NewReader(plainReader) which reads ahead.
	plainReader := strings.NewReader(input)
	var out1 strings.Builder
	prompt := PromptAuthKey(plainReader, &out1)
	key, err := prompt()
	if err != nil {
		t.Fatalf("unbuffered PromptAuthKey: %v", err)
	}
	if key != "key" {
		t.Fatalf("unbuffered PromptAuthKey: got %q, want %q", key, "key")
	}
	// TerminalDisplay.ReadBack creates its own bufio.NewReader(plainReader).
	// The first bufio.Reader already consumed the entire buffer, so this one
	// sees EOF and ReadBack fails.
	display := &TerminalDisplay{Stdin: plainReader, Stdout: &out1, AllowUnlisted: true}
	err = display.ReadBack(words, []int{1, 4})
	if err == nil {
		t.Fatal("expected ReadBack to fail with unshared readers, but it succeeded")
	}

	// --- With shared buffer: wrapping once makes both succeed ---
	shared := bufio.NewReader(strings.NewReader(input))
	var out2 strings.Builder
	prompt2 := PromptAuthKey(shared, &out2)
	key2, err := prompt2()
	if err != nil {
		t.Fatalf("buffered PromptAuthKey: %v", err)
	}
	if key2 != "key" {
		t.Fatalf("buffered PromptAuthKey: got %q, want %q", key2, "key")
	}
	display2 := &TerminalDisplay{Stdin: shared, Stdout: &out2, AllowUnlisted: true}
	err = display2.ReadBack(words, []int{1, 4})
	if err != nil {
		t.Fatalf("buffered ReadBack: %v", err)
	}
}

// TestTerminalConfirmOverSharedReader verifies that TerminalConfirm reads
// through the same *bufio.Reader after a read-back has consumed earlier lines.
func TestTerminalConfirmOverSharedReader(t *testing.T) {
	// Input: auth key, two read-back words, then "stored".
	input := "key\nw2\nw5\nstored\n"
	shared := bufio.NewReader(strings.NewReader(input))
	var out strings.Builder

	// PromptAuthKey reads the auth key.
	prompt := PromptAuthKey(shared, &out)
	key, err := prompt()
	if err != nil {
		t.Fatalf("PromptAuthKey: %v", err)
	}
	if key != "key" {
		t.Fatalf("PromptAuthKey: got %q, want %q", key, "key")
	}

	// TerminalDisplay.ReadBack reads the two read-back words.
	display := &TerminalDisplay{Stdin: shared, Stdout: &out, AllowUnlisted: true}
	words := []string{"w1", "w2", "w3", "w4", "w5"}
	err = display.ReadBack(words, []int{1, 4})
	if err != nil {
		t.Fatalf("ReadBack: %v", err)
	}

	// TerminalConfirm reads "stored" from the same shared reader.
	confirm := &TerminalConfirm{In: shared, Out: &out}
	if !confirm.SheetStored("Is the sheet stored?") {
		t.Fatal("TerminalConfirm: expected true, got false")
	}
}

// G2-59: a whole init whose terminal answers all arrive at once (the auth key and the "stored" confirmation in one
// read): the auth key prompt must not swallow the confirmation.
func TestG2Init59_RunSharesOneReaderAcrossPrompts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	host := fmt.Sprintf("localhost:%d", port)
	origin := "http://" + host
	drv := &g53Driver{ln: ln}
	a := &g53Auth{priv: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x59}, 32)), id: bytes.Repeat([]byte{0x95}, 16), origin: origin, rpID: "localhost"}
	var out, errOut bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- Run([]string{"-state", dir, "-signing-host", host}, Env{
			Stdin: strings.NewReader("synthetic-key\nstored\n"), Stdout: &out, Stderr: &errOut,
			Display: &g53Display{},
			Build: func(o Options, in io.Reader) Adapters {
				o.Scheme = "http"
				return Production(o, drv, in)
			},
		})
	}()
	g53Browser(t, "http://"+ln.Addr().String(), host, origin, a, 2)
	if rc := <-done; rc != 0 {
		t.Fatalf("init rc %d: %s / %s", rc, out.String(), errOut.String())
	}
	if drv.key != "synthetic-key" {
		t.Fatal("the auth key did not reach the driver")
	}
}
