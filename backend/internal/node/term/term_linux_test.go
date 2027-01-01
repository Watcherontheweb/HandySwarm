package term

import (
	"os"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// openPTY opens a pseudo-terminal pair; the test skips where there is no /dev/ptmx.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no /dev/ptmx: %v", err)
	}
	var unlock int32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), 0x40045431, uintptr(unsafe.Pointer(&unlock))); e != 0 { // TIOCSPTLCK
		m.Close()
		t.Skipf("cannot unlock the pty: %v", e)
	}
	var n uint32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), 0x80045430, uintptr(unsafe.Pointer(&n))); e != 0 { // TIOCGPTN
		m.Close()
		t.Skipf("cannot name the pty: %v", e)
	}
	s, err := os.OpenFile("/dev/pts/"+itoa(int(n)), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		t.Skipf("cannot open the pty slave: %v", err)
	}
	return m, s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// A real pseudo-terminal passes the TCGETS check, and the whole sequence reaches it.
func TestG2Term_APseudoTerminalIsATerminal(t *testing.T) {
	m, s := openPTY(t)
	defer m.Close()
	defer s.Close()
	term := StdTerminal(s, "xterm-256color")
	if !term.IsTerminal() {
		t.Fatal("a pseudo-terminal is not reported as a terminal")
	}
	waited := 0
	if err := ShowSheet(term, []string{"alpha", "bravo"}, Options{WaitDone: func() error { waited++; return nil }}); err != nil {
		t.Fatal(err)
	}
	if waited != 1 {
		t.Errorf("WaitDone called %d times", waited)
	}
	// The tty layer hands the bytes to the master side asynchronously, so one read can come back short. Read until
	// the word has arrived (every byte was already written, so the loop ends; a broken pty ends it with an error).
	var got string
	buf := make([]byte, 4096)
	for !strings.Contains(got, "alpha") {
		n, err := m.Read(buf)
		got += string(buf[:n])
		if err != nil {
			break
		}
	}
	if !strings.Contains(got, "\x1b[?1049h") || !strings.Contains(got, "alpha") {
		t.Errorf("the master side read %q", got)
	}
}
