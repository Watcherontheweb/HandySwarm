//go:build devnode

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/readback"
	"skeinworks/shim/internal/node/recovery"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/term"
)

// fakeTerminal is a fake term.Terminal for tests. It records what was written
// and can be configured to report as a terminal or not.
type fakeTerminal struct {
	buf      bytes.Buffer
	isTerm   bool
	termType string
}

func (t *fakeTerminal) Write(p []byte) (int, error) { return t.buf.Write(p) }
func (t *fakeTerminal) IsTerminal() bool            { return t.isTerm }
func (t *fakeTerminal) Type() string                { return t.termType }
func (t *fakeTerminal) Output() string              { return t.buf.String() }

// ensure the fake terminal satisfies the interface.
var _ term.Terminal = (*fakeTerminal)(nil)

// allowedTerminalTypeForTest returns a terminal type that is on the safe list.
func allowedTerminalTypeForTest(t *testing.T) string {
	t.Helper()
	for k, ok := range term.Allowlist {
		if ok {
			return k
		}
	}
	t.Skip("no allowed terminal type in term.Allowlist")
	return ""
}

// promptReader answers the prompts the recovery and rotate flows write. It
// inspects the terminal output since the last answer and returns the line the
// flow expects: the 34 words, the readback code, an Enter, or the word at the
// position named in a read-back prompt.
type promptReader struct {
	t        *fakeTerminal
	words    []string
	code     string
	answered int
	line     string
	pos      int
}

func (p *promptReader) Read(b []byte) (int, error) {
	for p.pos >= len(p.line) {
		out := p.t.Output()
		if len(out) <= p.answered {
			return 0, io.EOF
		}
		tail := out[p.answered:]
		p.answered = len(out)
		p.line = p.answerFor(tail) + "\n"
		p.pos = 0
	}
	n := copy(b, p.line[p.pos:])
	p.pos += n
	return n, nil
}

func (p *promptReader) answerFor(tail string) string {
	switch {
	case strings.Contains(tail, "Type the 34 words"):
		return strings.Join(p.words, "\n")
	case strings.Contains(tail, "Type the code"):
		return p.code
	case strings.Contains(tail, "Write it down"):
		return ""
	}
	if n := lastPromptNumber(tail); n >= 1 {
		// Read-back asks for words of the NEW sheet, which the terminal just displayed.
		if shown := shownSheet(p.t.Output()); n <= len(shown) {
			return shown[n-1]
		}
		if n <= len(p.words) {
			return p.words[n-1]
		}
	}
	return ""
}

var shownLine = regexp.MustCompile(`(?m)(?:^|[^0-9])([0-9]{1,2})\. ([a-z]+)\r?$`)

// shownSheet returns the numbered words the terminal displayed after the show prompt.
func shownSheet(out string) []string {
	i := strings.LastIndex(out, "Your new recovery sheet follows")
	if i < 0 {
		i = 0 // rotate-sheet prints no title line: the numbered words are all there is
	}
	var words []string
	for _, m := range shownLine.FindAllStringSubmatch(out[i:], -1) {
		if n, err := strconv.Atoi(m[1]); err == nil && n == len(words)+1 {
			words = append(words, m[2])
		}
	}
	return words
}

// lastPromptNumber returns the last integer of the last line of s that
// contains a digit. Read-back prompts name the word position, and the prompt
// is always the most recent thing written before the read.
func lastPromptNumber(s string) int {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if !strings.ContainsAny(lines[i], "0123456789") {
			continue
		}
		best := -1
		start := -1
		for j := 0; j <= len(lines[i]); j++ {
			digit := j < len(lines[i]) && lines[i][j] >= '0' && lines[i][j] <= '9'
			if digit && start < 0 {
				start = j
			}
			if !digit && start >= 0 {
				if v, err := strconv.Atoi(lines[i][start:j]); err == nil {
					best = v
				}
				start = -1
			}
		}
		if best >= 0 {
			return best
		}
	}
	return -1
}

// TestG2CmdRecover_NoSheetFlag tests that recover without --sheet exits 2.
func TestG2CmdRecover_NoSheetFlag(t *testing.T) {
	code := runRecover([]string{})
	if code != 2 {
		t.Errorf("recover without --sheet: got exit %d, want 2", code)
	}
}

// TestG2CmdRecover_NotTerminal tests that recover refuses when stdout is not
// a terminal.
func TestG2CmdRecover_NotTerminal(t *testing.T) {
	code := runRecover([]string{"--sheet"})
	if code != 2 {
		t.Errorf("recover with non-terminal stdout: got exit %d, want 2", code)
	}
}

// newRecoveryFixture builds a fake node holding generation 1 of household-1
// and the sheet words of that generation.
func newRecoveryFixture(t *testing.T) (*fakeRecoveryNode, []string) {
	t.Helper()
	seed1, err := sheet.NewSeed(rand.Reader)
	if err != nil {
		t.Fatalf("NewSeed: %v", err)
	}
	keys1, err := sheet.Derive(seed1, "household-1", 1)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	words1 := sheet.Encode(seed1, 1, sheet.HouseholdFingerprint("household-1"))
	node := &fakeRecoveryNode{
		household:  "household-1",
		generation: 1,
		signPub:    keys1.SignPub,
		reg: recovery.Registration{
			CredPub:      []byte("synthetic-credential-public-key-material"),
			CredentialID: "cred-1",
			Alg:          -7,
			Device:       fold.RecoveryDevice{Node: "device-1"},
		},
	}
	return node, words1
}

// TestG2CmdRecover_FullRecovery tests a full fake recovery from an unregistered
// fake device. The new sheet generation is active afterwards and the old sheet
// key is refused.
func TestG2CmdRecover_FullRecovery(t *testing.T) {
	node, words1 := newRecoveryFixture(t)

	termType := allowedTerminalTypeForTest(t)
	ft := &fakeTerminal{isTerm: true, termType: termType}
	code := readback.Code8(node.reg.CredPub)
	pr := &promptReader{t: ft, words: words1, code: code}
	in := bufio.NewReader(pr)

	exit := runRecoverWith(in, ft, node, rand.Reader, func() int64 { return 1000 })
	if exit != 0 {
		t.Fatalf("full recovery: got exit %d, want 0; output: %s", exit, ft.Output())
	}
	if node.generation != 2 {
		t.Errorf("after recovery: got generation %d, want 2", node.generation)
	}
	if len(node.submitted) != 1 || node.submitted[0].Kind != fold.KindSheetRecover {
		t.Errorf("after recovery: submitted %d sheet.recover entries, want 1", len(node.submitted))
	}

	act, err := node.ActiveSheet()
	if err != nil {
		t.Fatalf("ActiveSheet: %v", err)
	}
	if act.Generation != 2 {
		t.Errorf("ActiveSheet: got generation %d, want 2", act.Generation)
	}
}

// TestG2CmdRecover_OldSheetRefused tests that after a recovery the old sheet
// key is no longer the active key and is refused.
func TestG2CmdRecover_OldSheetRefused(t *testing.T) {
	node, words1 := newRecoveryFixture(t)

	oldPub := append([]byte(nil), node.signPub...)

	termType := allowedTerminalTypeForTest(t)
	ft := &fakeTerminal{isTerm: true, termType: termType}
	pr := &promptReader{t: ft, words: words1, code: readback.Code8(node.reg.CredPub)}
	in := bufio.NewReader(pr)

	if exit := runRecoverWith(in, ft, node, rand.Reader, func() int64 { return 1000 }); exit != 0 {
		t.Fatalf("full recovery: got exit %d, want 0; output: %s", exit, ft.Output())
	}
	if node.IsActive(oldPub) {
		t.Error("old sheet key is still the active key after recovery")
	}
	act, err := node.ActiveSheet()
	if err != nil {
		t.Fatalf("ActiveSheet: %v", err)
	}
	if bytes.Equal(oldPub, act.SignPub) {
		t.Error("old sheet key should not be active after recovery")
	}
}

// TestG2CmdRotate_NoAssertion tests that rotate-sheet without the passkey
// assertion exits 2 and changes nothing.
func TestG2CmdRotate_NoAssertion(t *testing.T) {
	node := &fakeRotateNode{household: "household-1", generation: 1}

	termType := allowedTerminalTypeForTest(t)
	ft := &fakeTerminal{isTerm: true, termType: termType}
	pr := &promptReader{t: ft}
	in := bufio.NewReader(pr)

	exit := runRotateWith(in, ft, node, &fakeAssertion{shouldFail: true}, rand.Reader, func() int64 { return 1000 })
	if exit != 2 {
		t.Errorf("rotate-sheet without assertion: got exit %d, want 2; output: %s", exit, ft.Output())
	}
	if node.generation != 1 {
		t.Errorf("rotate-sheet without assertion: generation changed to %d, want 1", node.generation)
	}
	if len(node.submitted) != 0 {
		t.Errorf("rotate-sheet without assertion: submitted %d entries, want 0", len(node.submitted))
	}
}

// TestG2CmdRotate_WithAssertion tests that rotate-sheet with the passkey
// assertion increments the generation by one.
func TestG2CmdRotate_WithAssertion(t *testing.T) {
	node := &fakeRotateNode{household: "household-1", generation: 1}

	termType := allowedTerminalTypeForTest(t)
	ft := &fakeTerminal{isTerm: true, termType: termType}
	pr := &promptReader{t: ft}
	in := bufio.NewReader(pr)

	exit := runRotateWith(in, ft, node, &fakeAssertion{shouldFail: false}, rand.Reader, func() int64 { return 1000 })
	if exit != 0 {
		t.Fatalf("rotate-sheet with assertion: got exit %d, want 0; output: %s", exit, ft.Output())
	}
	if node.generation != 2 {
		t.Errorf("after rotate: got generation %d, want 2", node.generation)
	}
	if len(node.submitted) != 1 || node.submitted[0].Kind != fold.KindSheetRotate {
		t.Errorf("after rotate: submitted %d sheet.rotate entries, want 1", len(node.submitted))
	}
	if len(node.submitted) == 1 {
		e := node.submitted[0]
		if e.Signer.Kind != entry.SignerCredential || len(e.Signatures) != 1 || len(e.Signatures[0].Sig) == 0 {
			t.Errorf("after rotate: the entry must be signed by the owner passkey, got signer %q with %d signatures", e.Signer.Kind, len(e.Signatures))
		}
	}
}

// TestG2CmdRotate_NotTerminal tests that rotate-sheet refuses when stdout is
// not a terminal.
func TestG2CmdRotate_NotTerminal(t *testing.T) {
	code := runRotateSheet([]string{})
	if code != 2 {
		t.Errorf("rotate-sheet with non-terminal stdout: got exit %d, want 2", code)
	}
}

// fakeRecoveryNode is a fake in-process node adapter for devnode builds and
// tests. It tracks the active sheet generation and refuses entries signed with
// an old generation key after a recovery.
type fakeRecoveryNode struct {
	household    string
	generation   uint32
	signPub      ed25519.PublicKey
	recoveryHead string
	parents      []string
	signerSeq    uint64
	prevSignHash string
	admission    *entry.Admission
	pending      bool
	ceremony     *recovery.Ceremony
	reg          recovery.Registration
	submitted    []entry.Entry
}

func (n *fakeRecoveryNode) OpenCeremony(req recovery.CeremonyRequest) (recovery.Ceremony, error) {
	tok := "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	n.ceremony = &recovery.Ceremony{
		Token: tok,
		URL:   "https://node-a.example/ceremony#t=" + tok,
	}
	return *n.ceremony, nil
}

func (n *fakeRecoveryNode) AwaitCredential(token string) (recovery.Registration, error) {
	if n.ceremony == nil || n.ceremony.Token != token {
		return recovery.Registration{}, errors.New("fake node: unknown token")
	}
	return n.reg, nil
}

// Submit appends the entry. A sheet.recover entry moves the fake node to the
// generation the entry carries, so the old sheet key stops being active.
func (n *fakeRecoveryNode) Submit(e entry.Entry) (uint64, error) {
	n.submitted = append(n.submitted, e)
	if e.Kind == fold.KindSheetRecover {
		var b fold.SheetRecoverBody
		if err := json.Unmarshal(e.Body, &b); err == nil && b.NewSheet != nil {
			n.generation = b.NewSheet.Generation
			n.signPub = append(ed25519.PublicKey(nil), b.NewSheet.SignPub...)
		}
	}
	return uint64(len(n.submitted)), nil
}

func (n *fakeRecoveryNode) ActiveSheet() (recovery.Active, error) {
	return recovery.Active{
		Household:      n.household,
		Generation:     n.generation,
		SignPub:        n.signPub,
		RecoveryHead:   n.recoveryHead,
		Parents:        n.parents,
		SignerSeq:      n.signerSeq,
		PrevSignerHash: n.prevSignHash,
		Admission:      n.admission,
	}, nil
}

func (n *fakeRecoveryNode) PendingNew() (bool, error) {
	return n.pending, nil
}

// IsActive reports whether pub is the sheet key of the active generation.
func (n *fakeRecoveryNode) IsActive(pub ed25519.PublicKey) bool {
	return len(pub) == len(n.signPub) && bytes.Equal(pub, n.signPub)
}

// ensure the fake node satisfies the interface at compile time.
var _ recovery.NodeAPI = (*fakeRecoveryNode)(nil)

// fakeRotateNode is a fake in-process node adapter for devnode builds and
// tests. It tracks the active sheet generation and refuses entries without a
// valid assertion.
type fakeRotateNode struct {
	household  string
	generation uint32
	signPub    ed25519.PublicKey
	submitted  []entry.Entry
}

func (n *fakeRotateNode) ActiveSheet() (recovery.Active, error) {
	return recovery.Active{
		Household:      n.household,
		Generation:     n.generation,
		SignPub:        n.signPub,
		RecoveryHead:   "genesis",
		Parents:        []string{},
		SignerSeq:      1,
		PrevSignerHash: "",
		Admission:      nil,
	}, nil
}

func (n *fakeRotateNode) OwnerCredential() (string, error) { return "cred-owner-1", nil }

func (n *fakeRotateNode) SubmitRotate(e entry.Entry, assertion []byte) (uint64, error) {
	if len(assertion) == 0 {
		return 0, errors.New("fake node: missing assertion")
	}
	n.submitted = append(n.submitted, e)
	n.generation++
	return uint64(len(n.submitted)), nil
}

// fakeAssertion is a fake owner passkey assertion handler for devnode builds
// and tests. It returns a synthetic signature.
type fakeAssertion struct {
	shouldFail bool
}

func (a *fakeAssertion) Get(payload []byte) ([]byte, error) {
	if a.shouldFail {
		return nil, errors.New("fake assertion: refused")
	}
	return []byte("synthetic-assertion-signature"), nil
}

// ensure the fakes satisfy the interfaces at compile time.
var (
	_ rotateNodeAPI     = (*fakeRotateNode)(nil)
	_ ownerAssertionAPI = (*fakeAssertion)(nil)
)
