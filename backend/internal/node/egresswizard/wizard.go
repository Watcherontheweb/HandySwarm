// Package egresswizard is the first-run setup wizard step for OS-level egress
// blocking of model-runner processes. It explains why the block matters and
// gives per-OS instructions. The firewall blocks direct egress from the
// model-runner user or cgroup; that user can still reach the SkeinWorks egress
// proxy on loopback, and lookups the user asked for go through the proxy under
// per-task grants. Nothing else gets out.
//
// The admin runs the firewall commands by hand. The product never escalates
// privilege and never changes a firewall from code.
package egresswizard

import (
	"context"
	"crypto/ed25519"
	"embed"
	"errors"
	"fmt"
	"strings"
	"sync"
)

//go:embed instructions.md
var instructionsFS embed.FS

const instructionsName = "instructions.md"

// State is the egress-blocking state of the wizard step.
type State int

const (
	// NotInPlace is the default: the OS-level block has not been confirmed.
	NotInPlace State = iota
	// InPlace means a live check confirmed the block and the proxy path.
	InPlace
	// SkippedByAdmin means an admin signed an acknowledgement to skip.
	SkippedByAdmin
)

func (s State) String() string {
	switch s {
	case NotInPlace:
		return "not_in_place"
	case InPlace:
		return "in_place"
	case SkippedByAdmin:
		return "skipped_by_admin"
	default:
		return "unknown"
	}
}

// Errors returned by Skip and UndoSkip. Each refusal rule has its own error so
// it can be tested on its own.
var (
	ErrEmptyReason  = errors.New("egresswizard: a skip reason is required")
	ErrUnsigned     = errors.New("egresswizard: the admin acknowledgement is unsigned")
	ErrNotAdmin     = errors.New("egresswizard: the signer is not an admin")
	ErrBadSignature = errors.New("egresswizard: the admin signature does not verify")
)

const (
	skipDomain  = "skein-egress-skip-v1"
	undoDomain  = "skein-egress-undo-skip-v1"
	KindSkip    = "egress.skip"
	KindUndo    = "egress.undo_skip"
	checkDomain = "skein-egress-check-v1"
)

// Journal records admin acknowledgements. The wiring slice points it at the
// audit journal. It is injected so this package never opens a real journal.
type Journal interface {
	Record(kind, signer, reason string) error
}

// AdminKey resolves an admin name to its Ed25519 public key. It is injected so
// this package never reads a real key store.
type AdminKey func(admin string) (ed25519.PublicKey, bool)

// SignedAdmin is an Ed25519-signed admin acknowledgement.
type SignedAdmin struct {
	Admin string
	Sig   []byte
}

// SkipRecord is the journaled acknowledgement.
type SkipRecord struct {
	Admin  string
	Reason string
}

// Wizard holds the egress-blocking state. It is safe for concurrent use.
type Wizard struct {
	adminKey AdminKey
	journal  Journal

	mu    sync.Mutex
	state State
	skip  SkipRecord
}

// New returns a wizard in NotInPlace. Nothing about elapsed time changes the
// state; only a signed skip, an undo, or a confirmed check moves it.
func New(adminKey AdminKey, journal Journal) *Wizard {
	return &Wizard{adminKey: adminKey, journal: journal, state: NotInPlace}
}

// State reports the current state.
func (w *Wizard) State() State {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state
}

// SkipRecord returns the last signed acknowledgement, if any.
func (w *Wizard) SkipRecord() SkipRecord {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.skip
}

// Warning returns a persistent admin warning while NotInPlace, and a
// "skipped by admin" notice while skipped. It returns "" when InPlace. The
// warning does not depend on any clock or elapsed time.
func (w *Wizard) Warning() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch w.state {
	case NotInPlace:
		return "OS-level egress blocking is not in place. Until it is, a process under the model-runner account can open its own connection and send household data out. Run the setup wizard step and confirm the block."
	case SkippedByAdmin:
		return "OS-level egress blocking was skipped by admin. The model-runner account can still open its own connections."
	default:
		return ""
	}
}

// Confirm records a successful live check. A failed or unrun check leaves the
// state NotInPlace. A skip is not overridden by a check.
func (w *Wizard) Confirm(res Result) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if res.State == InPlace && w.state != SkippedByAdmin {
		w.state = InPlace
	}
}

// Skip records an Ed25519-signed admin acknowledgement. The reason is required
// and is journaled with the signer. Non-admin, unsigned, empty-reason and
// bad-signature are all refused.
func (w *Wizard) Skip(signed SignedAdmin, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return ErrEmptyReason
	}
	if len(signed.Sig) == 0 {
		return ErrUnsigned
	}
	if w.adminKey == nil {
		return ErrNotAdmin
	}
	pub, ok := w.adminKey(signed.Admin)
	if !ok {
		return ErrNotAdmin
	}
	if !ed25519.Verify(pub, skipPreimage(signed.Admin, reason), signed.Sig) {
		return ErrBadSignature
	}
	if w.journal != nil {
		if err := w.journal.Record(KindSkip, signed.Admin, reason); err != nil {
			return err
		}
	}
	w.mu.Lock()
	w.state = SkippedByAdmin
	w.skip = SkipRecord{Admin: signed.Admin, Reason: reason}
	w.mu.Unlock()
	return nil
}

// UndoSkip logs an undo of a skip and returns the state to NotInPlace.
func (w *Wizard) UndoSkip(signed SignedAdmin) error {
	if len(signed.Sig) == 0 {
		return ErrUnsigned
	}
	if w.adminKey == nil {
		return ErrNotAdmin
	}
	pub, ok := w.adminKey(signed.Admin)
	if !ok {
		return ErrNotAdmin
	}
	if !ed25519.Verify(pub, undoPreimage(signed.Admin), signed.Sig) {
		return ErrBadSignature
	}
	if w.journal != nil {
		if err := w.journal.Record(KindUndo, signed.Admin, ""); err != nil {
			return err
		}
	}
	w.mu.Lock()
	w.state = NotInPlace
	w.skip = SkipRecord{}
	w.mu.Unlock()
	return nil
}

func skipPreimage(admin, reason string) []byte {
	return []byte(skipDomain + "\x00" + admin + "\x00" + reason)
}

func undoPreimage(admin string) []byte {
	return []byte(undoDomain + "\x00" + admin)
}

// CheckPreimage is the domain used to sign a live-check result. It is exported
// so the wiring slice can sign the same preimage.
func CheckPreimage(state State) []byte {
	return []byte(fmt.Sprintf("%s\x00%d", checkDomain, int(state)))
}

// StepContent is the wizard step content for one OS.
type StepContent struct {
	// OS is the normalized OS the instructions were chosen for, or "" when an
	// unknown OS was asked for and all three were returned.
	OS string
	// Why is the plain-language "why this matters" text.
	Why string
	// Instructions is the matched OS section, or all three when unknown.
	Instructions string
	// AllOS is true when an unknown OS was asked for.
	AllOS bool
}

// Step returns the why text and the instructions for the given OS. Known OS
// names are linux, windows and darwin (macOS). An unknown OS returns all
// three.
func Step(os string) StepContent {
	raw, err := instructionsFS.ReadFile(instructionsName)
	if err != nil {
		return StepContent{Why: "", Instructions: ""}
	}
	why, sections := parseInstructions(string(raw))
	want := normalizeOS(os)
	if want == "" {
		var b strings.Builder
		for _, name := range []string{"Linux", "Windows", "macOS"} {
			if body, ok := sections[name]; ok {
				b.WriteString("## " + name + "\n\n")
				b.WriteString(body)
				b.WriteString("\n")
			}
		}
		return StepContent{OS: "", Why: why, Instructions: b.String(), AllOS: true}
	}
	body, ok := sections[want]
	if !ok {
		return StepContent{OS: want, Why: why, Instructions: ""}
	}
	return StepContent{OS: want, Why: why, Instructions: body}
}

func normalizeOS(os string) string {
	switch strings.ToLower(strings.TrimSpace(os)) {
	case "linux":
		return "Linux"
	case "windows", "win":
		return "Windows"
	case "darwin", "macos", "mac", "osx":
		return "macOS"
	default:
		return ""
	}
}

func parseInstructions(raw string) (string, map[string]string) {
	sections := map[string]string{}
	var why strings.Builder
	current := ""
	var buf strings.Builder
	flush := func() {
		if current != "" {
			sections[current] = strings.TrimSpace(buf.String())
		}
		buf.Reset()
	}
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "## ") {
			flush()
			current = strings.TrimSpace(strings.TrimPrefix(line, "## "))
			continue
		}
		if current == "" {
			why.WriteString(line)
			why.WriteString("\n")
			continue
		}
		buf.WriteString(line)
		buf.WriteString("\n")
	}
	flush()
	return strings.TrimSpace(why.String()), sections
}

// Dialer is a seam: it attempts one outbound connection and returns nil when
// the connection succeeded. Check injects a direct dialer, which must fail,
// and a proxy dialer, which must succeed.
type Dialer func(ctx context.Context) error

// Result is the outcome of a live check.
type Result struct {
	State          State
	DirectBlocked  bool
	ProxyReachable bool
	Detail         string
}

// Check tries a direct outbound connection as the model-runner user through
// the injected dialer and requires it to be blocked, then a request through
// the proxy and requires it to succeed. A failed or unrun check leaves the
// state NotInPlace.
func Check(ctx context.Context, direct, proxy Dialer) Result {
	if direct == nil || proxy == nil {
		return Result{State: NotInPlace, Detail: "no dialer was injected"}
	}
	if err := direct(ctx); err == nil {
		return Result{State: NotInPlace, Detail: "direct outbound is not blocked"}
	}
	res := Result{DirectBlocked: true}
	if err := proxy(ctx); err != nil {
		res.Detail = "the egress proxy is not reachable"
		return res
	}
	res.ProxyReachable = true
	res.State = InPlace
	return res
}

// CheckCommand returns the command text for the admin to run as the
// model-runner user when the node cannot run as that user without privilege.
// The direct probe must fail and the proxy probe must succeed.
func CheckCommand() string {
	return "as <model-user>, run: curl --silent --show-error --connect-timeout 5 http://192.0.2.10/ (must fail) and curl --silent --show-error --connect-timeout 5 http://127.0.0.1:<proxy-port>/ (must succeed)"
}
