// Package initcmd is "skein-node init" (plan 3.9, G2-33) as an importable package: flag parsing, the adapters handed
// to initflow, the exit codes and the output. cmd/skein-node keeps only a thin entry point, so the exit-list tests
// (internal/node/exittest) drive this same code with their own adapters.
package initcmd

import (
	"bufio"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"skeinworks/shim/internal/node/initflow"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/sheet"
)

// ErrEmbeddedNotBuilt is the refusal of the default (non-devnode) embedded adapter. The real embedded tailnet node
// (tsnet) is not built into this binary, so init refuses with this error and exits 2.
var ErrEmbeddedNotBuilt = errors.New("the embedded tailnet node is not built into this binary")

// Adapters are the init steps that touch the outside world. Default returns the ones of a binary without an embedded
// node; devnode builds have fakes (DevnodeAdapters).
type Adapters struct {
	Embedded initflow.Embedded
	Passkey  initflow.Passkey
	Genesis  initflow.Genesis
	Confirm  initflow.Confirm
}

// Default returns the default-build adapters: the embedded node refuses at step 1, and the others are never reached.
func Default() Adapters {
	return Adapters{Embedded: EmbeddedNone{}, Passkey: unavailablePasskey{}, Genesis: unavailableGenesis{}, Confirm: unavailableConfirm{}}
}

// Env is everything Run takes from its process. Nil readers default to crypto/rand; a nil Display is the terminal
// display over Stdin and Stdout; a nil PromptAuthKey reads the key from Stdin.
type Env struct {
	Stdin           io.Reader
	Stdout, Stderr  io.Writer
	Adapters        Adapters
	Display         initflow.Display
	PromptAuthKey   func() (string, error)
	Random          io.Reader
	HouseholdRandom io.Reader
	Positions       io.Reader
	Fault           func(initflow.Point) error // crash points, for tests; nil in production
	// Build makes the adapters from the parsed flags when Adapters is empty (the production init, G2-53).
	Build func(o Options, in io.Reader) Adapters
}

// FirstDeviceEnroller is a Genesis adapter that enrolls the first device after the genesis is committed (G2-53).
type FirstDeviceEnroller interface {
	FirstDevice() error
}

// EmbeddedNone is the default embedded adapter. It always refuses.
type EmbeddedNone struct{}

// Identity reports no joined node.
func (EmbeddedNone) Identity() ([]byte, bool) { return nil, false }

// Up refuses: the embedded node is not built in.
func (EmbeddedNone) Up(promptAuthKey func() (string, error)) ([]byte, error) {
	return nil, ErrEmbeddedNotBuilt
}

// TerminalDisplay is the real terminal Display adapter. It shows the sheet words on the terminal (the only place
// words may appear) and runs the read-back check. It never stores the words.
type TerminalDisplay struct {
	Stdin         io.Reader
	Stdout        io.Writer
	AllowUnlisted bool
}

// Show prints the words.
func (d *TerminalDisplay) Show(words []string) error {
	if !d.AllowUnlisted {
		// A terminal that is not in the known list is refused unless the
		// operator passed -allow-unlisted-terminal.
		return errors.New("skein-node init: terminal is not in the known list; pass -allow-unlisted-terminal to continue")
	}
	for _, w := range words {
		fmt.Fprintln(d.Stdout, w)
	}
	return nil
}

// ReadBack asks for the words at positions.
func (d *TerminalDisplay) ReadBack(words []string, positions []int) error {
	r := bufio.NewReader(d.Stdin)
	for _, p := range positions {
		if p < 0 || p >= len(words) {
			return errors.New("skein-node init: read-back position out of range")
		}
		fmt.Fprintf(d.Stdout, "type word %d: ", p+1)
		line, err := r.ReadString('\n')
		if err != nil && line == "" {
			return errors.New("skein-node init: read-back failed")
		}
		got := trimNewline(line)
		if got != words[p] {
			return errors.New("skein-node init: read-back did not match")
		}
	}
	return nil
}

func trimNewline(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

// PromptAuthKey returns the prompt that reads an auth key from in. The key is used only to join the embedded node;
// it is never stored, logged or included in any output. Only its use is reported (on errOut).
func PromptAuthKey(in io.Reader, errOut io.Writer) func() (string, error) {
	return func() (string, error) {
		fmt.Fprint(errOut, "auth key: ")
		r := bufio.NewReader(in)
		line, err := r.ReadString('\n')
		if err != nil && line == "" {
			return "", errors.New("skein-node init: could not read auth key")
		}
		key := trimNewline(line)
		if key == "" {
			return "", errors.New("skein-node init: empty auth key")
		}
		fmt.Fprintln(errOut, "auth key accepted (not stored)")
		return key, nil
	}
}

func orRand(r io.Reader) io.Reader {
	if r == nil {
		return rand.Reader
	}
	return r
}

// Run parses the init flags and runs init. It returns the process exit code: 0 for success, 2 for a refusal (not a
// terminal, wrong read-back, unconfirmed sheet, embedded node not built), 1 for any other error.
func Run(args []string, env Env) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)

	var (
		stateDir          string
		allowUnlistedTerm bool
		signingHost       string
		hostname          string
	)
	fs.StringVar(&stateDir, "state", "", "state directory (required)")
	fs.BoolVar(&allowUnlistedTerm, "allow-unlisted-terminal", false, "allow a terminal that is not in the known list")
	fs.StringVar(&signingHost, "signing-host", "", "signing hostname for the passkey ceremony")
	fs.StringVar(&hostname, "hostname", "", "generic tailnet name to join as (optional)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if stateDir == "" {
		fmt.Fprintln(env.Stderr, "skein-node init: -state is required")
		return 2
	}
	// G2-59: wrap stdin once so every reader (PromptAuthKey, TerminalDisplay.ReadBack,
	// TerminalConfirm) shares a single bufio.Reader. Without this, each call site
	// creates its own bufio.Reader which may read ahead and swallow the next
	// answer, causing later prompts to see EOF when input arrives faster than
	// one line per prompt (paste, pipe, script).
	if env.Stdin != nil {
		if _, ok := env.Stdin.(*bufio.Reader); !ok {
			env.Stdin = bufio.NewReader(env.Stdin)
		}
	}

	if env.Adapters.Embedded == nil && env.Build != nil {
		if signingHost == "" {
			fmt.Fprintln(env.Stderr, "skein-node init: -signing-host is required")
			return 2
		}
		env.Adapters = env.Build(Options{StateDir: stateDir, SigningHost: signingHost, Hostname: hostname, Out: env.Stdout}, env.Stdin)
	}
	if c, ok := env.Adapters.Passkey.(interface{ Close() }); ok {
		defer c.Close()
	}

	st, err := keystore.Open(stateDir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "skein-node init: %v\n", err)
		return 1
	}

	display := env.Display
	if display == nil {
		display = &TerminalDisplay{Stdin: env.Stdin, Stdout: env.Stdout, AllowUnlisted: allowUnlistedTerm}
	}
	prompt := env.PromptAuthKey
	if prompt == nil {
		prompt = PromptAuthKey(env.Stdin, env.Stderr)
	}
	deps := initflow.Deps{
		State:           st,
		Embedded:        env.Adapters.Embedded,
		PromptAuthKey:   prompt,
		Display:         display,
		Passkey:         env.Adapters.Passkey,
		Genesis:         env.Adapters.Genesis,
		Confirm:         env.Adapters.Confirm,
		HouseholdRandom: orRand(env.HouseholdRandom),
		Random:          orRand(env.Random),
		Positions:       orRand(env.Positions),
		Fault:           env.Fault,
	}

	res, err := initflow.Run(deps)
	if errors.Is(err, initflow.ErrCommitUncertain) {
		if cc, ok := env.Adapters.Genesis.(CommitChecker); ok {
			if rerr := resolveCommit(stateDir, cc); rerr != nil {
				fmt.Fprintf(env.Stderr, "skein-node init: %v\n", rerr)
				return 1
			}
			res, err = initflow.Run(deps)
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, initflow.ErrNotConfirmed),
			errors.Is(err, ErrEmbeddedNotBuilt),
			errors.Is(err, initflow.ErrCommitUncertain):
			fmt.Fprintln(env.Stderr, "skein-node init:", err)
			return 2
		}
		fmt.Fprintf(env.Stderr, "skein-node init: %v\n", err)
		return 1
	}

	if res.Notice != "" {
		fmt.Fprintln(env.Stdout, res.Notice)
	}
	if res.AlreadyInitialised {
		fmt.Fprintln(env.Stdout, "already initialised")
		return 0
	}
	if res.NotConfirmed {
		fmt.Fprintln(env.Stderr, "skein-node init: sheet not confirmed stored")
		return 2
	}
	if fd, ok := env.Adapters.Genesis.(FirstDeviceEnroller); ok {
		if err := fd.FirstDevice(); err != nil {
			fmt.Fprintf(env.Stderr, "skein-node init: the household is set up, but the first device was not enrolled: %v\n", err)
			return 1
		}
		fmt.Fprintln(env.Stdout, "first device enrolled")
	}
	fmt.Fprintln(env.Stdout, "init complete")
	return 0
}

// unavailablePasskey, unavailableGenesis and unavailableConfirm are the default-build adapters. They are never
// reached because the default embedded adapter refuses at step 1, but they satisfy the initflow dependency check so
// the default build exits 2 with the embedded-node message rather than a missing-dependency error.
type unavailablePasskey struct{}

func (unavailablePasskey) Register() ([]byte, error) {
	return nil, ErrEmbeddedNotBuilt
}

type unavailableGenesis struct{}

func (unavailableGenesis) Build(credPub []byte, seed *sheet.Seed, household string) ([]byte, error) {
	return nil, ErrEmbeddedNotBuilt
}
func (unavailableGenesis) SignPasskey(hash []byte) error { return ErrEmbeddedNotBuilt }
func (unavailableGenesis) SignSheet(hash []byte) error   { return ErrEmbeddedNotBuilt }
func (unavailableGenesis) Commit() error                 { return ErrEmbeddedNotBuilt }

type unavailableConfirm struct{}

func (unavailableConfirm) SheetStored(text string) bool { return false }

// The initflow marker names this package reads and writes when it resolves an uncertain commit (internal/node/initflow
// markers.go keeps them unexported).
const (
	initDir          = "init"
	markerCommitting = "genesis.committing"
	markerCommitted  = "genesis.committed"
)

// resolveCommit settles an uncertain genesis commit by asking the log (G2-13 ambiguity 2). The genesis in the log:
// genesis.committed is recorded with its hash. Not in the log: genesis.committing is removed so initflow starts
// again. A marker that is not a 64 character lower case hex hash is left alone and refused.
func resolveCommit(stateDir string, cc CommitChecker) error {
	dir := filepath.Join(stateDir, initDir)
	ks, err := keystore.Open(dir)
	if err != nil {
		return err
	}
	b, err := ks.ReadFile(markerCommitting)
	if err != nil {
		return err
	}
	hash := string(b)
	if !lowerHex(hash, 64) {
		return errors.New("the genesis.committing marker does not hold an entry hash; check the state directory")
	}
	ok, err := cc.Committed(hash)
	if err != nil {
		return fmt.Errorf("could not check the authority log: %w", err)
	}
	if ok {
		return ks.AtomicWrite(markerCommitted, b, 0o600)
	}
	if err := os.Remove(filepath.Join(dir, markerCommitting)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
