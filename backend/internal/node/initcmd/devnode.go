//go:build devnode

package initcmd

import (
	"crypto/rand"
	"fmt"
	"os"
	"sync"

	"skeinworks/shim/internal/node/initflow"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/sheet"
)

// embeddedFake is the fake embedded tailnet node used in devnode builds. It
// simulates a node that joins the tailnet and returns a synthetic id.
type embeddedFake struct {
	mu       sync.Mutex
	identity []byte
	joined   bool
}

// Identity returns the node id if the fake node has already joined.
func (e *embeddedFake) Identity() ([]byte, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.joined && len(e.identity) > 0 {
		return append([]byte(nil), e.identity...), true
	}
	return nil, false
}

// Up simulates joining the tailnet. It calls promptAuthKey to obtain an auth
// key (which is never stored or logged), then returns a synthetic 32-byte
// node id derived from crypto/rand.
func (e *embeddedFake) Up(promptAuthKey func() (string, error)) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.joined {
		return append([]byte(nil), e.identity...), nil
	}

	// Ask for the auth key. The key is used only to simulate the join; it is
	// never written to disk, logged or included in any output.
	_, err := promptAuthKey()
	if err != nil {
		return nil, fmt.Errorf("embedded fake: auth key: %w", err)
	}

	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("embedded fake: node id: %w", err)
	}
	e.identity = id
	e.joined = true
	return append([]byte(nil), id...), nil
}

// fakePasskey is a fake passkey adapter for devnode builds. It returns a
// synthetic 33-byte compressed public key without starting any HTTP server.
type fakePasskey struct {
	credPub []byte
}

func (p *fakePasskey) Register() ([]byte, error) {
	if len(p.credPub) == 0 {
		p.credPub = make([]byte, 33)
		p.credPub[0] = 0x02 // compressed secp256r1 public key prefix
		for i := 1; i < 33; i++ {
			p.credPub[i] = byte(i)
		}
	}
	return append([]byte(nil), p.credPub...), nil
}

// fakeGenesis is a fake genesis adapter for devnode builds. It records the
// calls and returns a synthetic hash.
type fakeGenesis struct {
	buildHash   []byte
	passkeyDone bool
	sheetDone   bool
	committed   bool
}

func (g *fakeGenesis) Build(credPub []byte, seed *sheet.Seed, household string) ([]byte, error) {
	h := make([]byte, 32)
	for i := range h {
		h[i] = byte(len(credPub) + len(household) + i)
	}
	g.buildHash = h
	return h, nil
}

func (g *fakeGenesis) SignPasskey(hash []byte) error {
	g.passkeyDone = true
	return nil
}

func (g *fakeGenesis) SignSheet(hash []byte) error {
	g.sheetDone = true
	return nil
}

func (g *fakeGenesis) Commit() error {
	g.committed = true
	return nil
}

// fakeConfirm is a fake confirm adapter for devnode builds.
type fakeConfirm struct {
	stored bool
}

func (c *fakeConfirm) SheetStored(text string) bool {
	return c.stored
}

// fakeTerminalDisplay is a fake display adapter for devnode builds. It records
// what was shown and returns success for read-back when readBackOK is set.
type fakeTerminalDisplay struct {
	shownWords [][]string
	readBackOK bool
}

func (d *fakeTerminalDisplay) Show(words []string) error {
	d.shownWords = append(d.shownWords, append([]string(nil), words...))
	return nil
}

func (d *fakeTerminalDisplay) ReadBack(words []string, positions []int) error {
	if !d.readBackOK {
		return fmt.Errorf("fake display: read-back refused")
	}
	return nil
}

// DevnodeAdapters returns the fake adapters of a devnode build.
func DevnodeAdapters() Adapters {
	return Adapters{Embedded: &embeddedFake{}, Passkey: &fakePasskey{}, Genesis: &fakeGenesis{}, Confirm: &fakeConfirm{stored: true}}
}

// devnodeInitDeps builds the initflow.Deps for a devnode build with all fake
// adapters wired in.
func devnodeInitDeps(stateDir string) (initflow.Deps, *embeddedFake, *fakePasskey, *fakeGenesis, *fakeConfirm, *fakeTerminalDisplay) {
	st, err := keystore.Open(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "skein-node init: %v\n", err)
		os.Exit(1)
	}

	emb := &embeddedFake{}
	pk := &fakePasskey{}
	gen := &fakeGenesis{}
	conf := &fakeConfirm{stored: true}
	disp := &fakeTerminalDisplay{readBackOK: true}

	deps := initflow.Deps{
		State:           st,
		Embedded:        emb,
		PromptAuthKey:   func() (string, error) { return "synthetic-auth-key-never-logged", nil },
		Display:         disp,
		Passkey:         pk,
		Genesis:         gen,
		Confirm:         conf,
		HouseholdRandom: rand.Reader,
		Random:          rand.Reader,
		Positions:       rand.Reader,
		Fault:           nil,
	}
	return deps, emb, pk, gen, conf, disp
}
