// Package initflow is the crash-safe, idempotent "skein init" of plan 3.9 as a state machine over injected steps:
// the embedded node, the sheet display, the passkey, the genesis entry and the owner's confirmation. It touches no
// network and no terminal; every effect goes through an interface. State lives in small marker files (markers.go),
// each synced before the step it announces acts. The sheet seed lives only in memory and is zeroed right after step
// 6 or on any error exit; it, its words and its QR payload are never written to a file, a marker or an error.
package initflow

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/readback"
	"skeinworks/shim/internal/node/sheet"
)

// Embedded is the embedded tailnet node. Identity returns the id of a node that has already joined, Up joins (asking
// for an auth key through promptAuthKey only if it has to) and returns the id. The real adapter is not part of this
// slice.
type Embedded interface {
	Identity() ([]byte, bool)
	Up(promptAuthKey func() (string, error)) ([]byte, error)
}

// Display shows the sheet words on the terminal and runs the read-back check.
type Display interface {
	Show(words []string) error
	ReadBack(words []string, positions []int) error
}

// Passkey registers the owner's passkey (signing hostname, webauthn.create) and returns its public key.
type Passkey interface {
	Register() (credPub []byte, err error)
}

// Genesis builds, signs and commits the genesis entry.
type Genesis interface {
	Build(credPub []byte, seed *sheet.Seed, household string) (hash []byte, err error)
	SignPasskey(hash []byte) error
	SignSheet(hash []byte) error
	Commit() error
}

// Confirm asks the owner to confirm that the sheet is stored.
type Confirm interface {
	SheetStored(text string) bool
}

// ConfirmText is shown by Confirm.SheetStored, word for word.
const ConfirmText = "This sheet is the master key to your account, like a cryptocurrency private key. Whoever holds it owns everything here, instantly, and nothing can undo that. Store it somewhere serious, like a safe or a fire box, sealed in a tamper-evident envelope, where no child can reach it. If you lose every passkey and this sheet, there is no way back: you will have to start over with a new install."

// VoidNotice is Result.Notice when a sheet was shown by an earlier, unfinished run.
const VoidNotice = "A sheet was shown by an earlier attempt that did not finish. That sheet is void: it does not belong to any account and must be destroyed. A new sheet will be shown now."

// Errors of Run. Compare with errors.Is.
var (
	// ErrNotConfirmed: the genesis is committed but the owner did not confirm that the sheet is stored.
	ErrNotConfirmed = errors.New("initflow: the genesis is committed but the sheet was not confirmed stored")
	// ErrCommitUncertain: an earlier run began the genesis commit and did not record that it finished. The commit may
	// have happened, so the shown sheet may be the real one: nothing is voided and nothing is redone. Check the log
	// before retrying.
	ErrCommitUncertain = errors.New("initflow: an earlier run began the genesis commit and did not record the result; the sheet shown by that run may be the real one, so do not destroy it; check the log before retrying")
	// ErrBadDeps: a dependency of Run is missing.
	ErrBadDeps = errors.New("initflow: missing dependency")
)

// Point names a place in Run where the fault hook of Deps is called.
type Point string

// The fault points, in the order a clean run reaches them.
const (
	PointBeforeStep1    Point = "before-step-1"
	PointAfterNodeKey   Point = "after-node-key"
	PointAfterUp        Point = "after-up"
	PointAfterStep1     Point = "after-step-1"
	PointBeforeStep2    Point = "before-step-2"
	PointAfterStep2     Point = "after-step-2"
	PointAfterHousehold Point = "after-household"
	PointBeforeStep3    Point = "before-step-3"
	PointAfterMarker3   Point = "after-marker-3"
	PointAfterStep3     Point = "after-step-3"
	PointBeforeStep4    Point = "before-step-4"
	PointAfterStep4     Point = "after-step-4"
	PointBeforeStep5a   Point = "before-step-5a"
	PointAfterStep5a    Point = "after-step-5a"
	PointBeforeStep5b   Point = "before-step-5b"
	PointAfterStep5b    Point = "after-step-5b"
	PointBeforeStep5c   Point = "before-step-5c"
	PointBetween5c      Point = "between-5c"
	PointAfterStep5c    Point = "after-step-5c"
	PointBeforeStep6    Point = "before-step-6"
	PointAfterMarker6   Point = "after-marker-6"
	PointAfterCommit    Point = "after-commit"
	PointAfterStep6     Point = "after-step-6"
)

// Points lists every fault point in order.
var Points = []Point{
	PointBeforeStep1, PointAfterNodeKey, PointAfterUp, PointAfterStep1,
	PointBeforeStep2, PointAfterStep2, PointAfterHousehold,
	PointBeforeStep3, PointAfterMarker3, PointAfterStep3,
	PointBeforeStep4, PointAfterStep4,
	PointBeforeStep5a, PointAfterStep5a, PointBeforeStep5b, PointAfterStep5b, PointBeforeStep5c, PointBetween5c, PointAfterStep5c,
	PointBeforeStep6, PointAfterMarker6, PointAfterCommit, PointAfterStep6,
}

// Deps is everything Run needs. Fault is for tests: it is called at every Point and a non-nil error ends Run there,
// as a crash would. It is nil in production.
type Deps struct {
	State           *keystore.Store        // the node's state directory; markers go in its init/ subdirectory
	Embedded        Embedded               //
	PromptAuthKey   func() (string, error) // handed to Embedded.Up; called only if Up needs an auth key
	Display         Display                //
	Passkey         Passkey                //
	Genesis         Genesis                //
	Confirm         Confirm                //
	HouseholdRandom io.Reader
	Random          io.Reader         // source of the sheet seed (crypto/rand.Reader in production)
	Positions       io.Reader         // source of the read-back positions
	Fault           func(Point) error //
}

// Result reports how Run ended. It is filled in on error returns too.
type Result struct {
	// AlreadyInitialised: genesis.committed existed, so nothing was done.
	AlreadyInitialised bool
	// Notice is set when an earlier, unfinished run had shown a sheet: that sheet is void and must be destroyed.
	Notice string
	// NotConfirmed: step 6 ran but the owner did not confirm that the sheet is stored.
	NotConfirmed bool
	// GenesisHash is the hash of the committed genesis entry (public).
	GenesisHash []byte
}

const readbackPositions = 3

func (d Deps) check() error {
	switch {
	case d.State == nil, d.Embedded == nil, d.PromptAuthKey == nil, d.Display == nil, d.Passkey == nil,
		d.Genesis == nil, d.Confirm == nil, d.Random == nil, d.Positions == nil, d.HouseholdRandom == nil:
		return ErrBadDeps
	}
	return nil
}

func (d Deps) at(p Point) error {
	if d.Fault == nil {
		return nil
	}
	if err := d.Fault(p); err != nil {
		return fmt.Errorf("initflow: stopped at %s: %w", p, err)
	}
	return nil
}

func step(n string, err error) error { return fmt.Errorf("initflow: step %s: %w", n, err) }

// Run performs the init, or finishes or refuses an earlier attempt:
//
//   - genesis.committed exists: already initialised, nothing is done.
//   - genesis.committing exists without genesis.committed: ErrCommitUncertain, nothing is done.
//   - otherwise, if sheet.shown exists, any sheet shown earlier is void (Result.Notice), pending.cred is deleted, and
//     Run starts again at step 2, keeping the node key and embedded.id.
//
// Steps: 1 node key and embedded node; 2 new seed; 3 marker sheet.shown, then show the words; 4 read back three
// positions (a mismatch ends Run); 5a register the passkey, 5b build the genesis, 5c sign with the passkey and then
// the sheet; 6 marker genesis.committing, Commit, marker genesis.committed, seed zeroed. Run returns success only
// after Confirm.SheetStored(ConfirmText) is true.
func Run(d Deps) (res Result, err error) {
	if err = d.check(); err != nil {
		return Result{}, err
	}
	m, err := openMarkers(d.State)
	if err != nil {
		return Result{}, err
	}
	committed, err := m.has(markerCommitted)
	if err != nil {
		return Result{}, err
	}
	if committed {
		return Result{AlreadyInitialised: true}, nil
	}
	committing, err := m.has(markerCommitting)
	if err != nil {
		return Result{}, err
	}
	if committing {
		return Result{}, ErrCommitUncertain
	}

	// ---- step 1: node key and embedded node
	if err = d.at(PointBeforeStep1); err != nil {
		return res, err
	}
	haveEmbedded, err := m.has(markerEmbeddedID)
	if err != nil {
		return res, err
	}
	if !haveEmbedded {
		if err = ensureNodeKey(d.State); err != nil {
			return res, step("1", err)
		}
		if err = d.at(PointAfterNodeKey); err != nil {
			return res, err
		}
		id, ok := d.Embedded.Identity()
		if !ok {
			if id, err = d.Embedded.Up(d.PromptAuthKey); err != nil {
				return res, step("1", err)
			}
		}
		if len(id) == 0 {
			return res, step("1", errors.New("the embedded node returned no id"))
		}
		if err = d.at(PointAfterUp); err != nil {
			return res, err
		}
		if err = m.write(markerEmbeddedID, id); err != nil {
			return res, step("1", err)
		}
	} else if _, err = d.State.LoadNodeKey(); err != nil {
		return res, step("1", err)
	}
	if err = d.at(PointAfterStep1); err != nil {
		return res, err
	}

	// ---- restart rules: a sheet shown earlier is void, the credential of that attempt is in no log
	shown, err := m.has(markerSheetShown)
	if err != nil {
		return res, err
	}
	if shown {
		res.Notice = VoidNotice
	}
	if err = m.remove(markerPendingCred); err != nil {
		return res, err
	}
	if shown {
		// the void attempt's household goes with it: the new sheet gets a new household id
		if err = m.remove(markerHousehold); err != nil {
			return res, err
		}
	}

	// ---- step 2: new seed
	if err = d.at(PointBeforeStep2); err != nil {
		return res, err
	}
	seed, err := sheet.NewSeed(d.Random)
	if err != nil {
		return res, step("2", err)
	}
	defer seed.Zero() // every exit, including a panic
	if err = d.at(PointAfterStep2); err != nil {
		return res, err
	}

	// ---- household id: made before the words are shown (their fingerprint is over it), kept if it is already there
	household, err := ensureHousehold(m, d.HouseholdRandom)
	if err != nil {
		return res, step("household", err)
	}
	if err = d.at(PointAfterHousehold); err != nil {
		return res, err
	}

	// ---- step 3: marker first, then the words
	if err = d.at(PointBeforeStep3); err != nil {
		return res, err
	}
	if err = m.write(markerSheetShown, []byte("1\n")); err != nil {
		return res, step("3", err)
	}
	if err = d.at(PointAfterMarker3); err != nil {
		return res, err
	}
	// The words carry the sheet generation and a genesis fingerprint; the genesis does not exist yet at this point of
	// the order, so the fingerprint field is all zero.
	words := sheet.Encode(seed, genesis.SheetGeneration, sheet.HouseholdFingerprint(household))
	defer clear(words)
	if len(words) == 0 {
		return res, step("3", errors.New("the sheet words could not be made"))
	}
	if err = d.Display.Show(words); err != nil {
		return res, step("3", err)
	}
	if err = d.at(PointAfterStep3); err != nil {
		return res, err
	}

	// ---- step 4: read-back of three positions
	if err = d.at(PointBeforeStep4); err != nil {
		return res, err
	}
	positions, err := readback.PickPositions(d.Positions, readbackPositions, len(words))
	if err != nil {
		return res, step("4", err)
	}
	if err = d.Display.ReadBack(words, positions); err != nil {
		return res, step("4", err)
	}
	clear(words)
	if err = d.at(PointAfterStep4); err != nil {
		return res, err
	}

	// ---- step 5: passkey, genesis, both signatures
	if err = d.at(PointBeforeStep5a); err != nil {
		return res, err
	}
	credPub, err := d.Passkey.Register()
	if err != nil {
		return res, step("5a", err)
	}
	if err = m.write(markerPendingCred, credPub); err != nil {
		return res, step("5a", err)
	}
	if err = d.at(PointAfterStep5a); err != nil {
		return res, err
	}
	if err = d.at(PointBeforeStep5b); err != nil {
		return res, err
	}
	hash, err := d.Genesis.Build(credPub, seed, household)
	if err != nil {
		return res, step("5b", err)
	}
	if err = d.at(PointAfterStep5b); err != nil {
		return res, err
	}
	if err = d.at(PointBeforeStep5c); err != nil {
		return res, err
	}
	if err = d.Genesis.SignPasskey(hash); err != nil {
		return res, step("5c", err)
	}
	if err = d.at(PointBetween5c); err != nil {
		return res, err
	}
	if err = d.Genesis.SignSheet(hash); err != nil {
		return res, step("5c", err)
	}
	if err = d.at(PointAfterStep5c); err != nil {
		return res, err
	}

	// ---- step 6: commit, then the marker; the extra marker before Commit keeps a crash inside the commit from
	// being mistaken for "nothing happened"
	if err = d.at(PointBeforeStep6); err != nil {
		return res, err
	}
	hexHash := []byte(hex.EncodeToString(hash))
	if err = m.write(markerCommitting, hexHash); err != nil {
		return res, step("6", err)
	}
	if err = d.at(PointAfterMarker6); err != nil {
		return res, err
	}
	if err = d.Genesis.Commit(); err != nil {
		return res, step("6", err)
	}
	if err = d.at(PointAfterCommit); err != nil {
		return res, err
	}
	if err = m.write(markerCommitted, hexHash); err != nil {
		return res, step("6", err)
	}
	seed.Zero()
	res.GenesisHash = append([]byte(nil), hash...)
	if err = d.at(PointAfterStep6); err != nil {
		return res, err
	}

	// ---- the owner confirms the sheet is stored
	if !d.Confirm.SheetStored(ConfirmText) {
		res.NotConfirmed = true
		return res, ErrNotConfirmed
	}
	return res, nil
}

// ensureHousehold returns the household id kept in init/household.id, making a new one (genesis.NewHousehold) and
// storing it first when there is none. A stored id that is not 32 lower case hex characters is refused, not replaced.
func ensureHousehold(m *markers, r io.Reader) (string, error) {
	has, err := m.has(markerHousehold)
	if err != nil {
		return "", err
	}
	if has {
		b, err := m.store.ReadFile(markerHousehold)
		if err != nil {
			return "", err
		}
		id := string(b)
		if !validHousehold(id) {
			return "", errors.New("the stored household id is not 32 lower case hex characters")
		}
		return id, nil
	}
	id := genesis.NewHousehold(r)
	if id == "" {
		return "", errors.New("no household id could be made from the random source")
	}
	if err := m.write(markerHousehold, []byte(id)); err != nil {
		return "", err
	}
	return id, nil
}

func validHousehold(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ensureNodeKey creates node.key if there is none and validates it either way. An existing key is never replaced.
func ensureNodeKey(st *keystore.Store) error {
	_, err := os.Lstat(filepath.Join(st.Dir(), "node.key"))
	switch {
	case err == nil:
		_, err = st.LoadNodeKey()
		return err
	case errors.Is(err, os.ErrNotExist):
		_, err = st.CreateNodeKey()
		return err
	default:
		return err
	}
}
