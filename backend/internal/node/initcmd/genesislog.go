package initcmd

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/sheet"
)

// CommitChecker is a Genesis adapter that can tell whether a genesis entry is in the authority log. Run uses it to
// resolve initflow.ErrCommitUncertain (G2-13 ambiguity 2): genesis.committing exists without genesis.committed, so an
// earlier run may or may not have committed. In the log: genesis.committed is recorded and init reports already
// initialised. Not in the log: genesis.committing is cleared and initflow starts again (the shown sheet is void).
type CommitChecker interface {
	Committed(hash string) (bool, error)
}

// LogGenesis is the real Genesis adapter: it builds the genesis entry with genesis.Build for this node, the owner's
// passkey credential and the sheet's generation-1 keys, has the owner's passkey sign it (Assert), signs it with the
// sheet key, checks both signatures with genesis.Verify, and appends it to the authority log in StateDir. The sheet
// signing key is derived in memory at Build and zeroed once it has signed; nothing secret is written anywhere.
type LogGenesis struct {
	StateDir string // the node state directory: node.key and the authority log (authority.db) live there
	OwnerID  string // the owner principal id named in the genesis
	// CredentialID names the owner credential; nil uses CredentialIDOf.
	CredentialID func(credPub []byte) string
	CredAlg      int // COSE algorithm of the credential; 0 means ES256 (-7)
	// Assert returns the owner passkey's signature over the entry hash (hex). The adapter sets its signer.
	Assert   func(hash string) (entry.Signature, error)
	Verifier entry.AssertionVerifier // checks the owner passkey signature (wauthn in production)
	Clock    func() int64            // Unix milliseconds, for the log

	e       entry.Entry
	hash    string
	built   bool
	signPK  bool
	signSh  bool
	sheetPr ed25519.PrivateKey
}

// CredentialIDOf is the default owner credential id: "cred-" and the first 16 hex characters of the public key's
// SHA-256 (public data only).
func CredentialIDOf(credPub []byte) string {
	return "cred-" + entryHashPrefix(credPub)
}

func entryHashPrefix(b []byte) string {
	sum := sha256Sum(b)
	return hex.EncodeToString(sum[:8])
}

func (g *LogGenesis) ready() error {
	switch {
	case g.StateDir == "":
		return errors.New("initcmd: genesis adapter has no state directory")
	case g.OwnerID == "":
		return errors.New("initcmd: genesis adapter has no owner id")
	case g.Assert == nil:
		return errors.New("initcmd: genesis adapter has no passkey assertion")
	case g.Verifier == nil:
		return errors.New("initcmd: genesis adapter has no assertion verifier")
	case g.Clock == nil:
		return errors.New("initcmd: genesis adapter has no clock")
	}
	return nil
}

// Build makes the unsigned genesis entry and returns its hash.
func (g *LogGenesis) Build(credPub []byte, seed *sheet.Seed, household string) ([]byte, error) {
	g.reset()
	if err := g.ready(); err != nil {
		return nil, err
	}
	if seed == nil {
		return nil, errors.New("initcmd: genesis needs the sheet seed")
	}
	st, err := keystore.Open(g.StateDir)
	if err != nil {
		return nil, err
	}
	nodePriv, err := st.LoadNodeKey()
	if err != nil {
		return nil, err
	}
	nodeKey := hex.EncodeToString(nodePriv.Public().(ed25519.PublicKey))
	keys, err := sheet.Derive(seed, household, genesis.SheetGeneration)
	if err != nil {
		return nil, err
	}
	credID := CredentialIDOf
	if g.CredentialID != nil {
		credID = g.CredentialID
	}
	alg := g.CredAlg
	if alg == 0 {
		alg = -7
	}
	e, err := genesis.Build(genesis.Body{
		Household:       household,
		Owner:           genesis.Principal{ID: g.OwnerID},
		OwnerCredential: genesis.Credential{ID: credID(credPub), PubCOSE: append([]byte(nil), credPub...), Alg: alg},
		FirstNode:       genesis.NodeRef{Key: nodeKey, Tier: genesis.TierTrusted},
		Quorum:          []string{nodeKey},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: genesis.SheetGeneration, SignPub: keys.SignPub, AgeRecipient: keys.Recipient},
	})
	if err != nil {
		clear(keys.SignPriv)
		return nil, err
	}
	hash, err := entry.Hash(e)
	if err != nil {
		clear(keys.SignPriv)
		return nil, err
	}
	raw, err := hex.DecodeString(hash)
	if err != nil {
		clear(keys.SignPriv)
		return nil, err
	}
	g.e, g.hash, g.built, g.sheetPr = e, hash, true, keys.SignPriv
	return raw, nil
}

func (g *LogGenesis) reset() {
	clear(g.sheetPr)
	g.e, g.hash, g.built, g.signPK, g.signSh, g.sheetPr = entry.Entry{}, "", false, false, false, nil
}

func (g *LogGenesis) sameHash(hash []byte) error {
	if !g.built {
		return errors.New("initcmd: no genesis was built")
	}
	if hex.EncodeToString(hash) != g.hash {
		return errors.New("initcmd: the hash is not the built genesis")
	}
	return nil
}

// SignPasskey adds the owner passkey's signature.
func (g *LogGenesis) SignPasskey(hash []byte) error {
	if err := g.sameHash(hash); err != nil {
		return err
	}
	s, err := g.Assert(g.hash)
	if err != nil {
		return fmt.Errorf("initcmd: owner passkey: %w", err)
	}
	var body genesis.Body
	s.Signer = genesis.OwnerSigner(bodyOf(g.e, &body))
	g.e.Signatures = append(g.e.Signatures, s)
	g.signPK = true
	return nil
}

// SignSheet adds the sheet key's signature and zeroes the key.
func (g *LogGenesis) SignSheet(hash []byte) error {
	if err := g.sameHash(hash); err != nil {
		return err
	}
	if len(g.sheetPr) == 0 {
		return errors.New("initcmd: the sheet key is gone")
	}
	var body genesis.Body
	err := entry.SignEd25519(&g.e, genesis.SheetSigner(bodyOf(g.e, &body)), g.sheetPr)
	clear(g.sheetPr)
	g.sheetPr = nil
	if err != nil {
		return err
	}
	g.signSh = true
	return nil
}

// Commit verifies the signed genesis and appends it to the authority log.
func (g *LogGenesis) Commit() error {
	if !g.built || !g.signPK || !g.signSh {
		return errors.New("initcmd: the genesis is not built and signed")
	}
	if err := genesis.Verify(g.e, g.Verifier); err != nil {
		return err
	}
	l, err := authlog.OpenWithClock(g.StateDir, g.Clock)
	if err != nil {
		return err
	}
	defer l.Close()
	_, err = l.Append(g.e)
	return err
}

// Committed reports whether the authority log holds a verifying genesis entry with this hash. An entry with the hash
// that is not a valid genesis is an error, never "not committed".
func (g *LogGenesis) Committed(hash string) (bool, error) {
	if g.StateDir == "" || g.Verifier == nil || g.Clock == nil {
		return false, errors.New("initcmd: genesis adapter cannot read the log")
	}
	if _, err := os.Lstat(filepath.Join(g.StateDir, "authority.db")); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	l, err := authlog.OpenWithClock(g.StateDir, g.Clock)
	if err != nil {
		return false, err
	}
	defer l.Close()
	e, err := l.Get(hash)
	if errors.Is(err, authlog.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if e.Kind != genesis.Kind {
		return false, errors.New("initcmd: the logged entry is not a genesis")
	}
	if err := genesis.Verify(e, g.Verifier); err != nil {
		return false, err
	}
	return true, nil
}
