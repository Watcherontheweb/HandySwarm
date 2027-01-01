package api

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/projection"
)

// ErrRefused reports an entry the fold would refuse or cannot place yet (a
// parent is unknown). Nothing was appended. Compare with errors.Is.
var ErrRefused = errors.New("api: entry refused by the fold")

// CommitterConfig wires the node's commit path. Log, Verifier and Projection
// are required; Admitter is optional and, when set, countersigns entries whose
// admission block names this node.
type CommitterConfig struct {
	Log        *authlog.Log
	Verifier   fold.Verifier
	Projection *projection.DB
	Admitter   *authlog.Admitter
	// DisableAppStore refuses new App Store entries. Existing log entries are still replayed.
	DisableAppStore bool
}

// LogCommitter is the production Committer: admission countersignature, a
// trial fold, the authority-log append, the live fold and the projection, in
// that order, under one lock. An entry the trial fold refuses touches nothing.
type LogCommitter struct {
	mu      sync.Mutex
	cfg     CommitterConfig
	entries []entry.Entry
	folder  *fold.Folder
}

// NewCommitter folds every entry already in cfg.Log, applies the projection at
// that position and returns the committer.
func NewCommitter(cfg CommitterConfig) (*LogCommitter, error) {
	if cfg.Log == nil || cfg.Verifier == nil || cfg.Projection == nil {
		return nil, errors.New("api: committer needs a log, a verifier and a projection")
	}
	all, err := cfg.Log.All()
	if err != nil {
		return nil, err
	}
	c := &LogCommitter{cfg: cfg, folder: fold.NewFolder(cfg.Verifier)}
	for _, e := range all {
		if _, err := c.folder.Add(e); err != nil {
			return nil, err
		}
		c.entries = append(c.entries, e)
	}
	if err := cfg.Projection.Apply(c.folder.State(), c.folder.Pos()); err != nil {
		return nil, err
	}
	return c, nil
}

// State returns the live fold state. Callers must not modify it.
func (c *LogCommitter) State() *fold.State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.folder.State()
}

// Pos returns the live fold position.
func (c *LogCommitter) Pos() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.folder.Pos()
}

// Commit implements Committer. It returns the entry hash and the fold position
// after the entry. Committing an entry already in the log answers its position
// and changes nothing.
func (c *LogCommitter) Commit(e entry.Entry) (string, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	hash, err := entry.Hash(e)
	if err != nil {
		return "", 0, err
	}
	if pos, ok := c.folder.PosOf(hash); ok {
		return hash, pos, nil
	}
	if c.cfg.DisableAppStore {
		switch e.Kind {
		case fold.KindAppInstall, fold.KindAppEnable, fold.KindAppDisable, fold.KindAppRemove, fold.KindAppGrantSet:
			return "", 0, fmt.Errorf("%w: the App Store is coming in v2", ErrRefused)
		}
	}
	if e.Admission != nil {
		if c.nonceUsed(e.Admission.Nonce) {
			return "", 0, fmt.Errorf("%w: %w", ErrRefused, authlog.ErrNonceReused)
		}
		if a := c.cfg.Admitter; a != nil && e.Admission.Node == a.Node && !hasSignatureBy(e, entry.Signer{Kind: entry.SignerNode, ID: a.Node}) {
			sig, err := a.Countersign(e)
			if err != nil {
				return "", 0, fmt.Errorf("%w: %w", ErrRefused, err)
			}
			e.Signatures = append(append([]entry.Signature{}, e.Signatures...), sig)
		}
	}
	trial := fold.NewFolder(c.cfg.Verifier)
	for _, x := range append(append([]entry.Entry{}, c.entries...), e) {
		if _, err := trial.Add(x); err != nil {
			return "", 0, err
		}
	}
	if reason, bad := trial.State().Rejected[hash]; bad {
		return "", 0, fmt.Errorf("%w: %s", ErrRefused, reason)
	}
	if _, ok := trial.PosOf(hash); !ok {
		return "", 0, fmt.Errorf("%w: %w", ErrRefused, fold.ErrMissingParents)
	}
	if _, err := c.cfg.Log.Append(e); err != nil {
		return "", 0, err
	}
	c.entries = append(c.entries, e)
	if _, err := c.folder.Add(e); err != nil {
		return "", 0, err
	}
	pos, _ := c.folder.PosOf(hash)
	if err := c.cfg.Projection.Apply(c.folder.State(), c.folder.Pos()); err != nil {
		return "", 0, err
	}
	return hash, pos, nil
}

func (c *LogCommitter) nonceUsed(nonce string) bool {
	for _, x := range c.entries {
		if x.Admission != nil && x.Admission.Nonce == nonce {
			return true
		}
	}
	return false
}

func hasSignatureBy(e entry.Entry, s entry.Signer) bool {
	for _, sig := range e.Signatures {
		if sig.Signer == s {
			return true
		}
	}
	return false
}

// SignatureVerifier is the production fold.Verifier. Every signature in the
// entry's list is verified, each against the key of its own signer kind over
// the entry hash (G3-FX6): sheet, node and recovery_code signers as Ed25519
// keys named by the signer id, credential signers through the passkey
// assertion verifier (with the fold state when it is a
// StateAssertionVerifier, as PasskeyVerifier is), and node-countersigned
// client records against the registered serving-node key over their own
// payload. A list with an unknown signer kind or the same signature record
// twice is refused, the entry's own signer must have signed it, and an entry
// with an admission block also needs the admitting node's countersignature.
// Genesis is checked whole.
type SignatureVerifier struct{ assertions entry.AssertionVerifier }

// NewSignatureVerifier returns the verifier. With a nil assertions verifier
// every credential-signed entry is refused.
func NewSignatureVerifier(assertions entry.AssertionVerifier) *SignatureVerifier {
	return &SignatureVerifier{assertions: assertions}
}

// Authorize implements fold.Verifier.
func (v *SignatureVerifier) Authorize(st *fold.State, e entry.Entry) error {
	if e.Kind == genesis.Kind {
		if v.assertions == nil {
			return entry.ErrBadSignature
		}
		return genesis.Verify(e, v.assertions)
	}
	hash, err := entry.Hash(e)
	if err != nil {
		return err
	}
	type key struct {
		signer entry.Signer
		client bool
	}
	seen := map[key]bool{}
	for _, s := range e.Signatures {
		k := key{s.Signer, isClientRecord(s)}
		if seen[k] {
			return fmt.Errorf("%w: duplicate signature by %s", entry.ErrBadSignature, s.Signer.Kind)
		}
		seen[k] = true
		if err := v.verifyOne(st, e, hash, s); err != nil {
			return fmt.Errorf("%w: %s signature", err, s.Signer.Kind)
		}
	}
	if !seen[key{e.Signer, false}] {
		return entry.ErrBadSignature
	}
	if e.Admission != nil && !seen[key{entry.Signer{Kind: entry.SignerNode, ID: e.Admission.Node}, false}] {
		return fmt.Errorf("%w: admission countersignature", entry.ErrBadSignature)
	}
	return nil
}

// isClientRecord reports whether s is a node-countersigned client record
// (fold.SignClientRecord): a node signer, no algorithm name, and the record
// JSON followed by an Ed25519 signature.
func isClientRecord(s entry.Signature) bool {
	return s.Signer.Kind == entry.SignerNode && s.Alg == "" && len(s.Sig) > ed25519.SignatureSize
}

// verifyOne checks one signature record against the key of its signer kind.
func (v *SignatureVerifier) verifyOne(st *fold.State, e entry.Entry, hash string, s entry.Signature) error {
	switch s.Signer.Kind {
	case entry.SignerSheet, entry.SignerNode, fold.SignerRecoveryCode:
		if isClientRecord(s) {
			return verifyClientRecord(e, s)
		}
		pub, err := hex.DecodeString(s.Signer.ID)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return entry.ErrBadSignature
		}
		return entry.VerifyEd25519(e, s, ed25519.PublicKey(pub))
	case entry.SignerCredential:
		if v.assertions == nil {
			return entry.ErrBadSignature
		}
		if at, ok := v.assertions.(StateAssertionVerifier); ok {
			return at.VerifyEntrySignatureAt(st, e, hash, s)
		}
		return v.assertions.VerifyEntrySignature(e, hash, s)
	}
	return fmt.Errorf("%w: unknown signer kind", entry.ErrBadSignature)
}

// verifyClientRecord checks a client record against the registered key of the
// serving node it names, over the payload fold.SignClientRecord signs: the
// record JSON, 0xff, the kind, 0xff, the body.
func verifyClientRecord(e entry.Entry, s entry.Signature) error {
	cut := len(s.Sig) - ed25519.SignatureSize
	rec, sig := s.Sig[:cut], s.Sig[cut:]
	var r fold.ClientRecord
	if err := json.Unmarshal(rec, &r); err != nil || r.ClientNode == "" || r.ClientNode != s.Signer.ID {
		return entry.ErrBadSignature
	}
	pub, ok := fold.LookupNodeKey(r.ClientNode)
	if !ok {
		return entry.ErrBadSignature
	}
	canon, err := json.Marshal(r)
	if err != nil {
		return entry.ErrBadSignature
	}
	payload := make([]byte, 0, len(canon)+len(e.Kind)+len(e.Body)+2)
	payload = append(payload, canon...)
	payload = append(payload, 0xff)
	payload = append(payload, e.Kind...)
	payload = append(payload, 0xff)
	payload = append(payload, e.Body...)
	if !ed25519.Verify(pub, payload, sig) {
		return entry.ErrBadSignature
	}
	return nil
}
