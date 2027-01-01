package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/readback"
	"skeinworks/shim/internal/node/wauthn"
)

// registerPayloadDomain labels the payload of the sheet-recover-register challenge.
const registerPayloadDomain = "skein-sheet-recover-register-v1"

// maxBoardField bounds the device and tab ids the board accepts.
const maxBoardField = 128

// ErrRegistration reports a page registration the board refused: a challenge made for another request, device or
// tab, an origin or relying party the signing hostname does not serve, or an unusable device tag. The ceremony token
// is spent and the waiting terminal is told.
var ErrRegistration = errors.New("recovery: the page registration was refused")

// RegisterPayload is the payload of the wauthn.SheetRecoverRegister challenge: the recovery request, the client
// device and the page tab, so a registration made for one of them never verifies for another.
func RegisterPayload(requestID, clientNode, tab string) []byte {
	b, err := canon.Marshal([]any{registerPayloadDomain, requestID, clientNode, tab})
	if err != nil {
		return nil
	}
	return b
}

type waiting struct {
	req    CeremonyRequest
	done   chan struct{}
	closed bool
	reg    Registration
	err    error
}

// Board joins the signing page's passkey registration to the terminal that waits for it. The terminal blocks on a
// channel in Await; the page's Register closes it. Nothing here starts a goroutine or a timer: the ceremony token's
// limit is read from the TokenStore's injected clock when the page arrives, and the terminal's wait ends on its
// context (Ctrl-C). Only token hashes are kept. Safe for concurrent use.
type Board struct {
	mu     sync.Mutex
	tokens *TokenStore
	wcfg   wauthn.Config
	open   map[[sha256.Size]byte]*waiting
}

// NewBoard returns a board whose ceremonies spend tokens from tokens and whose registrations are verified for the
// signing hostname's relying party (wcfg: RP id and the signing origins only, never the GUI origin).
func NewBoard(tokens *TokenStore, wcfg wauthn.Config) (*Board, error) {
	if tokens == nil || wcfg.RPID == "" || len(wcfg.Origins) == 0 {
		return nil, ErrMissingDep
	}
	return &Board{tokens: tokens, wcfg: wcfg, open: map[[sha256.Size]byte]*waiting{}}, nil
}

// Open records the ceremony of an issued token.
func (b *Board) Open(token string, req CeremonyRequest) error {
	if !validToken(token) || req.RequestID == "" {
		return ErrTokenIssue
	}
	h := sha256.Sum256([]byte(token))
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open[h] != nil {
		return ErrTokenIssue
	}
	b.open[h] = &waiting{req: req, done: make(chan struct{})}
	return nil
}

func (b *Board) lookupLocked(token string) *waiting {
	return b.open[sha256.Sum256([]byte(token))]
}

func validField(s string) bool { return s != "" && len(s) <= maxBoardField }

// Challenge returns the sheet-recover-register challenge the page on clientNode, in tab, registers its passkey
// with. It does not spend the token.
func (b *Board) Challenge(token, clientNode, tab string) ([]byte, error) {
	if !validField(clientNode) || !validField(tab) {
		return nil, ErrRegistration
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	w := b.lookupLocked(token)
	if w == nil {
		return nil, ErrTokenUnknown
	}
	if w.closed {
		return nil, ErrTokenUsed
	}
	return wauthn.Challenge(wauthn.SheetRecoverRegister, RegisterPayload(w.req.RequestID, clientNode, tab)), nil
}

// Register spends the token, verifies the page's registration against the challenge of this request, device and
// tab, and hands the passkey and the device to the waiting terminal. It returns readback.Code8 of the passkey for
// the page to show. A refused registration ends the ceremony: the terminal is told and the token is dead.
func (b *Board) Register(token, clientNode, tab, deviceTag string, clientDataJSON, attestationObject []byte) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	w := b.lookupLocked(token)
	if w == nil {
		return "", ErrTokenUnknown
	}
	if w.closed {
		return "", ErrTokenUsed
	}
	if err := b.tokens.Redeem(token, w.req.RequestID); err != nil {
		return "", finish(w, Registration{}, err)
	}
	if !validField(clientNode) || !validField(tab) || (deviceTag != "" && deviceTag != "personal" && deviceTag != "shared") {
		return "", finish(w, Registration{}, ErrRegistration)
	}
	cred, err := wauthn.VerifyRegistration(b.wcfg, wauthn.RegistrationInput{
		ClientDataJSON:    clientDataJSON,
		AttestationObject: attestationObject,
		ExpectedChallenge: wauthn.Challenge(wauthn.SheetRecoverRegister, RegisterPayload(w.req.RequestID, clientNode, tab)),
	})
	if err != nil {
		return "", finish(w, Registration{}, fmt.Errorf("%w: %v", ErrRegistration, err))
	}
	pub := wauthn.MarshalKey(cred.Key)
	if len(pub) == 0 || len(cred.ID) == 0 {
		return "", finish(w, Registration{}, ErrRegistration)
	}
	reg := Registration{
		CredPub:      pub,
		CredentialID: base64.RawURLEncoding.EncodeToString(cred.ID),
		Alg:          cred.Key.Alg,
		Device:       fold.RecoveryDevice{Node: clientNode, Tag: deviceTag},
	}
	// G2-54b: clientNode is the raw tailnet id the signing listener's whois gave for this connection (never a request
	// field), so the recovered device is bound to exactly it. An id the fold could not accept leaves the device
	// unbound rather than voiding the recovery.
	if fold.ValidTailnetID(clientNode) {
		reg.Device.TailnetID = clientNode
	}
	finish(w, reg, nil)
	return readback.Code8(pub), nil
}

// finish closes the ceremony with its outcome, once, and returns err.
func finish(w *waiting, reg Registration, err error) error {
	if !w.closed {
		w.reg, w.err, w.closed = reg, err, true
		close(w.done)
	}
	return err
}

// Await blocks until the page registered with token, or the ceremony was refused, or ctx ends.
func (b *Board) Await(ctx context.Context, token string) (Registration, error) {
	b.mu.Lock()
	w := b.lookupLocked(token)
	b.mu.Unlock()
	if w == nil {
		return Registration{}, ErrTokenUnknown
	}
	select {
	case <-w.done:
		return w.reg, w.err
	case <-ctx.Done():
		return Registration{}, ctx.Err()
	}
}
