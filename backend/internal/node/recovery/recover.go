// Package recovery implements the terminal path of the sheet recovery ceremony
// (plan 3.9): skein recover --sheet as library code.
//
// The seed never reaches a browser. The owner types the 34 words into the
// node's terminal; the terminal checks them against the household and the
// active sheet generation before anything else happens, then asks the node to
// open a single-use ceremony on the signing page. The page registers the new
// passkey and the device in one step and shows readback.Code8 of the passkey.
// The owner types that code here; only a match lets the terminal sign the
// sheet.recover entry with the sheet key. The new sheet is then shown on the
// alternate screen and read back.
//
// Nothing here writes a typed word, a seed or a key to an error, a log or a
// file; both seeds are zeroed on every exit path. Nothing here reads the wall
// clock or starts a goroutine: time and randomness are injected.
package recovery

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/readback"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/term"
)

const (
	// wordCount is the number of words on a sheet.
	wordCount = 34
	// maxWordLines bounds how many lines the word prompt reads.
	maxWordLines = 2 * wordCount
	// readbackPositions is how many words of the new sheet are read back.
	readbackPositions = 3
	// maxShows is how many times the new sheet is shown before giving up.
	maxShows = 3
	// requestIDBytes is the size of the recovery request id.
	requestIDBytes = 16
	// nonceRandomBytes is the random half of the recovery nonce: 64 bits.
	nonceRandomBytes = 8
)

// Terminal prompts. They never contain a sheet word.
const (
	promptWords = "Type the 34 words of your recovery sheet, then press Enter:\n"
	promptOpen  = "Open this address on the device you are recovering:\n"
	promptQR    = "QR code text: "
	promptCode  = "Type the code your page shows: "
	promptShow  = "Your new recovery sheet follows. Write it down, then press Enter.\n"
)

// Clock returns Unix time in milliseconds. It is injected; tests use a fixed
// value.
type Clock func() int64

// EchoController is implemented by a Terminal that can turn input echo off.
// When Out implements it, echo is off while the words are typed and is turned
// back on afterwards on every path.
type EchoController interface {
	SetEcho(on bool) error
}

// CeremonyRequest is what the terminal asks the node to open. It carries no
// word, seed or key. The node binds the ceremony token to RequestID.
type CeremonyRequest struct {
	RequestID  string
	Household  string
	Generation uint32
}

// Ceremony is the node's answer: the address the owner opens, carrying the
// single-use token in its fragment, and the token itself.
type Ceremony struct {
	Token string
	URL   string
}

// Registration is what the signing page registered in the ceremony: the new
// passkey (ceremony type wauthn.SheetRecoverRegister) and the client device it
// runs on. CredPub is the COSE public key; the page shows readback.Code8 of it.
type Registration struct {
	CredPub      []byte
	CredentialID string
	Alg          int
	Device       fold.RecoveryDevice
}

// Active is the node's view of the active sheet and of the envelope the next
// sheet-signed entry needs.
type Active struct {
	// Household is the household id; the words carry its fingerprint.
	Household string
	// Generation is the active sheet generation.
	Generation uint32
	// SignPub is the sheet signing key of the active generation.
	SignPub ed25519.PublicKey
	// LegacyInitial is true only for a first-run key saved by an earlier
	// version and enrolled once while upgrading.
	LegacyInitial bool
	// RecoveryHead is the previous_recovery_hash the next sheet.recover cites.
	RecoveryHead string

	// Parents, SignerSeq, PrevSignerHash and Admission fill the envelope of the
	// entry the terminal signs; the signature covers them.
	Parents        []string
	SignerSeq      uint64
	PrevSignerHash string
	Admission      *entry.Admission
}

// NodeAPI is the node face the terminal drives. Tests use a fake.
type NodeAPI interface {
	// OpenCeremony opens a recovery ceremony bound to req.RequestID.
	OpenCeremony(req CeremonyRequest) (Ceremony, error)
	// AwaitCredential waits until the page registered a passkey and a device
	// with the ceremony token, and returns what it registered.
	AwaitCredential(token string) (Registration, error)
	// Submit appends a signed entry and returns its fold position.
	Submit(e entry.Entry) (foldPos uint64, err error)
	// ActiveSheet returns the active sheet and the next entry's envelope.
	ActiveSheet() (Active, error)
	// PendingNew reports whether a newer sheet generation is already in
	// flight on the node.
	PendingNew() (bool, error)
}

// Deps is everything RunTerminal uses.
type Deps struct {
	In    *bufio.Reader
	Out   term.Terminal
	Node  NodeAPI
	Rand  io.Reader
	Clock Clock
}

// Errors of the flow. None of them repeats a word, a seed, a key or a token.
var (
	ErrMissingDep = errors.New("recovery: missing dependency")
	// ErrNotTerminal: Out is not a terminal; nothing was read or written.
	ErrNotTerminal = term.ErrNotTerminal
	// ErrUnlistedTerminal: Out is a terminal type that is not on the safe
	// list; refused up front so the new sheet can always be shown.
	ErrUnlistedTerminal = term.ErrUnlistedTerminal
	ErrEcho             = errors.New("recovery: could not turn input echo off")
	ErrWordsInput       = errors.New("recovery: the input ended before 34 words")
	ErrBadWords         = errors.New("recovery: the words do not form a valid sheet")
	ErrWrongHousehold   = errors.New("recovery: the sheet belongs to another household")
	ErrWrongGeneration  = errors.New("recovery: the sheet is not the active sheet of this household")
	// ErrGenerationRevoked: the sheet is of an older, ended generation.
	ErrGenerationRevoked = fold.ErrGenerationRevoked
	ErrPendingNewSheet   = errors.New("recovery: a newer sheet is already pending")
	ErrNode              = errors.New("recovery: the node could not answer")
	ErrCeremony          = errors.New("recovery: the node could not open a usable ceremony")
	ErrNoCredential      = errors.New("recovery: the ceremony registered no usable passkey")
	ErrCodeInput         = errors.New("recovery: the input ended before the code")
	// ErrReadbackMismatch: the code typed is not the code of the registered
	// passkey. Nothing was signed and nothing was appended.
	ErrReadbackMismatch = errors.New("recovery: the code typed does not match the registered passkey")
	ErrSign             = errors.New("recovery: the entry could not be signed")
	ErrSubmit           = errors.New("recovery: the node refused the entry")
	// ErrNewSheetNotConfirmed: the recovery was appended but the new sheet was
	// not shown and read back. Rotate the sheet from the recovered passkey.
	ErrNewSheetNotConfirmed = errors.New("recovery: recovered, but the new sheet was not confirmed")
	// ErrRecoveryLost: the node's active sheet is not the one this recovery issued; another holder of the old sheet
	// acted first. The sheet this terminal made is void.
	ErrRecoveryLost = errors.New("recovery: another holder of the old sheet acted first; the new sheet is void")
)

// seedHooks lets the tests watch every seed the flow holds and every zeroing.
// Both are nil in production.
var seedHooks struct {
	held   func(*sheet.Seed)
	zeroed func(*sheet.Seed)
}

func holdSeed(s *sheet.Seed) {
	if s != nil && seedHooks.held != nil {
		seedHooks.held(s)
	}
}

func zeroSeed(s *sheet.Seed) {
	if s == nil {
		return
	}
	s.Zero()
	if seedHooks.zeroed != nil {
		seedHooks.zeroed(s)
	}
}

// RunTerminal runs the terminal recovery ceremony. It returns nil only after
// the recovery was appended and the new sheet was shown and read back.
func RunTerminal(d Deps) error {
	if d.In == nil || d.Out == nil || d.Node == nil || d.Rand == nil || d.Clock == nil {
		return ErrMissingDep
	}
	// Both checks come before the first byte is read or written: the words
	// must never go to a pipe or a file, and the new sheet must be showable
	// once the recovery is appended.
	if !d.Out.IsTerminal() {
		return ErrNotTerminal
	}
	if !term.Allowlist[d.Out.Type()] {
		return ErrUnlistedTerminal
	}

	var oldSeed, newSeed *sheet.Seed
	var oldPriv, newPriv ed25519.PrivateKey
	defer func() {
		zeroSeed(oldSeed)
		zeroSeed(newSeed)
		clear(oldPriv)
		clear(newPriv)
	}()

	parsed, err := readWords(d)
	if err != nil {
		return err
	}
	oldSeed = parsed.Seed
	holdSeed(oldSeed)

	act, err := d.Node.ActiveSheet()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNode, err)
	}
	keys, err := checkSheet(parsed, act)
	oldPriv = keys.SignPriv
	if err != nil {
		return err
	}
	pending, err := d.Node.PendingNew()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNode, err)
	}
	if pending {
		return ErrPendingNewSheet
	}

	requestID, err := randomHex(d.Rand, requestIDBytes)
	if err != nil {
		return fmt.Errorf("%w: random source", ErrCeremony)
	}
	cer, err := d.Node.OpenCeremony(CeremonyRequest{RequestID: requestID, Household: act.Household, Generation: act.Generation})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCeremony, err)
	}
	tok, err := TokenFromURL(cer.URL)
	if err != nil || subtle.ConstantTimeCompare([]byte(tok), []byte(cer.Token)) != 1 {
		return ErrCeremony
	}
	if _, err := io.WriteString(d.Out, promptOpen+cer.URL+"\n"+promptQR+cer.URL+"\n"); err != nil {
		return err
	}

	reg, err := d.Node.AwaitCredential(cer.Token)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoCredential, err)
	}
	if len(reg.CredPub) == 0 || reg.CredentialID == "" || reg.Device.Node == "" {
		return ErrNoCredential
	}
	// G2-54b: the tailnet id is the node's record of the page's connection, relayed as it is. A malformed one would make
	// the fold refuse the entry after the sheet was used, so it ends the ceremony here.
	if reg.Device.TailnetID != "" && !fold.ValidTailnetID(reg.Device.TailnetID) {
		return ErrNoCredential
	}
	if err := confirmCode(d, readback.Code8(reg.CredPub)); err != nil {
		return err
	}

	// The ceremony took a while: sign against the node's current view, and
	// only if the active sheet is still the one the words derive.
	cur, err := d.Node.ActiveSheet()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNode, err)
	}
	if cur.Household != act.Household || cur.Generation != act.Generation ||
		subtle.ConstantTimeCompare(cur.SignPub, keys.SignPub) != 1 {
		return ErrWrongGeneration
	}

	nonce, err := recoveryNonce(d.Clock(), d.Rand)
	if err != nil {
		return fmt.Errorf("%w: random source", ErrSign)
	}
	newSeed, err = sheet.NewSeed(d.Rand)
	if err != nil {
		return fmt.Errorf("%w: random source", ErrSign)
	}
	holdSeed(newSeed)
	next := cur.Generation + 1
	newKeys, err := sheet.Derive(newSeed, cur.Household, next)
	newPriv = newKeys.SignPriv
	if err != nil {
		return fmt.Errorf("%w: new sheet keys", ErrSign)
	}
	if bytes.Equal(newKeys.SignPub, keys.SignPub) {
		return fmt.Errorf("%w: new sheet key repeats the old one", ErrSign)
	}

	e, err := buildRecover(cur, reg, nonce, newKeys, keys)
	if err != nil {
		return err
	}
	pos, err := d.Node.Submit(e)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSubmit, err)
	}
	// G3-FX20: wait for the entry to be the active sheet before any word is shown, and check again before the
	// recovery is declared final.
	confirm := func() error { return confirmActive(d, next, newKeys.SignPub, pos) }
	if err := confirm(); err != nil {
		return err
	}

	words := sheet.Encode(newSeed, next, sheet.HouseholdFingerprint(cur.Household))
	defer clear(words)
	if len(words) != wordCount {
		return notConfirmed(d, pos, errors.New("encode failed"))
	}
	return showNewSheet(d, words, pos, confirm)
}

// checkSheet refuses a sheet this node does not hold, before any ceremony:
// another household, an older (ended) generation, any other generation, or a
// seed whose derived key is not the active sheet key.
func checkSheet(p sheet.Parsed, act Active) (sheet.Keys, error) {
	if act.LegacyInitial && act.Generation == 2 && p.Generation == 1 {
		keys, err := sheet.Derive(p.Seed, act.Household, 2)
		if err != nil {
			return sheet.Keys{}, ErrBadWords
		}
		if len(act.SignPub) == len(keys.SignPub) && subtle.ConstantTimeCompare(keys.SignPub, act.SignPub) == 1 {
			return keys, nil
		}
		clear(keys.SignPriv)
		return sheet.Keys{}, ErrWrongGeneration
	}
	fp := sheet.HouseholdFingerprint(act.Household)
	if subtle.ConstantTimeCompare(p.Fingerprint[:], fp[:]) != 1 {
		return sheet.Keys{}, ErrWrongHousehold
	}
	if p.Generation < act.Generation {
		return sheet.Keys{}, ErrGenerationRevoked
	}
	if p.Generation != act.Generation {
		return sheet.Keys{}, ErrWrongGeneration
	}
	keys, err := sheet.Derive(p.Seed, act.Household, p.Generation)
	if err != nil {
		return keys, ErrBadWords
	}
	if len(act.SignPub) != ed25519.PublicKeySize || subtle.ConstantTimeCompare(keys.SignPub, act.SignPub) != 1 {
		return keys, ErrWrongGeneration
	}
	return keys, nil
}

// readWords reads the words with echo off where Out supports it. Neither the
// words nor a decode error that could name one leave this function.
func readWords(d Deps) (sheet.Parsed, error) {
	if ec, ok := d.Out.(EchoController); ok {
		if err := ec.SetEcho(false); err != nil {
			_ = ec.SetEcho(true)
			return sheet.Parsed{}, ErrEcho
		}
		defer func() { _ = ec.SetEcho(true) }()
	}
	if _, err := io.WriteString(d.Out, promptWords); err != nil {
		return sheet.Parsed{}, err
	}
	words := make([]string, 0, wordCount)
	defer func() { clear(words) }()
	for lines := 0; len(words) < wordCount && lines < maxWordLines; lines++ {
		line, err := d.In.ReadString('\n')
		words = append(words, strings.Fields(line)...)
		if err != nil {
			break
		}
	}
	_, _ = io.WriteString(d.Out, "\n")
	if len(words) < wordCount {
		return sheet.Parsed{}, ErrWordsInput
	}
	p, err := sheet.Decode(words)
	if err != nil {
		return sheet.Parsed{}, ErrBadWords
	}
	return p, nil
}

// confirmCode compares the code the owner reads off their page with the code
// of the registered passkey. A mismatch means another device registered.
func confirmCode(d Deps, want string) error {
	if _, err := io.WriteString(d.Out, promptCode); err != nil {
		return err
	}
	line, err := d.In.ReadString('\n')
	if err != nil && line == "" {
		return ErrCodeInput
	}
	_, _ = io.WriteString(d.Out, "\n")
	if !readback.Match(want, strings.TrimRight(line, "\r\n")) {
		return ErrReadbackMismatch
	}
	return nil
}

// recoveryNonce is 32 lower case hex characters: the Unix milliseconds,
// big-endian, then 64 random bits.
func recoveryNonce(nowMs int64, r io.Reader) (string, error) {
	var b [8 + nonceRandomBytes]byte
	binary.BigEndian.PutUint64(b[:8], uint64(nowMs))
	if _, err := io.ReadFull(r, b[8:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// buildRecover builds the sheet.recover entry and signs it with the old sheet
// key.
func buildRecover(cur Active, reg Registration, nonce string, newKeys, oldKeys sheet.Keys) (entry.Entry, error) {
	cur.SignPub = oldKeys.SignPub
	e, err := BuildRecoverUnsigned(cur, reg, nonce, newKeys.SignPub, newKeys.Recipient)
	if err != nil {
		return entry.Entry{}, err
	}
	if err := entry.SignEd25519(&e, e.Signer, oldKeys.SignPriv); err != nil {
		return entry.Entry{}, fmt.Errorf("%w: signature", ErrSign)
	}
	return e, nil
}

// showNewSheet shows the new sheet and reads back a few of its words. The
// recovery is already appended, so a failed read-back shows the same sheet
// again, up to maxShows times, with fresh positions each time.
func showNewSheet(d Deps, words []string, pos uint64, final func() error) error {
	waitDone := func() error {
		line, err := d.In.ReadString('\n')
		if err != nil && line == "" {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	var last error
	for i := 0; i < maxShows; i++ {
		if _, err := io.WriteString(d.Out, promptShow); err != nil {
			return notConfirmed(d, pos, err)
		}
		if err := term.ShowSheet(d.Out, words, term.Options{WaitDone: waitDone}); err != nil {
			return notConfirmed(d, pos, err)
		}
		at, err := readback.PickPositions(d.Rand, readbackPositions, len(words))
		if err != nil {
			return notConfirmed(d, pos, err)
		}
		last = term.ReadBack(d.In, d.Out, words, at)
		if last == nil {
			if err := final(); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(d.Out, "Recovered. The new sheet is active (log position %d).\n", pos)
			return nil
		}
		if !errors.Is(last, term.ErrReadbackMismatch) {
			return notConfirmed(d, pos, last)
		}
	}
	return notConfirmed(d, pos, last)
}

// confirmActive checks that the node's active sheet is the generation this terminal issued. When it is not, another
// holder of the old sheet acted first: it says so plainly and the new sheet is void.
func confirmActive(d Deps, gen uint32, pub ed25519.PublicKey, pos uint64) error {
	cur, err := d.Node.ActiveSheet()
	if err != nil {
		return notConfirmed(d, pos, err)
	}
	if cur.Generation != gen || subtle.ConstantTimeCompare(cur.SignPub, pub) != 1 {
		_, _ = io.WriteString(d.Out, "Your recovery did not become the active sheet: another holder of the old sheet acted first. The new sheet is void; do not write it down, and anything shown before this is void. Recover again from the current sheet.\n")
		return ErrRecoveryLost
	}
	return nil
}

func notConfirmed(d Deps, pos uint64, cause error) error {
	_, _ = fmt.Fprintf(d.Out, "The recovery is in the log (position %d), but the new sheet was not confirmed. Rotate the sheet from your recovered passkey.\n", pos)
	return fmt.Errorf("%w: %v", ErrNewSheetNotConfirmed, cause)
}

func randomHex(r io.Reader, n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
