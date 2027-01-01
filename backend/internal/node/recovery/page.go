package recovery

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// The page path of sheet recovery (plan 3.9, ruling (b)): the owner types the words on the signing page of a
// never-seen device. The page derives the old sheet key, proves it for a recovery credential, generates the new
// sheet, registers a passkey and signs the sheet.recover the node builds. The words, the seeds and both private keys
// stay in the page; the node only ever sees public keys and signatures. The fold is the terminal path's.

// PageNode is the node face the page ceremony drives; *NodeAdapter satisfies it.
type PageNode interface {
	Head() (household string, generation uint32, err error)
	ActiveSheet() (Active, error)
	OpenCeremony(req CeremonyRequest) (Ceremony, error)
	AwaitRegistration(ctx context.Context, token string) (Registration, error)
	Submit(e entry.Entry) (uint64, error)
}

// PageCeremonyConfig configures NewPageCeremony.
type PageCeremonyConfig struct {
	// Node is the serving node. Required.
	Node PageNode
	// Board is the registration board the node's ceremonies are opened on; the same one the node uses. Required.
	Board *Board
	// Clock stamps the recovery nonce. Required.
	Clock Clock
	// Rand is the source of request ids and recovery nonces. Required.
	Rand io.Reader
}

// maxPageRuns bounds the ceremonies in flight; the oldest is dropped.
const maxPageRuns = 64

type pageRun struct {
	node, tab  string
	generation uint32
	built      *entry.Entry
}

// PageCeremony runs the page path's ceremonies. Safe for concurrent use.
type PageCeremony struct {
	cfg   PageCeremonyConfig
	mu    sync.Mutex
	runs  map[string]*pageRun
	order []string
}

// Errors of the page ceremony. The page is told only that it was refused.
var (
	ErrPageRefused = errors.New("recovery: the page ceremony was refused")
	ErrPageKeys    = errors.New("recovery: the new sheet keys are malformed")
)

// NewPageCeremony checks cfg.
func NewPageCeremony(cfg PageCeremonyConfig) (*PageCeremony, error) {
	if cfg.Node == nil || cfg.Board == nil || cfg.Clock == nil || cfg.Rand == nil {
		return nil, ErrMissingDep
	}
	return &PageCeremony{cfg: cfg, runs: map[string]*pageRun{}}, nil
}

// Head returns the household and the active generation, which the page needs to derive the old sheet key.
func (p *PageCeremony) Head() (string, uint32, error) { return p.cfg.Node.Head() }

// Open opens a ceremony for clientNode and tab after the signing route redeemed a recovery credential for
// generation. It returns the ceremony id and the sheet-recover-register challenge.
func (p *PageCeremony) Open(generation uint32, clientNode, tab string) (string, []byte, error) {
	household, active, err := p.cfg.Node.Head()
	if err != nil {
		return "", nil, err
	}
	if generation != active || !validField(clientNode) || !validField(tab) {
		return "", nil, ErrPageRefused
	}
	reqID, err := randomHex(p.cfg.Rand, 16)
	if err != nil {
		return "", nil, err
	}
	cer, err := p.cfg.Node.OpenCeremony(CeremonyRequest{RequestID: "page-" + reqID, Household: household, Generation: generation})
	if err != nil {
		return "", nil, err
	}
	chal, err := p.cfg.Board.Challenge(cer.Token, clientNode, tab)
	if err != nil {
		return "", nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.runs[cer.Token] = &pageRun{node: clientNode, tab: tab, generation: generation}
	p.order = append(p.order, cer.Token)
	for len(p.runs) > maxPageRuns && len(p.order) > 0 {
		delete(p.runs, p.order[0])
		p.order = p.order[1:]
	}
	return cer.Token, chal, nil
}

func (p *PageCeremony) run(id, clientNode, tab string) *pageRun {
	r := p.runs[id]
	if r == nil || r.node != clientNode || r.tab != tab {
		return nil
	}
	return r
}

// Register verifies the page's passkey registration and builds the unsigned sheet.recover that rotates to the new
// sheet keys the page derived. It returns the entry as JSON for the page to check and sign.
func (p *PageCeremony) Register(ctx context.Context, id, clientNode, tab, deviceTag string, clientDataJSON, attestationObject, newSignPub, newAgeRecipient []byte) ([]byte, error) {
	p.mu.Lock()
	r := p.run(id, clientNode, tab)
	if r == nil || r.built != nil {
		p.mu.Unlock()
		return nil, ErrPageRefused
	}
	p.mu.Unlock()
	if len(newSignPub) != ed25519.PublicKeySize || len(newAgeRecipient) != 32 {
		p.drop(id)
		return nil, ErrPageKeys
	}
	if _, err := p.cfg.Board.Register(id, clientNode, tab, deviceTag, clientDataJSON, attestationObject); err != nil {
		p.drop(id)
		return nil, err
	}
	reg, err := p.cfg.Node.AwaitRegistration(ctx, id)
	if err != nil {
		p.drop(id)
		return nil, err
	}
	act, err := p.cfg.Node.ActiveSheet()
	if err != nil || act.Generation != r.generation {
		p.drop(id)
		return nil, ErrPageRefused
	}
	nonce, err := recoveryNonce(p.cfg.Clock(), p.cfg.Rand)
	if err != nil {
		p.drop(id)
		return nil, err
	}
	e, err := BuildRecoverUnsigned(act, reg, nonce, newSignPub, newAgeRecipient)
	if err != nil {
		p.drop(id)
		return nil, err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		p.drop(id)
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if r = p.run(id, clientNode, tab); r == nil {
		return nil, ErrPageRefused
	}
	r.built = &e
	return raw, nil
}

// Sign attaches the page's Ed25519 signature by the old sheet key to the entry Register built and commits it. The
// ceremony ends either way.
func (p *PageCeremony) Sign(id, clientNode, tab string, sig []byte) (uint64, error) {
	p.mu.Lock()
	r := p.run(id, clientNode, tab)
	if r != nil {
		delete(p.runs, id)
	}
	p.mu.Unlock()
	if r == nil || r.built == nil || len(sig) != ed25519.SignatureSize {
		return 0, ErrPageRefused
	}
	e := *r.built
	e.Signatures = []entry.Signature{{Signer: e.Signer, Alg: entry.AlgEd25519, Sig: append([]byte{}, sig...)}}
	return p.cfg.Node.Submit(e)
}

func (p *PageCeremony) drop(id string) {
	p.mu.Lock()
	delete(p.runs, id)
	p.mu.Unlock()
}

// BuildRecoverUnsigned builds the sheet.recover from the active sheet's envelope and the registered passkey,
// rotating to the given new sheet public keys. The terminal path signs it with the old sheet key in process; the page
// path signs it in the browser.
func BuildRecoverUnsigned(cur Active, reg Registration, nonce string, newSignPub, newAgeRecipient []byte) (entry.Entry, error) {
	body := fold.SheetRecoverBody{
		Generation:           cur.Generation,
		RecoveryNonce:        nonce,
		PreviousRecoveryHash: cur.RecoveryHead,
		Credential: fold.RecoveryCredential{
			ID:      reg.CredentialID,
			PubCOSE: append([]byte{}, reg.CredPub...),
			Alg:     reg.Alg,
		},
		Device: reg.Device,
		NewSheet: &fold.SheetSpec{
			Generation:   cur.Generation + 1,
			SignPub:      append([]byte{}, newSignPub...),
			AgeRecipient: append([]byte{}, newAgeRecipient...),
		},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return entry.Entry{}, fmt.Errorf("%w: body", ErrSign)
	}
	e := entry.Entry{
		V:              1,
		Kind:           fold.KindSheetRecover,
		Household:      cur.Household,
		Signer:         entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(cur.SignPub)},
		SignerSeq:      cur.SignerSeq,
		PrevSignerHash: cur.PrevSignerHash,
		Parents:        append([]string{}, cur.Parents...),
		Body:           raw,
	}
	if cur.Admission != nil {
		a := *cur.Admission
		a.Parents = append([]string{}, a.Parents...)
		e.Admission = &a
	}
	return e, nil
}
