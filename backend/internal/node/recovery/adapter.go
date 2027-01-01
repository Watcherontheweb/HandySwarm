package recovery

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// Committer is the node's commit path and live fold. *api.LogCommitter satisfies it.
type Committer interface {
	Commit(e entry.Entry) (hash string, pos uint64, err error)
	State() *fold.State
}

// NodeAdapterConfig is everything the production NodeAPI uses.
type NodeAdapterConfig struct {
	// Context ends AwaitCredential (the terminal's Ctrl-C). Nil means context.Background().
	Context context.Context
	// Log is the authority log; the next sheet envelope is read from it. Required.
	Log *authlog.Log
	// Committer commits the signed entry and holds the live fold. Required.
	Committer Committer
	// Admitter, when set, issues the admission ticket the entry carries; the committer countersigns it.
	Admitter *authlog.Admitter
	// Tokens issues the single-use ceremony tokens. Required.
	Tokens *TokenStore
	// Board carries the page's registration to AwaitCredential; the signing route feeds it. Required.
	Board *Board
	// CeremonyBase is the https address of the registration page on the signing hostname, without a fragment.
	// Required.
	CeremonyBase string
}

// NodeAdapter is the production NodeAPI over the in-process node.
type NodeAdapter struct{ cfg NodeAdapterConfig }

var _ NodeAPI = (*NodeAdapter)(nil)

// ErrNoHousehold reports a node whose fold holds no genesis yet.
var ErrNoHousehold = errors.New("recovery: the node holds no household")

// NewNodeAdapter checks cfg and returns the adapter.
func NewNodeAdapter(cfg NodeAdapterConfig) (*NodeAdapter, error) {
	if cfg.Log == nil || cfg.Committer == nil || cfg.Tokens == nil || cfg.Board == nil {
		return nil, ErrMissingDep
	}
	if _, err := CeremonyURL(cfg.CeremonyBase, strings.Repeat("0", 2*TokenBytes)); err != nil {
		return nil, err
	}
	if cfg.Context == nil {
		cfg.Context = context.Background()
	}
	return &NodeAdapter{cfg: cfg}, nil
}

// ActiveSheet implements NodeAPI from the live fold and the authority log.
func (a *NodeAdapter) ActiveSheet() (Active, error) {
	st := a.cfg.Committer.State()
	if st == nil || st.Household == "" || len(st.Sheet.SignPub) == 0 {
		return Active{}, ErrNoHousehold
	}
	signer := entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(st.Sheet.SignPub)}
	env, err := a.cfg.Log.NextEnvelope(signer)
	if err != nil {
		return Active{}, err
	}
	act := Active{
		Household:      st.Household,
		Generation:     st.Sheet.Generation,
		SignPub:        append([]byte{}, st.Sheet.SignPub...),
		RecoveryHead:   fold.RecoveryChainHead(st),
		LegacyInitial:  legacyInitialSheet(st),
		Parents:        env.Parents,
		SignerSeq:      env.SignerSeq,
		PrevSignerHash: env.PrevSignerHash,
	}
	if a.cfg.Admitter != nil {
		tk, err := a.cfg.Admitter.IssueTicket()
		if err != nil {
			return Active{}, err
		}
		act.Admission = &entry.Admission{Node: tk.Node, Parents: tk.Parents, CheckpointSeq: tk.CheckpointSeq, Nonce: tk.Nonce}
	}
	return act, nil
}

// Head returns the household and the active sheet generation of the live fold.
func (a *NodeAdapter) Head() (string, uint32, error) {
	st := a.cfg.Committer.State()
	if st == nil || st.Household == "" || len(st.Sheet.SignPub) == 0 {
		return "", 0, ErrNoHousehold
	}
	return st.Household, st.Sheet.Generation, nil
}

// PendingNew implements NodeAPI. The fold has no pending sheet generation: sheet.rotate and sheet.recover move
// the generation in one entry. It answers false.
func (a *NodeAdapter) PendingNew() (bool, error) { return false, nil }

// OpenCeremony implements NodeAPI: a token bound to req.RequestID, recorded on the board, in the fragment of the
// registration page's address. A request for another household or generation is refused.
func (a *NodeAdapter) OpenCeremony(req CeremonyRequest) (Ceremony, error) {
	st := a.cfg.Committer.State()
	if st == nil || st.Household == "" {
		return Ceremony{}, ErrNoHousehold
	}
	if req.Household != st.Household {
		return Ceremony{}, ErrWrongHousehold
	}
	if req.Generation != st.Sheet.Generation {
		return Ceremony{}, ErrWrongGeneration
	}
	tok, err := a.cfg.Tokens.Issue(req.RequestID)
	if err != nil {
		return Ceremony{}, err
	}
	if err := a.cfg.Board.Open(tok, req); err != nil {
		return Ceremony{}, err
	}
	u, err := CeremonyURL(a.cfg.CeremonyBase, tok)
	if err != nil {
		return Ceremony{}, err
	}
	return Ceremony{Token: tok, URL: u}, nil
}

// AwaitCredential implements NodeAPI: it blocks on the board until the page registered or the ceremony was refused,
// or the adapter's context ends.
func (a *NodeAdapter) AwaitCredential(token string) (Registration, error) {
	return a.cfg.Board.Await(a.cfg.Context, token)
}

// AwaitRegistration is AwaitCredential under the caller's context: the node socket handler passes its request
// context, so the terminal hanging up (Ctrl-C) ends the wait.
func (a *NodeAdapter) AwaitRegistration(ctx context.Context, token string) (Registration, error) {
	return a.cfg.Board.Await(ctx, token)
}

// Submit implements NodeAPI through the committer.
func (a *NodeAdapter) Submit(e entry.Entry) (uint64, error) {
	_, pos, err := a.cfg.Committer.Commit(e)
	return pos, err
}

func legacyInitialSheet(st *fold.State) bool {
	if st.Sheet.Generation != 2 {
		return false
	}
	g := st.SheetHistory["2"]
	return g != nil && g.Status == fold.SheetActive && string(g.Wraps) == "\""+fold.LegacyBackupWords+"\""
}
