package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/expiry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/peer"
)

// RecoverSheetPath is plan 3.2's one signing-listener POST that needs no
// credential: the page proves it holds the sheet key by signing a node nonce.
// The words and the seed never reach the node.
const RecoverSheetPath = "/recover/sheet/start"

const (
	// recoverSheetMaxBody caps the request body of RecoverSheetPath.
	recoverSheetMaxBody = 8 * 1024
	// RecoverSheetProofDomain labels the tuple the page signs.
	RecoverSheetProofDomain = "skein-sheet-recover-v1"

	recoverNonceBytes      = 32
	recoverCredentialBytes = 32
	maxTabSessionIDLen     = 128
	// maxOutstandingNonces bounds the nonce table; the oldest is dropped.
	maxOutstandingNonces = 1024
)

// SheetHead is the sheet as folded at the head. Every call is a state read.
type SheetHead interface {
	// ActiveSheetGeneration returns the active sheet generation.
	ActiveSheetGeneration() (uint32, error)
	// SheetGeneration returns the signing key and status of generation g;
	// ok is false for a generation the head does not know.
	SheetGeneration(g uint32) (pub ed25519.PublicKey, status string, ok bool, err error)
}

// FoldSheetHead reads the sheet from the fold state that state returns.
func FoldSheetHead(state func() *fold.State) SheetHead { return foldSheetHead{state: state} }

type foldSheetHead struct{ state func() *fold.State }

var errNoHead = errors.New("signing: no fold head")

func (f foldSheetHead) head() (*fold.State, error) {
	if f.state == nil {
		return nil, errNoHead
	}
	st := f.state()
	if st == nil {
		return nil, errNoHead
	}
	return st, nil
}

func (f foldSheetHead) ActiveSheetGeneration() (uint32, error) {
	st, err := f.head()
	if err != nil {
		return 0, err
	}
	return st.Sheet.Generation, nil
}

func (f foldSheetHead) SheetGeneration(g uint32) (ed25519.PublicKey, string, bool, error) {
	st, err := f.head()
	if err != nil {
		return nil, "", false, err
	}
	if rec := st.SheetHistory[strconv.FormatUint(uint64(g), 10)]; rec != nil {
		return append(ed25519.PublicKey{}, rec.SignPub...), rec.Status, true, nil
	}
	// Before the first sheet entry the genesis generation has no record.
	if g == st.Sheet.Generation && len(st.Sheet.SignPub) > 0 {
		return append(ed25519.PublicKey{}, st.Sheet.SignPub...), fold.SheetActive, true, nil
	}
	return nil, "", false, nil
}

// SheetSigVerifier checks the page's proof signature.
type SheetSigVerifier interface {
	Verify(pub ed25519.PublicKey, msg, sig []byte) bool
}

type ed25519SheetVerifier struct{}

func (ed25519SheetVerifier) Verify(pub ed25519.PublicKey, msg, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, msg, sig)
}

// RecoverSheetProofBytes returns the bytes the page signs: the canonical JSON
// array [RecoverSheetProofDomain, tab_session_id, generation, node_nonce].
func RecoverSheetProofBytes(tabSessionID string, generation uint32, nodeNonce string) ([]byte, error) {
	return canon.Marshal([]any{RecoverSheetProofDomain, tabSessionID, generation, nodeNonce})
}

// RecoverSheetConfig configures the sheet recovery route.
type RecoverSheetConfig struct {
	// Head is the sheet at the fold head. Required.
	Head SheetHead
	// Verifier checks the proof; nil means Ed25519.
	Verifier SheetSigVerifier
	// Delay records failures per peer; nil gets a fresh one.
	Delay *peer.FailureDelay
	// Sleep waits the failure delay; nil does not wait.
	Sleep peer.Sleeper
	// Clock returns Unix milliseconds. Required.
	Clock func() int64
	// Rand is the source of nonces and credentials. Required.
	Rand io.Reader
	// TTLMs is the power-removing lifetime of a nonce and of a credential,
	// normally Policy.SigningRequestTTLMs; 0 means no time limit.
	TTLMs int64
}

type recoverNonce struct {
	tab        string
	node       string
	generation uint32
	issuedMs   int64
	limit      expiry.Limit
}

type recoverCredential struct {
	tab        string
	node       string
	generation uint32
	issuedMs   int64
	limit      expiry.Limit
}

// RecoverSheet is the state of the sheet recovery route: single-use nonces
// bound to a tab and a peer, and the recovery credentials it issued. A
// recovery credential serves the sheet.recover ceremony only; the signing
// request Store never sees it. Safe for concurrent use.
type RecoverSheet struct {
	mu       sync.Mutex
	cfg      RecoverSheetConfig
	latestMs int64
	nonces   map[string]*recoverNonce
	order    []string
	creds    map[string]*recoverCredential
}

// ErrRecoverSheetConfig reports a missing required dependency.
var ErrRecoverSheetConfig = errors.New("signing: sheet recovery needs a head, a clock and a random source")

// NewRecoverSheet returns the route state.
func NewRecoverSheet(cfg RecoverSheetConfig) (*RecoverSheet, error) {
	if cfg.Head == nil || cfg.Clock == nil || cfg.Rand == nil {
		return nil, ErrRecoverSheetConfig
	}
	if cfg.Verifier == nil {
		cfg.Verifier = ed25519SheetVerifier{}
	}
	if cfg.Delay == nil {
		cfg.Delay = peer.NewFailureDelay()
	}
	if cfg.TTLMs < 0 {
		cfg.TTLMs = 0
	}
	return &RecoverSheet{cfg: cfg, nonces: map[string]*recoverNonce{}, creds: map[string]*recoverCredential{}}, nil
}

// nowLocked is the latest clock reading seen; it never goes back, so a clock
// that steps back cannot revive anything a later reading ended.
func (rs *RecoverSheet) nowLocked() int64 {
	if t := rs.cfg.Clock(); t > rs.latestMs {
		rs.latestMs = t
	}
	return rs.latestMs
}

func (rs *RecoverSheet) limitLocked(now int64) expiry.Limit {
	if rs.cfg.TTLMs == 0 {
		return expiry.Limit{}
	}
	return expiry.Limit{NotAfterMs: now + rs.cfg.TTLMs}
}

// RedeemCredential spends a recovery credential for the sheet.recover
// ceremony of clientNode and tab, once. It returns the generation the page
// proved.
func (rs *RecoverSheet) RedeemCredential(credential, clientNode, tab string) (uint32, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	c := rs.creds[credential]
	if c == nil || credential == "" {
		return 0, ErrNoCredential
	}
	if expiry.Expired(c.limit, rs.nowLocked(), c.issuedMs) {
		delete(rs.creds, credential)
		return 0, ErrNoCredential
	}
	if !equalString(c.node, clientNode) || !equalString(c.tab, tab) {
		return 0, ErrNoCredential
	}
	delete(rs.creds, credential)
	return c.generation, nil
}

func equalString(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// recoverSheetRequest is the only body RecoverSheetPath accepts. It has no
// field for words, a seed or a key, and unknown fields are refused.
type recoverSheetRequest struct {
	Phase        string  `json:"phase"`
	TabSessionID string  `json:"tab_session_id"`
	Generation   *uint32 `json:"generation,omitempty"`
	NodeNonce    string  `json:"node_nonce,omitempty"`
	Sig          string  `json:"sig,omitempty"`
}

type recoverNonceResponse struct {
	Generation uint32 `json:"generation"`
	NodeNonce  string `json:"node_nonce"`
}

// serve handles RecoverSheetPath from the signing handler's route. It runs
// below peer.Require and the host guard, so the caller is identified and the
// bucket has allowed the request; nothing before that point decodes, reads the
// head or touches a key.
func (rs *RecoverSheet) serve(rw http.ResponseWriter, r *http.Request) {
	node := peer.PeerFrom(r.Context()).NodeID
	if node == "" {
		writeJSONError(rw, http.StatusForbidden, "forbidden")
		return
	}
	rs.cfg.Delay.Wait(node, rs.cfg.Sleep)

	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, recoverSheetMaxBody))
	if err != nil {
		rs.fail(rw, node, http.StatusRequestEntityTooLarge)
		return
	}
	var req recoverSheetRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		rs.fail(rw, node, http.StatusBadRequest)
		return
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		rs.fail(rw, node, http.StatusBadRequest)
		return
	}
	if req.TabSessionID == "" || len(req.TabSessionID) > maxTabSessionIDLen {
		rs.fail(rw, node, http.StatusBadRequest)
		return
	}
	switch req.Phase {
	case "nonce":
		if req.Generation != nil || req.NodeNonce != "" || req.Sig != "" {
			rs.fail(rw, node, http.StatusBadRequest)
			return
		}
		rs.serveNonce(rw, node, req.TabSessionID)
	case "prove":
		rs.serveProve(rw, node, req)
	default:
		rs.fail(rw, node, http.StatusBadRequest)
	}
}

func (rs *RecoverSheet) serveNonce(rw http.ResponseWriter, node, tab string) {
	gen, err := rs.cfg.Head.ActiveSheetGeneration()
	if err != nil {
		writeJSONError(rw, http.StatusServiceUnavailable, "unavailable")
		return
	}
	raw := make([]byte, recoverNonceBytes)
	if _, err := io.ReadFull(rs.cfg.Rand, raw); err != nil {
		writeJSONError(rw, http.StatusServiceUnavailable, "unavailable")
		return
	}
	nonce := hex.EncodeToString(raw)
	rs.mu.Lock()
	now := rs.nowLocked()
	rs.nonces[nonce] = &recoverNonce{tab: tab, node: node, generation: gen, issuedMs: now, limit: rs.limitLocked(now)}
	rs.order = append(rs.order, nonce)
	for len(rs.nonces) > maxOutstandingNonces && len(rs.order) > 0 {
		delete(rs.nonces, rs.order[0])
		rs.order = rs.order[1:]
	}
	rs.mu.Unlock()
	writeJSON(rw, http.StatusOK, recoverNonceResponse{Generation: gen, NodeNonce: nonce})
}

func (rs *RecoverSheet) serveProve(rw http.ResponseWriter, node string, req recoverSheetRequest) {
	sig, err := base64.StdEncoding.DecodeString(req.Sig)
	if req.Generation == nil || len(req.NodeNonce) != 2*recoverNonceBytes || err != nil || len(sig) != ed25519.SignatureSize {
		rs.fail(rw, node, http.StatusBadRequest)
		return
	}
	gen := *req.Generation

	// Any presentation uses the nonce up, whatever comes next.
	rs.mu.Lock()
	n := rs.nonces[req.NodeNonce]
	delete(rs.nonces, req.NodeNonce)
	now := rs.nowLocked()
	rs.mu.Unlock()
	if n == nil || expiry.Expired(n.limit, now, n.issuedMs) ||
		!equalString(n.tab, req.TabSessionID) || !equalString(n.node, node) || n.generation != gen {
		rs.fail(rw, node, http.StatusForbidden)
		return
	}

	active, err := rs.cfg.Head.ActiveSheetGeneration()
	if err != nil || gen != active {
		// Older (revoked or retired), newer or unknown generations.
		rs.fail(rw, node, http.StatusForbidden)
		return
	}
	pub, status, ok, err := rs.cfg.Head.SheetGeneration(gen)
	if err != nil || !ok || status != fold.SheetActive || len(pub) != ed25519.PublicKeySize {
		rs.fail(rw, node, http.StatusForbidden)
		return
	}
	msg, err := RecoverSheetProofBytes(req.TabSessionID, gen, req.NodeNonce)
	if err != nil || !rs.cfg.Verifier.Verify(pub, msg, sig) {
		rs.fail(rw, node, http.StatusForbidden)
		return
	}

	raw := make([]byte, recoverCredentialBytes)
	if _, err := io.ReadFull(rs.cfg.Rand, raw); err != nil {
		writeJSONError(rw, http.StatusServiceUnavailable, "unavailable")
		return
	}
	cred := hex.EncodeToString(raw)
	rs.mu.Lock()
	now = rs.nowLocked()
	rs.creds[cred] = &recoverCredential{tab: req.TabSessionID, node: node, generation: gen, issuedMs: now, limit: rs.limitLocked(now)}
	rs.mu.Unlock()
	rs.cfg.Delay.Reset(node)
	writeJSON(rw, http.StatusOK, exchangeResponse{Credential: cred})
}

// fail records the failure for the peer's bounded delay and answers with no
// detail. Nothing is logged: no line may carry a request field.
func (rs *RecoverSheet) fail(rw http.ResponseWriter, node string, status int) {
	rs.cfg.Delay.Record(node)
	msg := "refused"
	if status == http.StatusRequestEntityTooLarge {
		msg = "request body too large"
	} else if status == http.StatusBadRequest {
		msg = "bad request body"
	}
	writeJSONError(rw, status, msg)
}
