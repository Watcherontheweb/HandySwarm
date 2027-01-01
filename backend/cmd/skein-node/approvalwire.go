// Gate 12 approval engine wiring: mounts /v1/approvals/* on skein-node.
//
// It wires the fixed risk tier table with signed admin widenings
// (approvaltier), the plain-fact rules engine, the injection-safe
// plain-language card builder, per-task batching, the per-task ask rate cap,
// signed human direction grants, the optional judge and Silent Council
// (tighten-only by default) and the local-only decision journal
// (approvalctx). Reads need any valid session proof-of-possession; every
// mutation needs a co-owner+ human session, and every signed change also
// needs the human's own Ed25519 signature over the change. The node never
// signs for the user. Judge and council members are local loopback model
// endpoints only; any other endpoint is refused.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"

	"os"
	"path/filepath"
	"skeinworks/shim/internal/node/session"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/approvalctx"
	"skeinworks/shim/internal/node/approvaltier"
	"skeinworks/shim/internal/node/fold"
)

const (
	approvalPrefix  = "/v1/approvals"
	approvalMaxBody = 256 << 10
	approvalMaxResp = 64 << 10

	approvalBatchDomain = "skein-approval-batch-decision-v1"
)

// approvalMethodRules is the node default: the fixed rules decide and no model
// is consulted until an admin signs a switch to the judge or the council.
const approvalMethodRules = approvalctx.JudgeMethodRulesOnly

// ---------------------------------------------------------------------------
// Persisted shapes
// ---------------------------------------------------------------------------

type approvalKeyEntry struct {
	Principal string `json:"principal"`
	PublicKey string `json:"public_key"` // base64 (raw URL or standard) Ed25519 public key
}

type approvalWidenOp struct {
	Op        string `json:"op"`
	Point     string `json:"point"`
	Action    string `json:"action"`
	Principal string `json:"principal"`
	Origin    string `json:"origin"`
	Signature string `json:"signature"`
}

type approvalDirScope struct {
	Kind      string   `json:"kind"`
	TaskID    string   `json:"task_id"`
	ProjectID string   `json:"project_id"`
	Tool      string   `json:"tool"`
	Paths     []string `json:"paths"`
	Domain    string   `json:"domain"`
}

type approvalDirCard struct {
	ID        string   `json:"id"`
	Tool      string   `json:"tool"`
	Tier      string   `json:"tier"`
	TaskID    string   `json:"task_id"`
	ProjectID string   `json:"project_id"`
	Paths     []string `json:"paths"`
	Domain    string   `json:"domain"`
	Tainted   bool     `json:"tainted"`
}

type approvalDirOp struct {
	Op        string            `json:"op"`
	Card      *approvalDirCard  `json:"card,omitempty"`
	Scope     *approvalDirScope `json:"scope,omitempty"`
	Principal string            `json:"principal"`
	Origin    string            `json:"origin"`
	Signature string            `json:"signature"`
	GrantID   string            `json:"grant_id,omitempty"`
	TaskID    string            `json:"task_id,omitempty"`
	ProjectID string            `json:"project_id,omitempty"`
	Started   bool              `json:"started,omitempty"`
}

type approvalSettingsFile struct {
	Method           string              `json:"method"`
	MethodBy         string              `json:"method_by"`
	AskCap           int                 `json:"ask_cap"`
	AskCapBy         string              `json:"ask_cap_by"`
	ModelMayApprove  bool                `json:"model_may_approve"`
	JudgeEndpoint    string              `json:"judge_endpoint"`
	CouncilEndpoints []approvalCouncilEP `json:"council_endpoints"`
}

type approvalCouncilEP struct {
	ID       string `json:"id"`
	Family   string `json:"family"`
	Endpoint string `json:"endpoint"`
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

type approvalWiring struct {
	state func() *fold.State
	sess  gate89Session
	dir   string
	now   func() time.Time

	mu        sync.Mutex
	keyMu     sync.RWMutex
	keys      map[string]ed25519.PublicKey
	table     *approvaltier.Table
	widenOps  []approvalWidenOp
	board     *approvalctx.BatchBoard
	cards     map[string]approvalctx.Card // ask id -> card
	asks      map[string]approvalAskMeta  // ask id -> facts
	counter   *approvalctx.Counter
	dirs      *approvalctx.DirectionRegistry
	dirOps    []approvalDirOp
	authority *approvalctx.Authority
	settings  *approvalctx.Settings
	method    approvalctx.JudgeMethod
	journal   *approvalctx.Journal
	jlog      []approvalctx.DecisionRecord

	judgeEP   string
	councilEP []approvalCouncilEP
	client    *http.Client
	desktop   func() *desktopRoutes
}

type approvalAskMeta struct {
	TaskID string           `json:"task_id"`
	Action string           `json:"action"`
	Tier   approvalctx.Tier `json:"tier"`
}

type approvalBatchesFile struct {
	Pending []approvalctx.BatchAsk      `json:"pending"`
	Records []approvalctx.BatchRecord   `json:"records"`
	Cards   map[string]approvalctx.Card `json:"cards"`
	Asks    map[string]approvalAskMeta  `json:"asks"`
}

func registerApprovals(p *nodeProc, stateDir string) error {
	if p == nil || p.api == nil || p.committer == nil {
		return errors.New("skein-node: no node API to mount /v1/approvals routes on")
	}
	dir := ""
	if strings.TrimSpace(stateDir) != "" {
		dir = filepath.Join(stateDir, "approvals")
	}
	aw, err := openApprovalWiring(dir)
	if err != nil {
		return err
	}
	aw.state = p.committer.State
	aw.sess = &nodePending{state: p.committer.State, signIns: p.signIns}
	aw.desktop = func() *desktopRoutes {
		if p.desktop != nil {
			return p.desktop
		}
		if strings.TrimSpace(stateDir) != "" {
			return newDesktopRoutes(p, stateDir, http.NotFoundHandler())
		}
		return nil
	}
	if err := api.Mount(p.api, approvalPrefix, aw); err != nil {
		return err
	}
	p.approvals = aw
	return nil
}

func openApprovalWiring(dir string) (*approvalWiring, error) {
	aw := &approvalWiring{
		dir:      dir,
		now:      time.Now,
		keys:     map[string]ed25519.PublicKey{},
		board:    approvalctx.NewBatchBoard(),
		cards:    map[string]approvalctx.Card{},
		asks:     map[string]approvalAskMeta{},
		counter:  approvalctx.NewCounter(),
		settings: approvalctx.NewSettings(),
		method:   approvalMethodRules,
		journal:  approvalctx.NewJournal(),
		client:   approvalLoopbackClient(),
	}
	aw.table = approvaltier.New(aw.adminKey)
	aw.dirs = approvalctx.NewDirectionRegistry(aw.humanKey)
	aw.authority = approvalctx.NewAuthority(aw.adminKey)
	aw.counter.SetAdminKeys(aw.adminKey)
	aw.journal.SetAdmins(aw.isAdmin)
	if dir == "" {
		return aw, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("skein-node: approvals state directory: %w", err)
	}
	aw.load()
	return aw, nil
}

func (a *approvalWiring) Close() {}

func approvalDecodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.RawURLEncoding.Strict().DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.StdEncoding.Strict().DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.Strict().DecodeString(s)
}

func (a *approvalWiring) load() {
	var keys []approvalKeyEntry
	if benchReadJSON(filepath.Join(a.dir, "keys.json"), &keys) {
		for _, k := range keys {
			if b, err := approvalDecodeKey(k.PublicKey); err == nil && len(b) == ed25519.PublicKeySize && k.Principal != "" {
				a.keys[k.Principal] = ed25519.PublicKey(b)
			}
		}
	}
	var sf approvalSettingsFile
	if benchReadJSON(filepath.Join(a.dir, "settings.json"), &sf) {
		if approvalctx.KnownMethod(approvalctx.JudgeMethod(sf.Method)) {
			a.method = approvalctx.JudgeMethod(sf.Method)
		}
		if sf.AskCap > 0 {
			if c, err := approvalctx.NewCounterWithCap(sf.AskCap); err == nil {
				c.SetAdminKeys(a.adminKey)
				a.counter = c
			}
		}
		if sf.JudgeEndpoint != "" {
			if _, err := benchLoopbackURL(sf.JudgeEndpoint); err == nil {
				a.judgeEP = sf.JudgeEndpoint
			}
		}
		for _, ep := range sf.CouncilEndpoints {
			if _, err := benchLoopbackURL(ep.Endpoint); err == nil {
				a.councilEP = append(a.councilEP, ep)
			}
		}
	}
	var wops []approvalWidenOp
	if benchReadJSON(filepath.Join(a.dir, "widenings.json"), &wops) {
		for _, op := range wops {
			if a.applyWiden(op) == nil {
				a.widenOps = append(a.widenOps, op)
			}
		}
	}
	var dops []approvalDirOp
	if benchReadJSON(filepath.Join(a.dir, "directions.json"), &dops) {
		for _, op := range dops {
			if a.replayDirection(op) {
				a.dirOps = append(a.dirOps, op)
			}
		}
	}
	var recs []approvalctx.DecisionRecord
	if benchReadJSON(filepath.Join(a.dir, "journal.json"), &recs) {
		for _, r := range recs {
			if _, err := a.journal.Log(r); err == nil {
				a.jlog = append(a.jlog, r)
			}
		}
	}
	var bf approvalBatchesFile
	if benchReadJSON(filepath.Join(a.dir, "pending_batches.json"), &bf) {
		a.board.Restore(bf.Pending, bf.Records)
		if bf.Cards != nil {
			a.cards = bf.Cards
		}
		if bf.Asks != nil {
			a.asks = bf.Asks
		}
	}
}

func (a *approvalWiring) saveBatchesLocked() {
	a.saveJSON("pending_batches.json", approvalBatchesFile{
		Pending: a.board.Pending(),
		Records: a.board.Records(),
		Cards:   a.cards,
		Asks:    a.asks,
	})
}

func (a *approvalWiring) saveJSON(name string, v any) {
	if a.dir == "" {
		return
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return
	}
	_ = benchWriteAtomic(filepath.Join(a.dir, name), append(raw, '\n'))
}

func (a *approvalWiring) saveSettingsLocked() {
	a.saveJSON("settings.json", approvalSettingsFile{
		Method: string(a.method), AskCap: a.counter.Cap(),
		JudgeEndpoint: a.judgeEP, CouncilEndpoints: a.councilEP,
	})
}

// ---------------------------------------------------------------------------
// Keys and roles
// ---------------------------------------------------------------------------

// humanKey returns the Ed25519 approval key held for a human principal.
func (a *approvalWiring) humanKey(principal string) (ed25519.PublicKey, bool) {
	a.keyMu.RLock()
	k, ok := a.keys[principal]
	a.keyMu.RUnlock()
	if !ok {
		return nil, false
	}
	if st := a.stateOf(); st != nil {
		if p := st.Principals[principal]; p != nil && p.AccountType != "" && p.AccountType != fold.AccountHuman {
			return nil, false
		}
	}
	return k, true
}

// adminKey returns the key only for a co-owner+ human principal.
func (a *approvalWiring) adminKey(principal string) (ed25519.PublicKey, bool) {
	if !a.isAdmin(principal) {
		return nil, false
	}
	return a.humanKey(principal)
}

func (a *approvalWiring) stateOf() *fold.State {
	if a.state == nil {
		return nil
	}
	return a.state()
}

func (a *approvalWiring) isAdmin(principal string) bool {
	st := a.stateOf()
	if st == nil {
		return false
	}
	if p := st.Principals[principal]; p != nil && p.AccountType != "" && p.AccountType != fold.AccountHuman {
		return false
	}
	r := rankOf(st, principal)
	return r != "" && fold.RankAtLeast(r, fold.RankCoOwner)
}

// ---------------------------------------------------------------------------
// Loopback-only model client
// ---------------------------------------------------------------------------

func approvalLoopbackClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if host == "localhost" {
				host = "127.0.0.1"
			} else if !benchLoopbackHost(host) {
				return nil, errors.New("approvals: non-loopback dial refused")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
		},
	}
	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("approvals: redirects refused")
		},
	}
}

// askEndpoint posts a redacted review request to a loopback model endpoint.
func (a *approvalWiring) askEndpoint(ctx context.Context, endpoint string, payload any) ([]byte, error) {
	u, err := benchLoopbackURL(endpoint)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, approvalMaxResp+1))
	if err != nil || len(raw) > approvalMaxResp || resp.StatusCode != http.StatusOK {
		return nil, errors.New("approvals: reviewer answer unreadable")
	}
	return raw, nil
}

// approvalJudge asks one local judge model.
type approvalJudge struct {
	a        *approvalWiring
	endpoint string
	verdict  string
}

func (j *approvalJudge) Review(ctx context.Context, act approvalctx.Action, c approvalctx.Context, t approvalctx.Tier) (approvalctx.Answer, error) {
	raw, err := j.a.askEndpoint(ctx, j.endpoint, map[string]any{
		"framing": approvalctx.CouncilFraming,
		"tool":    approvalctx.SafeField(act.Tool),
		"task_id": approvalctx.SafeField(c.TaskID),
		"writes":  act.Writes, "sends": act.Sends, "network": act.Network,
		"in_scope": act.InScope, "tier": t.String(),
	})
	if err != nil {
		return approvalctx.Answer{}, err
	}
	var ans approvalctx.Answer
	if err := json.Unmarshal(raw, &ans); err != nil {
		return approvalctx.Answer{}, err
	}
	j.verdict = "deny"
	if ans.Allow {
		j.verdict = "allow"
	}
	return ans, nil
}

// approvalMember asks one local council member. Members never see each other.
type approvalMember struct {
	a        *approvalWiring
	endpoint string
}

func (m approvalMember) Ask(ctx context.Context, in approvalctx.CouncilInput) (approvalctx.CouncilVerdict, error) {
	raw, err := m.a.askEndpoint(ctx, m.endpoint, map[string]any{"framing": in.Framing, "request": in.Request, "facts": in.Facts})
	if err != nil {
		return approvalctx.CouncilVerdict{}, err
	}
	var v struct {
		Vote   string `json:"vote"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return approvalctx.CouncilVerdict{}, err
	}
	return approvalctx.CouncilVerdict{Vote: approvalctx.CouncilVoteKind(v.Vote), Reason: v.Reason}, nil
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

func (a *approvalWiring) verifyPoPValues(method, path, sid, nonce, sigB64 string) (string, error) {
	if a.sess == nil {
		return "", refuse(http.StatusUnauthorized, "pop_required")
	}
	if sid == "" || nonce == "" || sigB64 == "" {
		return "", refuse(http.StatusUnauthorized, "pop_required")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil {
		return "", refuse(http.StatusBadRequest, "bad_request")
	}
	if err := a.sess.VerifyPoP(sid, nonce, method, path, sig); err != nil {
		switch {
		case errors.Is(err, session.ErrSessionUnknown):
			return "", refuse(http.StatusNotFound, "unknown_session")
		default:
			return "", refuse(http.StatusUnauthorized, "pop_refused")
		}
	}
	principal, ok := a.sess.PendingPrincipal(sid)
	if !ok || principal == "" {
		return "", refuse(http.StatusUnauthorized, "unknown_principal")
	}
	return principal, nil
}

func (a *approvalWiring) readRoute(w http.ResponseWriter, r *http.Request) (string, bool) {
	if r.Method != http.MethodGet {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return "", false
	}
	if p, ok := guiBridgePrincipal(r); ok {
		return p, true
	}
	p, err := a.verifyPoPValues(r.Method, r.URL.Path,
		strings.TrimSpace(r.Header.Get(benchSessionHeader)),
		strings.TrimSpace(r.Header.Get(benchNonceHeader)),
		strings.TrimSpace(r.Header.Get(benchSigHeader)))
	if err != nil {
		writeBenchErr(w, err)
		return "", false
	}
	return p, true
}

// adminRoute authenticates a POST and requires a co-owner+ human.
func (a *approvalWiring) adminRoute(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return "", nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, approvalMaxBody+1))
	if err != nil || len(raw) > approvalMaxBody {
		writeBenchErr(w, refuse(http.StatusRequestEntityTooLarge, "body_too_large"))
		return "", nil, false
	}
	if principal, ok := guiBridgePrincipal(r); ok {
		if !a.isAdmin(principal) {
			writeBenchErr(w, refuse(http.StatusForbidden, "not_admin"))
			return "", nil, false
		}
		return principal, raw, true
	}
	sid := strings.TrimSpace(r.Header.Get(benchSessionHeader))
	nonce := strings.TrimSpace(r.Header.Get(benchNonceHeader))
	sigB64 := strings.TrimSpace(r.Header.Get(benchSigHeader))
	if sid == "" && nonce == "" && sigB64 == "" && len(bytes.TrimSpace(raw)) > 0 {
		var env struct {
			Session string `json:"session"`
			Nonce   string `json:"nonce"`
			Sig     string `json:"sig"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return "", nil, false
		}
		sid, nonce, sigB64 = env.Session, env.Nonce, env.Sig
	}
	principal, err := a.verifyPoPValues(r.Method, r.URL.Path, sid, nonce, sigB64)
	if err != nil {
		writeBenchErr(w, err)
		return "", nil, false
	}
	if !a.isAdmin(principal) {
		writeBenchErr(w, refuse(http.StatusForbidden, "not_admin"))
		return "", nil, false
	}
	return principal, raw, true
}

func (a *approvalWiring) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case approvalPrefix + "/status":
		a.handleStatus(w, r)
	case approvalPrefix + "/tiers":
		a.handleTiers(w, r)
	case approvalPrefix + "/batches":
		a.handleBatches(w, r)
	case approvalPrefix + "/directions":
		if r.Method == http.MethodPost {
			a.handleDirectionChange(w, r)
			return
		}
		a.handleDirections(w, r)
	case approvalPrefix + "/journal":
		a.handleJournal(w, r)
	case approvalPrefix + "/evaluate":
		a.handleEvaluate(w, r)
	case approvalPrefix + "/batches/decide":
		a.handleBatchDecide(w, r)
	case approvalPrefix + "/tiers/widen":
		a.handleWiden(w, r)
	case approvalPrefix + "/settings":
		a.handleSettings(w, r)
	case approvalPrefix + "/quit-requests":
		a.handleQuitRequests(w, r)
	case approvalPrefix + "/quit-requests/decide":
		a.handleQuitRequestDecide(w, r)
	default:
		writeBenchErr(w, refuse(http.StatusNotFound, "not_found"))
	}
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
