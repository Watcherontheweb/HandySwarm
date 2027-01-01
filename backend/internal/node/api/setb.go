package api

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/signing"
)

// G3-54: the node socket API for set B (plan 4.4, 2, 3.6), mounted under
// /v1/setb/. It is the GUI's only path to set B after the move.
//
// Every call carries the session's proof of possession (the session id, a
// node-issued nonce and the session key's signature over method and path),
// checked by the node, and the session must be live.
//
//   GET  /v1/setb/<table>   rows of workspaces, members, roles, channels,
//                           channel_recipients or agent_profiles from the
//                           projection, with its fold position.
//   POST /v1/setb/write     {kind, body}. The flag-1 kinds (channel.create,
//                           channel_recipient.add without a role,
//                           channel_recipient.remove) are signed by this node
//                           for the session (D54; the entry records the
//                           session) and committed: {entry_hash, fold_pos}.
//                           Every other write needs a passkey: 202 with the
//                           unsigned draft, signed by the person's passkey.
//   POST /v1/setb/sign      {entry, sig}: opens a signing request for a draft
//                           of the session's own person; sig is the session
//                           key's proof over the request bytes. The result is
//                           committed through /v1/sign/result.
//
// No message-archive endpoint exists (ruled): this API never serves or
// writes pre-Gate-3 messages.

const (
	setBPrefix        = "/v1/setb/"
	setBSessionHeader = "X-Skein-Session"
	setBNonceHeader   = "X-Skein-Pop-Nonce"
	setBSigHeader     = "X-Skein-Pop-Sig"
)

// setBTables are the projection tables the API reads.
var setBTables = map[string]bool{
	"workspaces": true, "members": true, "roles": true, "channels": true,
	"channel_recipients": true, "agent_profiles": true,
}

// setBKinds are the set B authority kinds a write may name.
var setBKinds = map[string]bool{
	fold.KindWorkspaceCreate: true, fold.KindWorkspaceRename: true, fold.KindWorkspaceArchive: true,
	fold.KindMemberAdd: true, fold.KindMemberRemove: true,
	fold.KindRoleCreate: true, fold.KindRoleEdit: true, fold.KindRoleDelete: true,
	fold.KindRolePermissionSet: true, fold.KindRolePermissionUnset: true,
	fold.KindMemberRoleAssign: true, fold.KindMemberRoleUnassign: true,
	fold.KindChannelCreate: true, fold.KindChannelArchive: true,
	fold.KindChannelRecipientAdd: true, fold.KindChannelRecipientRemove: true,
	fold.KindChannelAgentAdd: true, fold.KindChannelAgentRemove: true,
	fold.KindAgentProfileCreate: true, fold.KindAgentProfileEdit: true, fold.KindAgentProfileRetire: true,
}

// SetBReader reads one set B table from the projection: rows by id and the
// fold position the projection is at.
type SetBReader interface {
	SetBRows(table string) (map[string]json.RawMessage, uint64, error)
}

// SetBSessionInfo is what the node knows of a live session.
type SetBSessionInfo struct {
	Principal  string
	CertPos    uint64 // fold position of the session certificate
	Node       string // hex key of the node serving the session
	SessionPub []byte
	ClientNode string
}

// SetBSessions is the node's session view: the proof of possession and the
// live session (an error when it is unknown, ended or expired).
type SetBSessions interface {
	VerifyPoP(sessionID, nonce, method, target string, sig []byte) error
	Live(sessionID string) (SetBSessionInfo, error)
}

// SetBEnvelopes gives the envelope of the next entry by a signer
// (authlog.Log satisfies it).
type SetBEnvelopes interface {
	NextEnvelope(signer entry.Signer) (authlog.Envelope, error)
}

// SetBConfig wires the set B API.
type SetBConfig struct {
	Reader      SetBReader
	Sessions    SetBSessions
	Envelopes   SetBEnvelopes
	Committer   Committer
	Signing     SigningRequests
	SigningHost string
	NodeKey     ed25519.PrivateKey
	// Credential names the passkey credential a person's drafts are signed
	// by (FoldCredential picks one from the fold).
	Credential func(principal string) (string, bool)
	// ShimWorkspaces optionally handles the GUI shim's GET /v1/setb/workspaces
	// request over the peer-credential-checked Unix socket (X-Skein-GUI-Shim: 1
	// with no session header). Nil leaves every /v1/setb/* route requiring PoP.
	ShimWorkspaces http.Handler
}

type setBAPI struct {
	cfg    SetBConfig
	signer entry.Signer
	mu     sync.Mutex // one node-signed draft and commit at a time
}

// NewSetBHandler returns the set B handler.
func NewSetBHandler(cfg SetBConfig) (http.Handler, error) {
	if cfg.Reader == nil || cfg.Sessions == nil || cfg.Envelopes == nil || cfg.Committer == nil ||
		cfg.Signing == nil || cfg.Credential == nil || len(cfg.NodeKey) != ed25519.PrivateKeySize {
		return nil, errors.New("api: the set B API needs the reader, sessions, envelopes, committer, signing store, credential choice and node key")
	}
	pub := cfg.NodeKey.Public().(ed25519.PublicKey)
	return &setBAPI{cfg: cfg, signer: entry.Signer{Kind: entry.SignerNode, ID: hex.EncodeToString(pub)}}, nil
}

// RegisterSetB mounts the set B API on s under /v1/setb/.
func RegisterSetB(s *Server, cfg SetBConfig) error {
	h, err := NewSetBHandler(cfg)
	if err != nil {
		return err
	}
	return Mount(s, setBPrefix, h)
}

// ProjectionSetB reads set B from the projection's reader handle.
func ProjectionSetB(db *sql.DB) SetBReader { return projectionSetB{db} }

type projectionSetB struct{ db *sql.DB }

func (p projectionSetB) SetBRows(table string) (map[string]json.RawMessage, uint64, error) {
	if !setBTables[table] {
		return nil, 0, errors.New("api: not a set B table")
	}
	tx, err := p.db.Begin()
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var posText string
	if err := tx.QueryRow("SELECT value FROM meta WHERE key = 'fold_pos'").Scan(&posText); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, 0, err
	}
	pos, _ := strconv.ParseUint(posText, 10, 64)
	rows, err := tx.Query("SELECT id, row_json FROM " + table + " ORDER BY id")
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var id, row string
		if err := rows.Scan(&id, &row); err != nil {
			return nil, 0, err
		}
		out[id] = json.RawMessage(row)
	}
	return out, pos, rows.Err()
}

// FoldCredential picks, for drafts, the person's active passkey credential
// with the lowest id in the live fold.
func FoldCredential(state func() *fold.State) func(string) (string, bool) {
	return func(principal string) (string, bool) {
		st := state()
		if st == nil {
			return "", false
		}
		var ids []string
		for id, c := range st.Credentials {
			if c != nil && c.Principal == principal && c.Status == fold.CredActive {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			return "", false
		}
		sort.Strings(ids)
		return ids[0], true
	}
}

func (a *setBAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if a.cfg.ShimWorkspaces != nil && r.Method == http.MethodGet &&
		r.URL.Path == setBPrefix+"workspaces" &&
		r.Header.Get("X-Skein-GUI-Shim") == "1" &&
		r.Header.Get(setBSessionHeader) == "" {
		a.cfg.ShimWorkspaces.ServeHTTP(w, r)
		return
	}
	info, ok := a.session(w, r)
	if !ok {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, setBPrefix)
	switch {
	case r.Method == http.MethodGet && setBTables[rest]:
		a.read(w, rest)
	case r.Method == http.MethodGet:
		writePasskeyErr(w, http.StatusNotFound, "not_found")
	case r.Method == http.MethodPost && rest == "write":
		a.write(w, r, r.Header.Get(setBSessionHeader), info)
	case r.Method == http.MethodPost && rest == "sign":
		a.sign(w, r, info)
	case r.Method == http.MethodPost:
		writePasskeyErr(w, http.StatusNotFound, "not_found")
	default:
		writePasskeyErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

// session checks the proof of possession and that the session is live.
func (a *setBAPI) session(w http.ResponseWriter, r *http.Request) (SetBSessionInfo, bool) {
	id, nonce := r.Header.Get(setBSessionHeader), r.Header.Get(setBNonceHeader)
	sig, err := b64decode(r.Header.Get(setBSigHeader))
	if id == "" || nonce == "" || err != nil || len(sig) == 0 {
		writePasskeyErr(w, http.StatusUnauthorized, "pop_required")
		return SetBSessionInfo{}, false
	}
	if err := a.cfg.Sessions.VerifyPoP(id, nonce, r.Method, r.URL.Path, sig); err != nil {
		writePasskeyErr(w, http.StatusUnauthorized, "pop_refused")
		return SetBSessionInfo{}, false
	}
	info, err := a.cfg.Sessions.Live(id)
	if err != nil || info.Principal == "" {
		writePasskeyErr(w, http.StatusUnauthorized, "session_ended")
		return SetBSessionInfo{}, false
	}
	return info, true
}

func (a *setBAPI) read(w http.ResponseWriter, table string) {
	rows, pos, err := a.cfg.Reader.SetBRows(table)
	if err != nil {
		writePasskeyErr(w, http.StatusInternalServerError, "internal")
		return
	}
	writeJSON(w, map[string]any{"rows": rows, "fold_pos": pos})
}

// flagOne reports whether a write may be signed by the node for the session
// (D54): channel create, recipient add without a role, recipient remove.
func flagOne(kind string, body json.RawMessage) bool {
	switch kind {
	case fold.KindChannelCreate, fold.KindChannelRecipientRemove:
		return true
	case fold.KindChannelRecipientAdd:
		var b fold.ChannelRecipientAddBody
		return json.Unmarshal(body, &b) == nil && b.Role == ""
	}
	return false
}

func (a *setBAPI) write(w http.ResponseWriter, r *http.Request, sessionID string, info SetBSessionInfo) {
	var req struct {
		Kind string          `json:"kind"`
		Body json.RawMessage `json:"body"`
	}
	if e := decodePasskeyBody(r, &req); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	var fields map[string]json.RawMessage
	if !setBKinds[req.Kind] || json.Unmarshal(req.Body, &fields) != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	if _, forged := fields["session"]; forged {
		// Only the node records the session, from its own session table.
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	if flagOne(req.Kind, req.Body) {
		a.nodeWrite(w, req.Kind, req.Body, &fold.SetBSession{ID: sessionID, Principal: info.Principal, Node: a.signer.ID, CertPos: info.CertPos}, info)
		return
	}
	cred, ok := a.cfg.Credential(info.Principal)
	if !ok {
		writePasskeyErr(w, http.StatusForbidden, "no_passkey")
		return
	}
	e, err := a.draft(entry.Signer{Kind: entry.SignerCredential, ID: cred}, req.Kind, req.Body)
	if err != nil {
		writePasskeyErr(w, http.StatusInternalServerError, "internal")
		return
	}
	raw, err := json.Marshal(e)
	if err != nil {
		writePasskeyErr(w, http.StatusInternalServerError, "internal")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{"needs_passkey": true, "entry": b64encode(raw)})
}

// nodeWrite signs a flag-1 write with the node key for the session, recording
// the session in the body, and commits it.
func (a *setBAPI) nodeWrite(w http.ResponseWriter, kind string, body json.RawMessage, sess *fold.SetBSession, info SetBSessionInfo) {
	if info.Node != a.signer.ID {
		writePasskeyErr(w, http.StatusForbidden, "foreign_session")
		return
	}
	var withSession []byte
	var err error
	switch kind {
	case fold.KindChannelCreate:
		var b fold.ChannelCreateBody
		if err = strictJSON(body, &b); err == nil {
			b.Session = sess
			withSession, err = json.Marshal(b)
		}
	case fold.KindChannelRecipientAdd:
		var b fold.ChannelRecipientAddBody
		if err = strictJSON(body, &b); err == nil {
			b.Session = sess
			withSession, err = json.Marshal(b)
		}
	default:
		var b fold.ChannelRecipientRemoveBody
		if err = strictJSON(body, &b); err == nil {
			b.Session = sess
			withSession, err = json.Marshal(b)
		}
	}
	if err != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	e, err := a.draft(a.signer, kind, withSession)
	if err != nil {
		writePasskeyErr(w, http.StatusInternalServerError, "internal")
		return
	}
	if err := entry.SignEd25519(&e, a.signer, a.cfg.NodeKey); err != nil {
		writePasskeyErr(w, http.StatusInternalServerError, "internal")
		return
	}
	hash, pos, err := a.cfg.Committer.Commit(e)
	if err != nil {
		writePasskeyErr(w, http.StatusConflict, "refused")
		return
	}
	writeJSON(w, map[string]any{"entry_hash": hash, "fold_pos": pos})
}

func strictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// draft is the unsigned entry of kind by signer.
func (a *setBAPI) draft(signer entry.Signer, kind string, body json.RawMessage) (entry.Entry, error) {
	env, err := a.cfg.Envelopes.NextEnvelope(signer)
	if err != nil {
		return entry.Entry{}, err
	}
	parents := env.Parents
	if parents == nil {
		parents = []string{}
	}
	return entry.Entry{V: 1, Kind: kind, Household: env.Household, Signer: signer, SignerSeq: env.SignerSeq,
		PrevSignerHash: env.PrevSignerHash, Parents: parents, Body: body}, nil
}

// sign opens a signing request for a set B draft of the session's person.
func (a *setBAPI) sign(w http.ResponseWriter, r *http.Request, info SetBSessionInfo) {
	var req struct {
		Entry string `json:"entry"`
		Sig   string `json:"sig"`
	}
	if e := decodePasskeyBody(r, &req); e != nil {
		writePasskeyErr(w, e.stat, e.code)
		return
	}
	raw, err1 := b64decode(req.Entry)
	sig, err2 := b64decode(req.Sig)
	var e entry.Entry
	if err1 != nil || err2 != nil || len(sig) == 0 || json.Unmarshal(raw, &e) != nil {
		writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	cred, ok := a.cfg.Credential(info.Principal)
	if !ok || !setBKinds[e.Kind] || e.Signer != (entry.Signer{Kind: entry.SignerCredential, ID: cred}) {
		writePasskeyErr(w, http.StatusForbidden, "not_your_set_b_draft")
		return
	}
	requestID, nonce, err := a.cfg.Signing.Open(info.SessionPub, info.ClientNode, raw, sig)
	if err != nil {
		if errors.Is(err, signing.ErrInvalidPoP) {
			writePasskeyErr(w, http.StatusUnauthorized, "bad_proof")
		} else {
			writePasskeyErr(w, http.StatusBadRequest, "bad_request")
		}
		return
	}
	writeJSON(w, map[string]string{"request_id": requestID, "nonce": nonce, "signing_host": a.cfg.SigningHost})
}
