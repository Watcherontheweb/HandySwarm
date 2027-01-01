package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/wauthn"
	_ "skeinworks/shim/internal/sqlitedrv"
)

const (
	localEnrollPreparePath = "/v1/local-owner/enroll/prepare"
	localEnrollFinishPath  = "/v1/local-owner/enroll/finish"
	localEnrollTTLMs       = int64(5 * 60 * 1000)
	localEnrollMaxPending  = 32
	localEnrollMaxBody     = 32 << 10
)

type preparedLocalEnroll struct {
	ID         string
	Session    string
	Principal  string
	Credential string
	Entry      entry.Entry
	Hash       string
	ExpiresMs  int64
}

type localEnrollAPI struct {
	p      *nodeProc
	dbPath string
	clock  func() int64

	mu       sync.Mutex
	commitMu sync.Mutex
	pending  map[string]*preparedLocalEnroll
	order   []string
}

func registerLocalOwnerEnroll(p *nodeProc, dbPath string, clock func() int64) error {
	if p == nil || p.api == nil {
		return errors.New("skein-node: no node API to mount local owner enroll routes")
	}
	h := &localEnrollAPI{
		p:       p,
		dbPath:  dbPath,
		clock:   clock,
		pending: map[string]*preparedLocalEnroll{},
	}
	if err := api.Mount(p.api, localEnrollPreparePath, h); err != nil {
		return err
	}
	return api.Mount(p.api, localEnrollFinishPath, h)
}

func (p *nodeProc) localOwnerApprovalStatus(dbPath, userID string) (canApprove, canEnroll bool) {
	if p == nil || p.committer == nil || userID == "" {
		return false, false
	}
	st := p.committer.State()
	if st == nil {
		return false, false
	}
	nodeID, nodeKeyHex := "", ""
	if len(p.nodeKey) == ed25519.PrivateKeySize {
		pub := p.nodeKey.Public().(ed25519.PublicKey)
		nodeID = keystore.NodeID(pub)
		nodeKeyHex = hex.EncodeToString(pub)
	}
	if _, ok := nodeToolGrantCredential(st, userID); ok && nodeID != "" {
		if d := st.Devices[nodeID]; d != nil && d.Tier == "personal" && d.Principal == userID {
			return true, false
		}
	}
	if localOnlyActive && nodeKeyHex != "" && st.InitialOwnerCredentialAllowed(nodeKeyHex) && localGUIOwnerID(dbPath) == userID {
		return false, true
	}
	return false, false
}

func writeLocalEnrollErr(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func decodeStrictEnrollBody(r *http.Request, dst any) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, localEnrollMaxBody))
	if err != nil {
		return false
	}
	dec := json.NewDecoder(io.NopCloser(io.NewSectionReader(bytesReaderAt(raw), 0, int64(len(raw)))))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil || dec.More() {
		return false
	}
	return true
}

type bytesReaderAt []byte

func (b bytesReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(b)) {
		return 0, io.EOF
	}
	n := copy(p, b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (a *localEnrollAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeLocalEnrollErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if !localOnlyActive {
		writeLocalEnrollErr(w, http.StatusForbidden, "not_local_only")
		return
	}
	if a.p == nil || a.p.signIns == nil || a.p.committer == nil || a.p.commits == nil || a.p.log == nil || len(a.p.nodeKey) != ed25519.PrivateKeySize {
		writeLocalEnrollErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	switch r.URL.Path {
	case localEnrollPreparePath:
		a.prepare(w, r)
	case localEnrollFinishPath:
		a.finish(w, r)
	default:
		writeLocalEnrollErr(w, http.StatusNotFound, "not_found")
	}
}

func (a *localEnrollAPI) verifySessionOwner(w http.ResponseWriter, sessionID, nonce, sigB64, target string) (string, bool) {
	popSig, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil {
		writeLocalEnrollErr(w, http.StatusBadRequest, "bad_request")
		return "", false
	}
	if err := a.p.signIns.VerifyPoP(sessionID, nonce, http.MethodPost, target, popSig); err != nil {
		switch {
		case errors.Is(err, session.ErrNonceUnknown), errors.Is(err, session.ErrNonceUsed), errors.Is(err, session.ErrSessionUnknown), errors.Is(err, session.ErrSessionEnded):
			writeLocalEnrollErr(w, http.StatusUnauthorized, "pop_failed")
		default:
			writeLocalEnrollErr(w, http.StatusUnauthorized, "session_ended")
		}
		return "", false
	}
	principal, ok := a.p.signIns.SessionPrincipal(sessionID)
	if !ok || principal == "" {
		writeLocalEnrollErr(w, http.StatusUnauthorized, "session_ended")
		return "", false
	}
	owner := localGUIOwnerID(a.dbPath)
	if owner == "" || principal != owner {
		writeLocalEnrollErr(w, http.StatusForbidden, "not_owner")
		return "", false
	}
	return principal, true
}

func lookupAppPasskey(dbPath, userID, wantCredID string) (string, []byte, error) {
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return "", nil, err
	}
	defer db.Close()
	var id string
	var pub []byte
	if wantCredID != "" {
		err = db.QueryRow("SELECT id, public_key FROM app_passkeys WHERE id=? AND user_id=? AND revoked_at IS NULL", wantCredID, userID).Scan(&id, &pub)
	} else {
		err = db.QueryRow("SELECT id, public_key FROM app_passkeys WHERE user_id=? AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1", userID).Scan(&id, &pub)
	}
	if err != nil {
		return "", nil, err
	}
	return id, pub, nil
}

func (a *localEnrollAPI) prepare(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SessionID    string `json:"session_id"`
		Nonce        string `json:"nonce"`
		Sig          string `json:"sig"`
		CredentialID string `json:"credential_id"`
	}
	if !decodeStrictEnrollBody(r, &body) || body.SessionID == "" || body.Nonce == "" || body.Sig == "" {
		writeLocalEnrollErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	principal, ok := a.verifySessionOwner(w, body.SessionID, body.Nonce, body.Sig, localEnrollPreparePath)
	if !ok {
		return
	}
	nodePub := a.p.nodeKey.Public().(ed25519.PublicKey)
	nodeHex := keystore.NodeID(nodePub)
	nodeKeyHex := hex.EncodeToString(nodePub)
	st := a.p.committer.State()
	if st == nil || !st.InitialOwnerCredentialAllowed(nodeKeyHex) {
		writeLocalEnrollErr(w, http.StatusConflict, "refused")
		return
	}
	credID, pubCOSE, err := lookupAppPasskey(a.dbPath, principal, body.CredentialID)
	if err != nil || credID == "" || len(pubCOSE) == 0 {
		writeLocalEnrollErr(w, http.StatusConflict, "no_passkey")
		return
	}
	key, err := wauthn.ParseKey(pubCOSE)
	if err != nil {
		writeLocalEnrollErr(w, http.StatusConflict, "no_passkey")
		return
	}
	bodyJSON, err := json.Marshal(fold.CredentialAddBody{
		CredentialID: credID,
		Principal:    principal,
		PubCOSE:      pubCOSE,
		Alg:          key.Alg,
		Device:       nodeHex,
	})
	if err != nil {
		writeLocalEnrollErr(w, http.StatusInternalServerError, "unavailable")
		return
	}
	signer := entry.Signer{Kind: entry.SignerCredential, ID: credID}
	env, err := a.p.log.NextEnvelope(signer)
	if err != nil {
		writeLocalEnrollErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	parents := env.Parents
	if parents == nil {
		parents = []string{}
	}
	e := entry.Entry{
		V: 1, Kind: fold.KindCredentialAdd, Household: env.Household,
		Signer: signer, SignerSeq: env.SignerSeq, PrevSignerHash: env.PrevSignerHash,
		Parents: parents, Body: bodyJSON,
	}
	hash, err := entry.Hash(e)
	if err != nil {
		writeLocalEnrollErr(w, http.StatusInternalServerError, "unavailable")
		return
	}
	var idRaw [16]byte
	if _, err := io.ReadFull(rand.Reader, idRaw[:]); err != nil {
		writeLocalEnrollErr(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	prepID := hex.EncodeToString(idRaw[:])
	now := a.clock()
	a.put(&preparedLocalEnroll{
		ID:         prepID,
		Session:    body.SessionID,
		Principal:  principal,
		Credential: credID,
		Entry:      e,
		Hash:       hash,
		ExpiresMs:  now + localEnrollTTLMs,
	})
	chal := wauthn.Challenge(wauthn.EntrySign, []byte(hash))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"prepare_id":    prepID,
		"entry_hash":    hash,
		"challenge":     base64.RawURLEncoding.EncodeToString(chal),
		"credential_id": credID,
	})
}

func (a *localEnrollAPI) finish(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SessionID string `json:"session_id"`
		Nonce     string `json:"nonce"`
		Sig       string `json:"sig"`
		PrepareID string `json:"prepare_id"`
		Assertion struct {
			CredentialID      string `json:"credential_id"`
			AuthenticatorData string `json:"authenticator_data"`
			ClientDataJSON    string `json:"client_data_json"`
			Signature         string `json:"signature"`
		} `json:"assertion"`
	}
	if !decodeStrictEnrollBody(r, &body) || body.SessionID == "" || body.Nonce == "" || body.Sig == "" || body.PrepareID == "" {
		writeLocalEnrollErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	ab := body.Assertion
	if ab.CredentialID == "" || ab.AuthenticatorData == "" || ab.ClientDataJSON == "" || ab.Signature == "" {
		writeLocalEnrollErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	ad, err1 := base64.RawURLEncoding.Strict().DecodeString(ab.AuthenticatorData)
	cdj, err2 := base64.RawURLEncoding.Strict().DecodeString(ab.ClientDataJSON)
	sig, err3 := base64.RawURLEncoding.Strict().DecodeString(ab.Signature)
	if err1 != nil || err2 != nil || err3 != nil {
		writeLocalEnrollErr(w, http.StatusBadRequest, "bad_request")
		return
	}
	principal, ok := a.verifySessionOwner(w, body.SessionID, body.Nonce, body.Sig, localEnrollFinishPath)
	if !ok {
		return
	}
	prep := a.claim(body.PrepareID)
	if prep == nil {
		writeLocalEnrollErr(w, http.StatusNotFound, "unknown_prepare")
		return
	}
	if a.clock() > prep.ExpiresMs || prep.Session != body.SessionID || prep.Principal != principal {
		writeLocalEnrollErr(w, http.StatusForbidden, "stale_prepare")
		return
	}
	if ab.CredentialID != prep.Credential {
		writeLocalEnrollErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}
	parsed, err := wauthn.ParseAuthData(ad)
	if err != nil || !wauthn.UserVerified(parsed) {
		writeLocalEnrollErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}
	ps, err := api.PasskeySignature(prep.Credential, cdj, ad, sig)
	if err != nil {
		writeLocalEnrollErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}
	nodeKeyHex := hex.EncodeToString(a.p.nodeKey.Public().(ed25519.PublicKey))
	signed := prep.Entry
	signed.Signatures = append(append([]entry.Signature(nil), prep.Entry.Signatures...), ps)
	if err := entry.SignEd25519(&signed, entry.Signer{Kind: entry.SignerNode, ID: nodeKeyHex}, a.p.nodeKey); err != nil {
		writeLocalEnrollErr(w, http.StatusInternalServerError, "unavailable")
		return
	}
	a.commitMu.Lock()
	defer a.commitMu.Unlock()
	if st := a.p.committer.State(); st == nil || !st.InitialOwnerCredentialAllowed(nodeKeyHex) {
		writeLocalEnrollErr(w, http.StatusConflict, "already_enrolled")
		return
	}
	hash, _, err := a.p.commits.Commit(signed)
	if err != nil {
		if st := a.p.committer.State(); st == nil || !st.InitialOwnerCredentialAllowed(nodeKeyHex) {
			writeLocalEnrollErr(w, http.StatusConflict, "refused")
			return
		}
		writeLocalEnrollErr(w, http.StatusUnauthorized, "assertion_refused")
		return
	}
	a.mu.Lock()
	clear(a.pending)
	a.order = nil
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"entry_hash":    hash,
		"credential_id": prep.Credential,
	})
}

func (a *localEnrollAPI) put(p *preparedLocalEnroll) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for len(a.order) >= localEnrollMaxPending {
		delete(a.pending, a.order[0])
		a.order = a.order[1:]
	}
	a.pending[p.ID] = p
	a.order = append(a.order, p.ID)
}

func (a *localEnrollAPI) claim(id string) *preparedLocalEnroll {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.pending[id]
	if p == nil {
		return nil
	}
	delete(a.pending, id)
	for i, k := range a.order {
		if k == id {
			a.order = append(a.order[:i], a.order[i+1:]...)
			break
		}
	}
	return p
}
