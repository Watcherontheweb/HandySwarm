package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/wauthn"
	"skeinworks/shim/internal/store"
)

// NodeSheetInfo is the node's active backupKey generation, used to check whether the owner's confirmed backupKey
// is the one the node's security log (authority log) accepts for recovery.
type NodeSheetInfo struct {
	CanEnrollInitial bool
	Household        string
	Generation       uint32
	SignPub          []byte
	OK               bool
}

var nodeSheetInfo func() NodeSheetInfo

// SetNodeSheetInfo wires the node's active sheet lookup into the GUI server.
func SetNodeSheetInfo(fn func() NodeSheetInfo) { nodeSheetInfo = fn }

// PasskeyRP describes the relying party the app's pages may register passkeys for.
type PasskeyRP struct {
	RPID    string
	Origins []string
}

var passkeyRP func(r *http.Request) PasskeyRP

// SetPasskeyRP wires the relying-party id and origins for in-app passkey registration.
func SetPasskeyRP(fn func(r *http.Request) PasskeyRP) { passkeyRP = fn }

type pendingReg struct {
	user      string
	challenge []byte
	rp        PasskeyRP
	expires   time.Time
}

var regMu sync.Mutex
var regPending = map[string]*pendingReg{}

func (s *Server) registerSecurityRoutes() {
	s.handle("POST /api/setup/backupkey/link", s.api(s.backupKeyLink))
	s.handle("POST /api/auth/passkey/register/start", s.api(s.passkeyRegisterStart))
	s.handle("POST /api/auth/passkey/register/finish", s.api(s.passkeyRegisterFinish))
	s.handle("GET /api/auth/passkeys", s.api(s.passkeyList))
	s.handle("DELETE /api/auth/passkeys/{id}", s.api(s.passkeyRevoke))
}

func linkedFingerprint(db *store.DB) string {
	v, _ := db.UserPref("node", "backupkey_linked_fp")
	return v
}

func (s *Server) backupKeyLink(r *http.Request, me string) (any, error) {
	if err := s.backupKeyOwnerOnly(me); err != nil {
		return nil, err
	}
	var owner bool
	_ = s.view(func(db *store.DB) error { owner = db.ServerOwner() == me; return nil })
	if !owner {
		return nil, fail(http.StatusForbidden, "Only the owner can link the backup key")
	}
	var body struct {
		Words []string `json:"words"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	backupKeys.mu.Lock()
	rec := backupKeys.load()
	backupKeys.mu.Unlock()
	if !rec.Confirmed {
		return nil, fail(http.StatusBadRequest, "Create and confirm your backup key first")
	}
	words := make([]string, len(body.Words))
	for i, w := range body.Words {
		words[i] = strings.ToLower(strings.TrimSpace(w))
	}
	sum := sha256.Sum256([]byte(strings.Join(words, " ")))
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:8])), []byte(rec.Fingerprint)) != 1 {
		return nil, fail(http.StatusBadRequest, "Those words are not the backup key you confirmed. Check your written copy and try again.")
	}
	backupKeys.mu.Lock()
	defer backupKeys.mu.Unlock()
	current := backupKeys.load()
	if !current.Confirmed || current.Fingerprint != rec.Fingerprint {
		return nil, fail(http.StatusBadRequest, "Your Backup key changed. Check your written copy and try again.")
	}
	return s.ensureBackupKeyLinked(me, words, current, true)
}

func chatB64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (s *Server) humanOnly(me string) error {
	var bad bool
	_ = s.view(func(db *store.DB) error {
		u := db.User(me)
		bad = u == nil || u.AccountType != model.Human
		return nil
	})
	if bad {
		return fail(http.StatusForbidden, "Only people can set up passkeys")
	}
	return nil
}

func (s *Server) passkeyRegisterStart(r *http.Request, me string) (any, error) {
	if err := s.humanOnly(me); err != nil {
		return nil, err
	}
	if passkeyRP == nil {
		return nil, fail(http.StatusServiceUnavailable, "Passkey setup is not available here")
	}
	rp := passkeyRP(r)
	if rp.RPID == "" {
		return nil, fail(http.StatusServiceUnavailable, "Passkey setup is not available here")
	}
	chal := make([]byte, 32)
	if _, err := rand.Read(chal); err != nil {
		return nil, fail(http.StatusInternalServerError, "Could not start passkey setup")
	}
	idb := make([]byte, 12)
	_, _ = rand.Read(idb)
	id := hex.EncodeToString(idb)
	regMu.Lock()
	now := time.Now()
	for k, p := range regPending {
		if now.After(p.expires) || p.user == me {
			delete(regPending, k)
		}
	}
	regPending[id] = &pendingReg{user: me, challenge: chal, rp: rp, expires: now.Add(5 * time.Minute)}
	regMu.Unlock()
	name := me
	_ = s.view(func(db *store.DB) error {
		if u := db.User(me); u != nil {
			name = u.Username
		}
		return nil
	})
	exclude := []string{}
	_ = s.view(func(db *store.DB) error {
		for _, c := range db.AppPasskeys(me) {
			exclude = append(exclude, c.ID)
		}
		return nil
	})
	return map[string]any{
		"id": id, "challenge": chatB64u(chal), "rp_id": rp.RPID, "rp_name": "HandySwarm",
		"user_id": chatB64u([]byte(me)), "user_name": name, "exclude": exclude,
	}, nil
}

func (s *Server) passkeyRegisterFinish(r *http.Request, me string) (any, error) {
	if err := s.humanOnly(me); err != nil {
		return nil, err
	}
	var body struct {
		ID                string   `json:"id"`
		ClientDataJSON    string   `json:"client_data_json"`
		AttestationObject string   `json:"attestation_object"`
		Label             string   `json:"label"`
		Transports        []string `json:"transports"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	regMu.Lock()
	p := regPending[body.ID]
	if p != nil {
		delete(regPending, body.ID)
	}
	regMu.Unlock()
	if p == nil || p.user != me || time.Now().After(p.expires) {
		return nil, fail(http.StatusBadRequest, "That passkey setup expired. Start again.")
	}
	cd, err1 := base64.RawURLEncoding.DecodeString(strings.TrimRight(body.ClientDataJSON, "="))
	ao, err2 := base64.RawURLEncoding.DecodeString(strings.TrimRight(body.AttestationObject, "="))
	if err1 != nil || err2 != nil {
		return nil, fail(http.StatusBadRequest, "The passkey answer could not be read")
	}
	cred, err := wauthn.VerifyRegistration(wauthn.Config{RPID: p.rp.RPID, Origins: p.rp.Origins}, wauthn.RegistrationInput{ClientDataJSON: cd, AttestationObject: ao, ExpectedChallenge: p.challenge})
	if err != nil {
		return nil, fail(http.StatusBadRequest, "The passkey could not be verified")
	}
	label := strings.TrimSpace(body.Label)
	if label == "" {
		label = "Passkey"
	}
	if len(label) > 80 {
		label = label[:80]
	}
	tr, _ := json.Marshal(body.Transports)
	rec := store.AppPasskey{ID: chatB64u(cred.ID), UserID: me, RPID: p.rp.RPID, PublicKey: wauthn.MarshalKey(cred.Key), Label: label, Transports: string(tr)}
	err = s.update(me, func(t *tx) error {
		t.db.AddAppPasskey(rec)
		t.audit("", "passkey.register", label, "Passkey added from inside HandySwarm", "allowed")
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "id": rec.ID, "label": label}, nil
}

func (s *Server) passkeyList(r *http.Request, me string) (any, error) {
	out := []map[string]any{}
	_ = s.view(func(db *store.DB) error {
		for _, c := range db.AppPasskeys(me) {
			out = append(out, map[string]any{"id": c.ID, "label": c.Label, "created_at": c.CreatedAt, "rp_id": c.RPID})
		}
		return nil
	})
	return out, nil
}

func (s *Server) passkeyRevoke(r *http.Request, me string) (any, error) {
	id := r.PathValue("id")
	ok := false
	err := s.update(me, func(t *tx) error {
		ok = t.db.RevokeAppPasskey(me, id)
		if ok {
			t.audit("", "passkey.revoke", id, "Passkey removed", "allowed")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fail(http.StatusNotFound, "Unknown passkey")
	}
	return map[string]bool{"ok": true}, nil
}
