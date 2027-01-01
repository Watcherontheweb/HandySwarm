package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"fmt"
	"path/filepath"
	"sync"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"

	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/wauthn"
	_ "skeinworks/shim/internal/sqlitedrv"
)

// localOriginGuard tracks the exact current GUI and signing origins for this
// running node instance so live local-only WebAuthn assertions (sign-in,
// first-owner enrollment, and tool-grant approvals) can only come from this
// node's own origin and never from another program on a different localhost port.
type localOriginGuard struct {
	mu      sync.RWMutex
	allowed map[string]bool
}

func newLocalOriginGuard(origins ...string) *localOriginGuard {
	g := &localOriginGuard{allowed: make(map[string]bool, len(origins))}
	g.Allow(origins...)
	return g
}

func (g *localOriginGuard) Allow(origins ...string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, o := range origins {
		if strictLoopbackOrigin(o) {
			g.allowed[o] = true
		}
	}
}

func (g *localOriginGuard) IsAllowedLive(origin string) bool {
	if g == nil || !strictLoopbackOrigin(origin) {
		return false
	}
	g.mu.RLock()
	ok := g.allowed[origin]
	g.mu.RUnlock()
	return ok
}

// localOnlyClients lets the loopback local-client identity sign in with a passkey
// when this computer is running local-only and has no enrolled tailnet device.
type localOnlyClients struct {
	inner foldClients
	owner func() string
}

func (l localOnlyClients) Client(clientID string) (session.ClientRecord, bool) {
	if rec, ok := l.inner.Client(clientID); ok {
		return rec, true
	}
	if clientID != "local-client" || !localOnlyActive {
		return session.ClientRecord{}, false
	}
	owner := ""
	if l.owner != nil {
		owner = l.owner()
	}
	if owner == "" {
		return session.ClientRecord{}, false
	}
	return session.ClientRecord{ClientID: clientID, Principal: owner, Registered: true}, true
}

func (l localOnlyClients) DeviceTier(clientNode string) (string, bool) {
	return l.inner.DeviceTier(clientNode)
}

func guiDBPath(o serveOpts) string {
	if o.guiDB != "" {
		return o.guiDB
	}
	return filepath.Join(o.state, "gui", "app.db")
}

func localGUIOwnerID(dbPath string) string {
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return ""
	}
	defer db.Close()
	var id string
	if err := db.QueryRow(`SELECT user_id FROM server_owner WHERE singleton=1`).Scan(&id); err != nil {
		return ""
	}
	return id
}

type localAppPasskeyVerifier struct {
	inner   session.AssertionVerifier
	dbPath  string
	wcfg    wauthn.Config
	origins *localOriginGuard
}

func (v localAppPasskeyVerifier) VerifyAssertion(ctx context.Context, challenge, assertion []byte) error {
	if err := v.inner.VerifyAssertion(ctx, challenge, assertion); err == nil {
		return nil
	}
	if !localOnlyActive {
		return v.inner.VerifyAssertion(ctx, challenge, assertion)
	}
	principal := session.PrincipalFrom(ctx)
	var a struct {
		Type   string `json:"type"`
		Result struct {
			CredID            string `json:"credId"`
			ClientDataJSON    string `json:"clientDataJSON"`
			AuthenticatorData string `json:"authenticatorData"`
			Signature         string `json:"signature"`
		} `json:"result"`
	}
	if err := json.Unmarshal(assertion, &a); err != nil || a.Type != "session-cert" || principal == "" {
		return v.inner.VerifyAssertion(ctx, challenge, assertion)
	}
	dec := base64.RawURLEncoding.DecodeString
	rawID, err1 := dec(a.Result.CredID)
	cd, err2 := dec(a.Result.ClientDataJSON)
	ad, err3 := dec(a.Result.AuthenticatorData)
	sig, err4 := dec(a.Result.Signature)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return v.inner.VerifyAssertion(ctx, challenge, assertion)
	}
	credID := base64.RawURLEncoding.EncodeToString(rawID)
	db, err := sql.Open("sqlite3", v.dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	var user string
	var pub []byte
	err = db.QueryRow(`SELECT user_id, public_key FROM app_passkeys WHERE id=? AND revoked_at IS NULL`, credID).Scan(&user, &pub)
	if err != nil || user != principal {
		return v.inner.VerifyAssertion(ctx, challenge, assertion)
	}
	key, err := wauthn.ParseKey(pub)
	if err != nil {
		return err
	}
	cfg := v.wcfg
	origin := clientDataOrigin(cd)
	if v.origins != nil {
		if !v.origins.IsAllowedLive(origin) {
			return v.inner.VerifyAssertion(ctx, challenge, assertion)
		}
		cfg.RPID = "localhost"
		cfg.Origins = []string{origin}
	} else if strictLoopbackOrigin(origin) {
		cfg.RPID = "localhost"
		cfg.Origins = []string{origin}
	}
	_, err = wauthn.VerifyAssertion(cfg, wauthn.AssertionInput{ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig, ExpectedChallenge: challenge}, wauthn.Credential{Key: key})
	return err
}

func clientDataOrigin(cd []byte) string {
	var body struct {
		Origin string `json:"origin"`
	}
	if json.Unmarshal(cd, &body) != nil {
		return ""
	}
	return body.Origin
}

// strictLoopbackOrigin reports whether origin is an exact http(s)://localhost[:port]
// or http(s)://127.0.0.1[:port] origin with no userinfo, path, query, or fragment.
func strictLoopbackOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1"
}

// localLoopbackAssertionVerifier wraps the production PasskeyVerifier so that
// in local-only mode:
//   - During startup replay of entries already in the authority log (replayDone == false),
//     any strictly validated loopback origin (http(s)://localhost[:port] or 127.0.0.1[:port])
//     verifies under RPID "localhost" so restarts on a new loopback port replay cleanly.
//   - For NEW live commits (replayDone == true), only this node's exact current GUI or
//     signing origin (tracked in origins) is accepted, preventing another program on a
//     different localhost port from reusing the "localhost" passkey.
//
// In tailnet mode it delegates directly to inner.
type localLoopbackAssertionVerifier struct {
	inner     *api.PasskeyVerifier
	origins   *localOriginGuard
	committed map[string]bool // hashes of entries already in authority.db at startup (read-only)
}

func newLocalLoopbackAssertionVerifier(inner *api.PasskeyVerifier, origins *localOriginGuard, existingHashes []string) *localLoopbackAssertionVerifier {
	committed := make(map[string]bool, len(existingHashes))
	for _, h := range existingHashes {
		committed[h] = true
	}
	return &localLoopbackAssertionVerifier{inner: inner, origins: origins, committed: committed}
}

func (v *localLoopbackAssertionVerifier) originPermitted(hash, origin string) bool {
	if !strictLoopbackOrigin(origin) {
		return false
	}
	// Entries already committed in authority.db before this process started may
	// replay with a prior loopback port (e.g. after restarting on a new port).
	if v.committed[hash] {
		return true
	}
	// Every NEW live enrollment or approval must come from this node's exact
	// current GUI or signing origin.
	return v.origins.IsAllowedLive(origin)
}

const defaultAutoInitSigningHost = "handyswarm.local"

func isDefaultAutoInitGenesisOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host != defaultAutoInitSigningHost {
		return false
	}
	return u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

func (v *localLoopbackAssertionVerifier) replayConfig(e entry.Entry, hash, origin string) (wauthn.Config, bool) {
	if v.originPermitted(hash, origin) {
		return wauthn.Config{RPID: "localhost", Origins: []string{origin}}, true
	}
	// Replay only: older local-only auto-init genesis entries were signed under
	// the default placeholder signing host (handyswarm.local over HTTPS). Allow
	// replaying that already-committed genesis entry even when the node restarts
	// with -signing-host localhost; never allow it for new live commits or any
	// non-genesis entry.
	if v.committed[hash] && e.Kind == fold.KindGenesis && isDefaultAutoInitGenesisOrigin(origin) {
		return wauthn.Config{RPID: defaultAutoInitSigningHost, Origins: []string{origin}}, true
	}
	return wauthn.Config{}, false
}

func (v *localLoopbackAssertionVerifier) VerifyEntrySignature(e entry.Entry, hash string, s entry.Signature) error {
	err := v.inner.VerifyEntrySignature(e, hash, s)
	if err == nil || !localOnlyActive || s.Signer.Kind != entry.SignerCredential {
		return err
	}
	var rec api.PasskeyAssertion
	if json.Unmarshal(s.Client, &rec) != nil || len(rec.ClientDataJSON) == 0 {
		return err
	}
	origin := clientDataOrigin(rec.ClientDataJSON)
	cfg, ok := v.replayConfig(e, hash, origin)
	if !ok {
		return err
	}
	return v.inner.VerifyEntrySignatureAtWithConfig(cfg, nil, e, hash, s)
}

func (v *localLoopbackAssertionVerifier) VerifyEntrySignatureAt(st *fold.State, e entry.Entry, hash string, s entry.Signature) error {
	err := v.inner.VerifyEntrySignatureAt(st, e, hash, s)
	if err == nil || !localOnlyActive || s.Signer.Kind != entry.SignerCredential {
		return err
	}
	var rec api.PasskeyAssertion
	if json.Unmarshal(s.Client, &rec) != nil || len(rec.ClientDataJSON) == 0 {
		return err
	}
	origin := clientDataOrigin(rec.ClientDataJSON)
	cfg, ok := v.replayConfig(e, hash, origin)
	if !ok {
		return err
	}
	return v.inner.VerifyEntrySignatureAtWithConfig(cfg, st, e, hash, s)
}

// localIdleLimits maps the local-only GUI owner id to the ledger owner before
// an idle-limit read or node-signed lower. The GUI account id is not a ledger
// principal, so a node-signed session.idle_limit for it is refused and the
// setting answers 503.
type localIdleLimits struct {
	inner       session.IdleLimits
	guiOwner    func() string
	ledgerOwner func() string
}

func (l localIdleLimits) principal(p string) string {
	if !localOnlyActive || p == "" || l.guiOwner == nil || l.ledgerOwner == nil {
		return p
	}
	if p != l.guiOwner() {
		return p
	}
	if owner := l.ledgerOwner(); owner != "" {
		return owner
	}
	return p
}

func (l localIdleLimits) IdleLimit(principal string) (int64, bool, error) {
	return l.inner.IdleLimit(l.principal(principal))
}

func (l localIdleLimits) LowerIdleLimit(principal string, ms int64) error {
	return l.inner.LowerIdleLimit(l.principal(principal), ms)
}

func (l localIdleLimits) ActiveUsers() (int, error) { return l.inner.ActiveUsers() }

func (l localIdleLimits) DraftIdleLimit(principal string, ms int64, never bool) ([]session.IdleLimitDraft, error) {
	return l.inner.DraftIdleLimit(l.principal(principal), ms, never)
}

func (l localIdleLimits) CommitIdleLimit(ctx context.Context, draft session.IdleLimitDraft, assertion []byte) error {
	return l.inner.CommitIdleLimit(ctx, draft, assertion)
}

// localUnlockVerifier accepts a local-only app passkey for the GUI owner.
// Those passkeys are not ledger credentials, and the session principal is the
// GUI user id, so the ledger unlock verifier refuses them.
type localUnlockVerifier struct {
	inner   session.UnlockVerifier
	dbPath  string
	wcfg    wauthn.Config
	origins *localOriginGuard
}

func (v localUnlockVerifier) VerifyUnlock(ctx context.Context, principal string, challenge, assertion []byte) error {
	err := v.inner.VerifyUnlock(ctx, principal, challenge, assertion)
	if err == nil || !localOnlyActive {
		return err
	}
	var a struct {
		Type   string `json:"type"`
		Result struct {
			CredID            string `json:"credId"`
			ClientDataJSON    string `json:"clientDataJSON"`
			AuthenticatorData string `json:"authenticatorData"`
			Signature         string `json:"signature"`
		} `json:"result"`
	}
	if json.Unmarshal(assertion, &a) != nil || a.Type != "session-unlock" || principal == "" {
		return err
	}
	dec := base64.RawURLEncoding.DecodeString
	rawID, err1 := dec(a.Result.CredID)
	cd, err2 := dec(a.Result.ClientDataJSON)
	ad, err3 := dec(a.Result.AuthenticatorData)
	sig, err4 := dec(a.Result.Signature)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return err
	}
	credID := base64.RawURLEncoding.EncodeToString(rawID)
	db, dbErr := sql.Open("sqlite3", v.dbPath)
	if dbErr != nil {
		return err
	}
	defer db.Close()
	var user string
	var pub []byte
	if db.QueryRow(`SELECT user_id, public_key FROM app_passkeys WHERE id=? AND revoked_at IS NULL`, credID).Scan(&user, &pub) != nil || user != principal {
		return err
	}
	key, keyErr := wauthn.ParseKey(pub)
	if keyErr != nil {
		return err
	}
	cfg := v.wcfg
	origin := clientDataOrigin(cd)
	if v.origins != nil {
		if !v.origins.IsAllowedLive(origin) {
			return err
		}
	} else if !strictLoopbackOrigin(origin) {
		return err
	}
	cfg.RPID = "localhost"
	cfg.Origins = []string{origin}
	if _, verifyErr := wauthn.VerifyAssertion(cfg, wauthn.AssertionInput{ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig, ExpectedChallenge: challenge}, wauthn.Credential{Key: key}); verifyErr != nil {
		return fmt.Errorf("%w: %v", api.ErrUnlockAssertion, verifyErr)
	}
	return nil
}
