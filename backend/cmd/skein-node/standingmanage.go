package main

// Creating and revoking permissions from the Permissions page. Every change is
// an existing grant.issue or grant.revoke entry, signed by the person's own
// passkey and checked by the fold.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/grant"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/wauthn"
	"skeinworks/shim/internal/store"
)

const standingManagePath = "/v1/tool/permission-manage"

type standingCreateRequest struct {
	Action          string   `json:"action"`
	GrantID         string   `json:"grant_id,omitempty"`
	Subject         string   `json:"subject,omitempty"` // empty: the approver themself
	Tool            string   `json:"tool,omitempty"`
	Root            string   `json:"root,omitempty"`
	Folder          string   `json:"folder,omitempty"`
	Args            []string `json:"args,omitempty"`
	DurationMinutes int      `json:"duration_minutes,omitempty"`
	MaxCalls        int      `json:"max_calls,omitempty"`
}

type standingPrepared struct {
	principal, user, credential, grantID, kind string
	entry                                      entry.Entry
	expires                                    time.Time
}

type standingManager struct {
	p       *nodeProc
	mu      sync.Mutex
	pending map[string]*standingPrepared
}

func standingFail(w http.ResponseWriter, code int, msg string) {
	writeGate89(w, code, map[string]string{"error": msg})
}

func standingDecode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		standingFail(w, http.StatusBadRequest, "The permission request is not valid.")
		return false
	}
	return true
}

func cleanStandingText(s string, max int) bool {
	return len(s) <= max && !strings.ContainsFunc(s, unicode.IsControl)
}

func mountStandingManage(p *nodeProc) error {
	m := &standingManager{p: p, pending: map[string]*standingPrepared{}}
	return api.Mount(p.api, standingManagePath, http.HandlerFunc(m.serve))
}

func (m *standingManager) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		standingFail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	principal, ok := guiBridgePrincipal(r)
	if !ok {
		standingFail(w, http.StatusUnauthorized, "Sign in first.")
		return
	}
	user, _ := guiBridgeUser(r)
	principal = m.signerPrincipal(principal, user)
	if m.p.committer == nil || m.p.log == nil {
		standingFail(w, http.StatusServiceUnavailable, "Permissions are unavailable.")
		return
	}
	switch r.URL.Path {
	case standingManagePath + "/prepare":
		var in standingCreateRequest
		if standingDecode(w, r, &in) {
			m.prepare(w, principal, user, in)
		}
	case standingManagePath + "/commit":
		var in struct {
			Ticket    string         `json:"ticket"`
			Assertion modelAssertion `json:"assertion"`
		}
		if standingDecode(w, r, &in) {
			m.commit(w, principal, user, in.Ticket, in.Assertion)
		}
	default:
		standingFail(w, http.StatusNotFound, "not_found")
	}
}

func (m *standingManager) guiUserAdult(user string) bool {
	if user == "" {
		return true
	}
	if m.p.gui == nil || m.p.gui.store == nil {
		return false
	}
	adult := false
	_ = m.p.gui.store.View(func(db *store.DB) error {
		u := db.User(user)
		if u != nil && !u.IsMinor {
			v, _ := db.UserPref(u.ID, "account_profile")
			adult = v != "kid"
		}
		return nil
	})
	return adult
}

func (m *standingManager) subjectValid(st *fold.State, subject, principal, user string) bool {
	if subject == "" {
		return true
	}
	if m.p.gui != nil && m.p.gui.store != nil {
		known := false
		allowed := false
		_ = m.p.gui.store.View(func(db *store.DB) error {
			u := db.User(subject)
			if u != nil && u.Agent != nil {
				known = true
				allowed = !u.Agent.Archived && (u.OwnerID == nil || *u.OwnerID == "" || *u.OwnerID == user || principal == st.Owner)
			}
			return nil
		})
		if known {
			return allowed
		}
	}
	if pr := st.Principals[subject]; pr != nil {
		return pr.AccountType == fold.AccountAgent
	}
	return false
}

func standingScope(in standingCreateRequest, now time.Time) (grant.Scope, string) {
	allowed := map[string]bool{"read_file": true, "list_dir": true, "search_files": true, "write_file": true, "generate_image": true, "run_command": true}
	var none grant.Scope
	if !allowed[in.Tool] {
		return none, "Choose what this permission allows."
	}
	minutes := in.DurationMinutes
	option := "time"
	if minutes == 0 {
		// Every stored grant must end. "Until revoked" lasts one year at most.
		minutes = 365 * 24 * 60
		option = "always"
	}
	if minutes < 1 || minutes > 365*24*60 {
		return none, "Choose a duration."
	}
	root := strings.TrimSpace(in.Root)
	if root == "" {
		root = "/work"
	}
	if !cleanStandingText(root, 512) {
		return none, "The workspace is not valid."
	}
	const badFolder = "Enter a folder or file inside the workspace, such as notes or notes/todo.txt."
	folder := strings.Trim(strings.TrimSpace(in.Folder), "/")
	if folder == "." {
		folder = ""
	}
	if folder != "" {
		if !cleanStandingText(folder, 512) || strings.Contains(folder, "\\") || path.Clean(folder) != folder {
			return none, badFolder
		}
		for _, part := range strings.Split(folder, "/") {
			if part == ".." || part == "." || part == ".git" {
				return none, badFolder
			}
		}
	}
	var argv []string
	switch in.Tool {
	case "run_command":
		if len(in.Args) == 0 || len(in.Args) > 32 {
			return none, "Enter the exact command to allow."
		}
		for _, a := range in.Args {
			if a == "" || !cleanStandingText(a, 512) {
				return none, "The command is not valid."
			}
		}
		argv = append([]string{"--"}, in.Args...)
		folder = ""
	case "generate_image":
		argv = []string{in.Tool, "."}
		folder = ""
	default:
		argv = []string{}
		if folder != "" {
			argv = []string{in.Tool, folder}
		}
	}
	calls := in.MaxCalls
	if calls == 0 {
		calls = 100
	}
	if calls < 1 || calls > 1000 {
		return none, "The number of uses must be between 1 and 1000."
	}
	if calls == 1 {
		option = "once"
	}
	prefix := folder
	if !grant.IsCanonicalRelativePath(prefix) {
		prefix = ""
	}
	return grant.Scope{
		ExpiresAtMs: now.Add(time.Duration(minutes) * time.Minute).UnixMilli(),
		MaxCalls:    int64(calls),
		PathPrefix:  prefix,
		Tools:       []string{in.Tool},
		ToolCall:    &grant.ToolScope{Tool: in.Tool, Argv: argv, Agent: in.Subject, Root: root, Option: option},
	}, ""
}

// signerPrincipal handles the local owner, whose enrolled passkey may belong
// to the GUI owner's account rather than the node's owner account.
func (m *standingManager) signerPrincipal(principal, user string) string {
	p := m.p
	if p.committer == nil || user == "" || user == principal {
		return principal
	}
	st := p.committer.State()
	if st == nil {
		return principal
	}
	mapped := p.localGUIOwnerNodePrincipal(user, st)
	if mapped == "" || (principal != mapped && principal != user) {
		return principal
	}
	active := func(who string) bool {
		pr := st.Principals[who]
		if pr == nil || (pr.AccountType != "" && pr.AccountType != fold.AccountHuman) || !fold.RankAtLeast(rankOf(st, who), fold.RankAdult) {
			return false
		}
		for _, c := range st.Credentials {
			if c != nil && c.Principal == who && c.Status == fold.CredActive {
				return true
			}
		}
		return false
	}
	personal := func(who string) bool {
		if len(p.nodeKey) != ed25519.PrivateKeySize {
			return false
		}
		node := keystore.NodeID(p.nodeKey.Public().(ed25519.PublicKey))
		d := st.Devices[node]
		return d != nil && d.Tier == "personal" && d.Principal == who
	}
	if active(principal) && personal(principal) {
		return principal
	}
	for _, who := range []string{user, mapped} {
		if active(who) && personal(who) {
			return who
		}
	}
	for _, who := range []string{principal, user, mapped} {
		if active(who) {
			return who
		}
	}
	return principal
}

func (m *standingManager) prepare(w http.ResponseWriter, principal, user string, in standingCreateRequest) {
	p := m.p
	st := p.committer.State()
	now := time.Now()
	if st == nil {
		standingFail(w, http.StatusServiceUnavailable, "Permissions are unavailable.")
		return
	}
	pr := st.Principals[principal]
	if pr == nil || (pr.AccountType != "" && pr.AccountType != fold.AccountHuman) || !fold.RankAtLeast(rankOf(st, principal), fold.RankAdult) || !m.guiUserAdult(user) {
		standingFail(w, http.StatusForbidden, "Only an adult can change permissions.")
		return
	}
	var creds []string
	for id, c := range st.Credentials {
		if c != nil && c.Principal == principal && c.Status == fold.CredActive {
			creds = append(creds, id)
		}
	}
	sort.Strings(creds)
	if len(creds) == 0 {
		standingFail(w, http.StatusConflict, "Add or activate a passkey to confirm this change. Permissions are saved only after you sign with your passkey.")
		return
	}
	cred := creds[0]
	rnd := make([]byte, 16)
	if _, err := rand.Read(rnd); err != nil {
		standingFail(w, http.StatusInternalServerError, "Could not prepare the permission.")
		return
	}
	rid := hex.EncodeToString(rnd)
	var kind, grantID string
	var body []byte
	var err error
	switch in.Action {
	case "create":
		if !m.subjectValid(st, in.Subject, principal, user) {
			standingFail(w, http.StatusBadRequest, "Choose yourself or an existing bot.")
			return
		}
		sc, why := standingScope(in, now)
		if why != "" {
			standingFail(w, http.StatusBadRequest, why)
			return
		}
		if len(p.nodeKey) != ed25519.PrivateKeySize {
			standingFail(w, http.StatusServiceUnavailable, "Permissions are unavailable.")
			return
		}
		node := keystore.NodeID(p.nodeKey.Public().(ed25519.PublicKey))
		if d := st.Devices[node]; d == nil || d.Tier != "personal" || d.Principal != principal {
			standingFail(w, http.StatusConflict, "This computer is not registered as your personal device, so a permission cannot be created here.")
			return
		}
		var scope []byte
		scope, err = sc.Canonical()
		if err == nil {
			grantID = "grant-" + rid
			body, err = canon.Marshal(fold.GrantIssueBody{ID: grantID, ActingFor: principal, Scope: scope, ExpiresAtMs: sc.ExpiresAtMs, ClaimedMs: now.UnixMilli()})
		}
		kind = fold.KindGrantIssue
	case "revoke":
		g := st.Grants[in.GrantID]
		if g == nil || g.RevokedIn != "" || !api.StandingMaySee(st, principal, g) {
			standingFail(w, http.StatusNotFound, "This permission is no longer available.")
			return
		}
		grantID = g.ID
		body, err = canon.Marshal(fold.GrantRevokeBody{ID: g.ID})
		kind = fold.KindGrantRevoke
	default:
		standingFail(w, http.StatusBadRequest, "The permission request is not valid.")
		return
	}
	if err != nil {
		standingFail(w, http.StatusBadRequest, "The permission request is not valid.")
		return
	}
	signer := entry.Signer{Kind: entry.SignerCredential, ID: cred}
	env, err := p.log.NextEnvelope(signer)
	if err != nil {
		standingFail(w, http.StatusServiceUnavailable, "Could not prepare the permission.")
		return
	}
	parents := env.Parents
	if parents == nil {
		parents = []string{}
	}
	e := entry.Entry{V: 1, Kind: kind, Household: env.Household, Signer: signer, SignerSeq: env.SignerSeq,
		PrevSignerHash: env.PrevSignerHash, Parents: parents, Body: body}
	if kind == fold.KindGrantIssue {
		node := keystore.NodeID(p.nodeKey.Public().(ed25519.PublicKey))
		if err := fold.SignClientRecord(&e, fold.ClientRecord{ClientNode: node, Tier: "personal", Principal: principal}, p.nodeKey); err != nil {
			standingFail(w, http.StatusInternalServerError, "Could not prepare the permission.")
			return
		}
	}
	hash, err := entry.Hash(e)
	if err != nil {
		standingFail(w, http.StatusInternalServerError, "Could not prepare the permission.")
		return
	}
	ticket := "t-" + rid
	m.mu.Lock()
	count := 0
	for k, v := range m.pending {
		if now.After(v.expires) {
			delete(m.pending, k)
		} else if v.principal == principal {
			count++
		}
	}
	if count >= 20 {
		for k, v := range m.pending {
			if v.principal == principal {
				delete(m.pending, k)
			}
		}
	}
	m.pending[ticket] = &standingPrepared{principal: principal, user: user, credential: cred, grantID: grantID, kind: kind, entry: e, expires: now.Add(5 * time.Minute)}
	m.mu.Unlock()
	writeGate89(w, http.StatusOK, map[string]any{
		"ticket": ticket, "grant_id": grantID,
		"challenge":   base64.RawURLEncoding.EncodeToString(wauthn.Challenge(wauthn.EntrySign, []byte(hash))),
		"credentials": []string{cred},
	})
}

func (m *standingManager) commit(w http.ResponseWriter, principal, user, ticket string, a modelAssertion) {
	m.mu.Lock()
	prep := m.pending[ticket]
	if prep == nil || prep.principal != principal || prep.user != user {
		m.mu.Unlock()
		standingFail(w, http.StatusNotFound, "This confirmation is no longer valid. Try again.")
		return
	}
	delete(m.pending, ticket)
	m.mu.Unlock()
	if time.Now().After(prep.expires) {
		standingFail(w, http.StatusConflict, "This confirmation is no longer valid. Try again.")
		return
	}
	const refused = "The passkey confirmation was not accepted. Nothing was changed."
	dec := base64.RawURLEncoding.DecodeString
	cd, e1 := dec(strings.TrimRight(a.ClientDataJSON, "="))
	ad, e2 := dec(strings.TrimRight(a.AuthenticatorData, "="))
	sig, e3 := dec(strings.TrimRight(a.Signature, "="))
	if a.CredentialID != prep.credential || e1 != nil || e2 != nil || e3 != nil {
		standingFail(w, http.StatusUnauthorized, refused)
		return
	}
	parsed, err := wauthn.ParseAuthData(ad)
	if err != nil || !wauthn.UserVerified(parsed) {
		standingFail(w, http.StatusUnauthorized, refused)
		return
	}
	ps, err := api.PasskeySignature(prep.credential, cd, ad, sig)
	if err != nil {
		standingFail(w, http.StatusUnauthorized, refused)
		return
	}
	e := prep.entry
	e.Signatures = append(append([]entry.Signature(nil), e.Signatures...), ps)
	hash, _, err := m.p.committer.Commit(e)
	if err != nil {
		standingFail(w, http.StatusConflict, "The permission was not saved.")
		return
	}
	if u := m.p.gui; u != nil && u.srv != nil {
		u.srv.AuditStandingPermission(user, prep.grantID, prep.kind == fold.KindGrantRevoke)
	}
	writeGate89(w, http.StatusOK, map[string]any{"saved": true, "grant_id": prep.grantID, "entry_hash": hash})
}
