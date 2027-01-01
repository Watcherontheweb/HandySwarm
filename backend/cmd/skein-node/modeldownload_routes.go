package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/modeldl"
	"skeinworks/shim/internal/node/wauthn"
)

type modelAssertion struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

func (f *modelFlow) appPasskeys(principal, uid string) map[string][]byte {
	out := map[string][]byte{}
	if f.dbPath == "" || !localOnlyActive {
		return out
	}
	users := []string{principal}
	if uid != "" && uid != principal && f.p != nil {
		if owner := f.p.localGUIOwnerNodePrincipal(uid, f.m.stateOf()); owner == principal {
			users = append(users, uid)
		}
	}
	db, err := sql.Open("sqlite3", f.dbPath)
	if err != nil {
		return out
	}
	defer db.Close()
	st := f.m.stateOf()
	for _, u := range users {
		rows, err := db.Query("SELECT id, public_key FROM app_passkeys WHERE user_id=? AND revoked_at IS NULL", u)
		if err != nil {
			continue
		}
		for rows.Next() {
			var id string
			var pub []byte
			if rows.Scan(&id, &pub) == nil {
				if st != nil {
					if c := st.Credentials[id]; c != nil {
						continue // Ledger credentials and their revocations take precedence.
					}
				}
				out[id] = pub
			}
		}
		rows.Close()
	}
	return out
}

func (f *modelFlow) passkeyIDs(principal, uid string) []string {
	ids := []string{}
	if st := f.m.stateOf(); st != nil {
		for id, c := range st.Credentials {
			if c != nil && c.Principal == principal && c.Status == fold.CredActive {
				ids = append(ids, id)
			}
		}
	}
	for id := range f.appPasskeys(principal, uid) {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (f *modelFlow) verifyPasskey(ctx context.Context, principal, uid string, challenge []byte, a *modelAssertion) error {
	if a == nil {
		return errors.New("Passkey approval is required. Nothing was downloaded.")
	}
	if pub, ok := f.appPasskeys(principal, uid)[a.CredentialID]; ok {
		dec := base64.RawURLEncoding.Strict().DecodeString
		cd, e1 := dec(a.ClientDataJSON)
		ad, e2 := dec(a.AuthenticatorData)
		sig, e3 := dec(a.Signature)
		if e1 != nil || e2 != nil || e3 != nil || f.p == nil || f.p.localOrigins == nil {
			return errors.New("The passkey approval is not valid.")
		}
		origin := clientDataOrigin(cd)
		if !f.p.localOrigins.IsAllowedLive(origin) {
			return errors.New("The passkey approval came from an unexpected page.")
		}
		key, err := wauthn.ParseKey(pub)
		if err != nil {
			return err
		}
		_, err = wauthn.VerifyAssertion(wauthn.Config{RPID: "localhost", Origins: []string{origin}},
			wauthn.AssertionInput{ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig, ExpectedChallenge: challenge},
			wauthn.Credential{Key: key})
		return err
	}
	if f.verify == nil {
		return errors.New("Passkey verification is unavailable. Nothing was downloaded.")
	}
	raw, _ := json.Marshal(map[string]any{
		"type": "session-unlock",
		"result": map[string]string{
			"credId": a.CredentialID, "clientDataJSON": a.ClientDataJSON,
			"authenticatorData": a.AuthenticatorData, "signature": a.Signature,
		},
	})
	return f.verify.VerifyUnlock(ctx, principal, challenge, raw)
}

func downloadApprovalRequest(p *modelDownloadPreview, file modelDownloadFile) modeldl.Request {
	return modeldl.Request{
		Model: p.SourceModel + "/" + file.Name, SourceURL: file.URL, SHA256: file.SHA256,
		Licence: p.License, SizeBytes: file.Size, Requester: modeldl.RequesterUser,
	}
}

func (m *modelWiring) serveModelFlow(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, modelPrefix+"/downloads") && !strings.HasPrefix(r.URL.Path, modelPrefix+"/servers") {
		return false
	}
	f := m.flow()
	principal, raw, ok := f.authorize(w, r)
	if !ok {
		return true
	}
	uid, _ := guiBridgeUser(r)
	switch r.URL.Path {
	case modelPrefix + "/downloads":
		if r.Method != http.MethodGet {
			modelFlowError(w, 405, "Method not allowed.")
			return true
		}
		sources := []map[string]string{{"id": "huggingface", "name": "Hugging Face"}}
		m.mu.Lock()
		for id, s := range m.userSources {
			sources = append(sources, map[string]string{"id": id, "name": s.Config().Name})
		}
		m.mu.Unlock()
		sort.Slice(sources[1:], func(i, j int) bool { return sources[i+1]["name"] < sources[j+1]["name"] })
		writeBenchJSON(w, 200, map[string]any{"downloads": f.list(), "sources": sources, "route": f.route()})
	case modelPrefix + "/downloads/preview":
		var req struct {
			ModelID     string `json:"model_id"`
			Source      string `json:"source"`
			SourceModel string `json:"source_model"`
		}
		if !decodeModelFlow(w, raw, &req) {
			return true
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		p, err := f.buildPreview(ctx, req.ModelID, req.Source, strings.TrimSpace(req.SourceModel))
		if err != nil {
			modelFlowError(w, 409, err.Error())
			return true
		}
		p.principal, p.guiUser = principal, uid
		f.mu.Lock()
		now := time.Now()
		for id, old := range f.previews {
			if now.After(old.expires) {
				delete(f.previews, id)
			}
		}
		for id, old := range f.tickets {
			if now.After(old.expires) {
				delete(f.tickets, id)
			}
		}
		if len(f.previews) >= 100 {
			f.previews = map[string]*modelDownloadPreview{}
		}
		f.previews[p.ID] = p
		f.mu.Unlock()
		writeBenchJSON(w, 200, p)
	case modelPrefix + "/downloads/prepare":
		var req struct {
			Preview string `json:"preview_id"`
			File    string `json:"file"`
		}
		if !decodeModelFlow(w, raw, &req) {
			return true
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		p := f.previews[req.Preview]
		if p == nil || p.principal != principal || p.guiUser != uid || time.Now().After(p.expires) {
			modelFlowError(w, 409, "These download details expired. Close this panel and open it again.")
			return true
		}
		if len(p.Problems) > 0 {
			modelFlowError(w, 409, p.Problems[0])
			return true
		}
		if p.Route != f.route() {
			modelFlowError(w, 409, "The download connection setting changed. Check the download details again.")
			return true
		}
		for _, file := range p.Files {
			if file.Name != req.File {
				continue
			}
			if file.Problem != "" {
				modelFlowError(w, 409, file.Problem)
				return true
			}
			// Reusing a complete local file does not download anything, so it
			// needs no download approval. Every real download still does.
			if old := f.reuseExistingModel(file); old != nil {
				if (old.Status == "verified" || old.Status == "local_registered") && old.Notice == "Already on this computer" {
					if err := f.saveLocked(); err != nil {
						modelFlowError(w, 500, err.Error())
						return true
					}
					writeBenchJSON(w, 200, map[string]any{"reused": old})
					return true
				}
				// Partial downloads still go through approval and resume there.
				old.Notice = ""
			}
			j := f.downloadFrom(p, file, principal)
			if err := f.checkDownload(j, p.Route); err != nil {
				modelFlowError(w, 409, err.Error())
				return true
			}
			hash, err := modeldl.RequestHash(downloadApprovalRequest(p, file))
			if err != nil {
				modelFlowError(w, 409, "The download details could not be confirmed.")
				return true
			}
			ids := f.passkeyIDs(principal, uid)
			if len(ids) == 0 {
				modelFlowError(w, 409, "Set up a passkey before downloading a model. Every model download needs your passkey approval.")
				return true
			}
			id := modelRandomID()
			ch := wauthn.Challenge(wauthn.ChallengeType("model-download"), []byte(id+":"+hash))
			f.tickets[id] = &modelDownloadTicket{preview: p, file: file, challenge: ch, expires: time.Now().Add(5 * time.Minute)}
			writeBenchJSON(w, 200, map[string]any{
				"ticket": id, "challenge": base64.RawURLEncoding.EncodeToString(ch), "credentials": ids,
			})
			return true
		}
		modelFlowError(w, 409, "Choose one of the files shown in the download details.")
	case modelPrefix + "/downloads/start":
		var req struct {
			Ticket    string          `json:"ticket"`
			Confirm   bool            `json:"confirm"`
			Assertion *modelAssertion `json:"assertion"`
		}
		if !decodeModelFlow(w, raw, &req) {
			return true
		}
		if !req.Confirm {
			modelFlowError(w, 409, "Confirm the download before it starts.")
			return true
		}
		f.mu.Lock()
		t := f.tickets[req.Ticket]
		if t == nil || t.preview.principal != principal || t.preview.guiUser != uid || time.Now().After(t.expires) {
			f.mu.Unlock()
			modelFlowError(w, 409, "This download approval expired or was already used. Try again.")
			return true
		}
		delete(f.tickets, req.Ticket)
		f.mu.Unlock()

		p := t.preview
		ar := downloadApprovalRequest(p, t.file)
		if err := f.verifyPasskey(r.Context(), principal, uid, t.challenge, req.Assertion); err != nil {
			modelFlowError(w, 403, "The passkey approval was not verified. Nothing was downloaded.")
			return true
		}
		hash, _ := modeldl.RequestHash(ar)
		if err := modeldl.Allowed(ar, &modeldl.Approval{RequestHash: hash, Approver: principal, AssertionOK: true}, m.isAdmin(principal)); err != nil {
			modelFlowError(w, 403, "The download was not approved.")
			return true
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if p.Route != f.route() {
			modelFlowError(w, 409, "The download connection setting changed. Check the download details again.")
			return true
		}
		if old := f.reuseExistingModel(t.file); old != nil {
			if old.Status == "paused" && old.Notice != "" && old.ID != "" {
				if _, known := f.jobs[old.ID]; known && old.Status == "paused" {
					_ = f.launchLocked(old)
				}
			}
			writeBenchJSON(w, 200, old)
			return true
		}
		j := f.downloadFrom(p, t.file, principal)
		f.jobs[j.ID] = j
		if err := f.launchLocked(j); err != nil {
			delete(f.jobs, j.ID)
			_ = f.saveLocked()
			modelFlowError(w, 409, err.Error())
			return true
		}
		writeBenchJSON(w, 200, j)
	case modelPrefix + "/downloads/action":
		var req struct {
			ID     string `json:"id"`
			Action string `json:"action"`
		}
		if !decodeModelFlow(w, raw, &req) {
			return true
		}
		f.handleDownloadAction(w, req.ID, req.Action)
	default:
		if !m.serveLocalModelServers(w, r, principal, raw) {
			modelFlowError(w, 404, "Not found.")
		}
	}
	return true
}

func (f *modelFlow) downloadFrom(p *modelDownloadPreview, file modelDownloadFile, principal string) *modelDownload {
	return &modelDownload{
		ID: modelRandomID(), ModelID: p.ModelID, Name: p.Name, Source: p.Source,
		SourceModel: p.SourceModel, File: file.Name, URL: file.URL, Size: file.Size,
		SHA256: file.SHA256, License: p.License, Status: "paused", Route: p.Route,
		ApprovedBy: principal, Updated: time.Now().UnixMilli(),
	}
}

func (f *modelFlow) handleDownloadAction(w http.ResponseWriter, id, action string) {
	f.mu.Lock()
	j := f.jobs[id]
	if j == nil {
		f.mu.Unlock()
		modelFlowError(w, 404, "This download was not found.")
		return
	}
	if j.Status == "verified" || j.Status == "cancelled" || j.Status == "quarantined" {
		f.mu.Unlock()
		modelFlowError(w, 409, "This download has already finished.")
		return
	}
	switch action {
	case "pause", "cancel":
		want := "paused"
		if action == "cancel" {
			want = "cancelled"
		}
		if a := f.active[id]; a != nil {
			a.want = want
			a.reason = ""
			a.cancel()
			done := a.done
			f.mu.Unlock()
			<-done
			f.mu.Lock()
		} else {
			j.Status = want
			j.Updated = time.Now().UnixMilli()
			if err := f.saveLocked(); err != nil {
				f.mu.Unlock()
				modelFlowError(w, 500, "The download state could not be saved.")
				return
			}
		}
	case "resume":
		if err := f.launchLocked(j); err != nil {
			f.mu.Unlock()
			modelFlowError(w, 409, err.Error())
			return
		}
	default:
		f.mu.Unlock()
		modelFlowError(w, 400, "Unknown download action.")
		return
	}
	out := *j
	f.mu.Unlock()
	writeBenchJSON(w, 200, out)
}
