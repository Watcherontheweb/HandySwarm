package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"

	"skeinworks/shim/internal/store"
)

func cloudReadBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	r.Body = io.NopCloser(bytes.NewReader(b))
	return b, err
}

// Cloud setup changes use the same Permissions switch and approval history as
// other changes proposed by AI. Every change still requires its own confirmation.
func (s *Server) cloudSetupPermissionBridge(w http.ResponseWriter, r *http.Request, me, sid, nodePath string, h NodeBridgeHandler) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	body, err := cloudReadBody(r)
	if err != nil || len(body) > 1<<20 {
		writeErr(w, http.StatusBadRequest, "Invalid request")
		return
	}
	var fields struct {
		ID      string `json:"id"`
		Approve bool   `json:"approve"`
		Choice  string `json:"choice"`
	}
	if err := json.Unmarshal(body, &fields); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid request")
		return
	}
	approving := nodePath == "/v1/setup/cloud/finish" || fields.Approve
	if approving {
		allowed := false
		_ = s.view(func(db *store.DB) error { allowed = agentActionsAllowed(db, me); return nil })
		if !allowed {
			writeErr(w, http.StatusForbidden, "Letting AI change settings is turned off for your account in Permissions.")
			return
		}
	}
	detail := ""
	switch nodePath {
	case "/v1/setup/cloud/decision":
		sr := httptest.NewRequest(http.MethodGet, "/v1/setup/cloud/status", nil).WithContext(r.Context())
		rec := httptest.NewRecorder()
		h(rec, sr, me, sid, "/v1/setup/cloud/status")
		var st struct {
			Pending *struct {
				ID      string `json:"id"`
				Summary string `json:"summary"`
			} `json:"pending"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &st)
		if st.Pending != nil && st.Pending.ID == fields.ID {
			detail = st.Pending.Summary
		} else {
			detail = "Setup assistant action"
		}
	case "/v1/setup/cloud/finish":
		if fields.Choice == "keep" {
			detail = "Keep the cloud model as a swarm member"
		} else {
			detail = "Hand routing to a local lead model and remove the cloud connection"
		}
	case "/v1/setup/cloud/share":
		detail = "Send a selected file's contents to the cloud AI"
	}
	outcome := "blocked"
	if approving {
		outcome = "allowed"
	}
	err = s.update(me, func(t *tx) error {
		gid := ""
		if gs := t.db.GuildsOf(me); len(gs) > 0 {
			gid = gs[0].ID
		}
		t.audit(gid, "agent_action.cloud_setup", fields.ID, "Setup assistant: "+detail, outcome)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "The permission decision could not be recorded.")
		return
	}
	h(w, r, me, sid, nodePath)
}
