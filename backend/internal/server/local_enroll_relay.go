package server

import (
	"net/http"

	"skeinworks/shim/internal/store"
)

const (
	nodeLocalEnrollPreparePath = "/v1/local-owner/enroll/prepare"
	nodeLocalEnrollFinishPath  = "/v1/local-owner/enroll/finish"
)

// NodeApprovalStatus reports whether a GUI user has an active approving passkey
// and personal device in the node's authority log, or may enroll their initial
// local owner passkey.
type NodeApprovalStatus struct {
	CanApprove bool
	CanEnroll  bool
}

var nodeApprovalStatus func(userID string) NodeApprovalStatus

// SetNodeApprovalStatus wires the node's approval-readiness check into the GUI server.
func SetNodeApprovalStatus(fn func(userID string) NodeApprovalStatus) { nodeApprovalStatus = fn }

// AttachLocalEnrollRelay adds the local owner passkey enrollment relay routes
// and the read-only approval-status route.
func AttachLocalEnrollRelay(s *Server, node ToolGrantNode) {
	s.handle("GET /api/auth/passkey/approval-status", s.api(s.passkeyApprovalStatus))
	s.handle("POST /api/auth/passkey/enroll/prepare", func(w http.ResponseWriter, r *http.Request) {
		s.localEnrollRelay(w, r, node, false)
	})
	s.handle("POST /api/auth/passkey/enroll/finish", func(w http.ResponseWriter, r *http.Request) {
		s.localEnrollRelay(w, r, node, true)
	})
}

func (s *Server) passkeyApprovalStatus(r *http.Request, me string) (any, error) {
	_, sid, _ := s.sessionFrom(r)
	passkeySess := sid != "" && s.passkeySession(sid) != nil
	var hasPasskey, isOwner bool
	_ = s.view(func(db *store.DB) error {
		hasPasskey = len(db.AppPasskeys(me)) > 0
		isOwner = db.ServerOwner() == me
		return nil
	})
	var st NodeApprovalStatus
	if nodeApprovalStatus != nil {
		st = nodeApprovalStatus(me)
	}
	return map[string]any{
		"has_passkey":     hasPasskey,
		"passkey_session": passkeySess,
		"is_owner":        isOwner,
		"can_approve":     st.CanApprove,
		"can_enroll":      st.CanEnroll && hasPasskey && passkeySess,
	}, nil
}

func (s *Server) localEnrollRelay(w http.ResponseWriter, r *http.Request, node ToolGrantNode, finish bool) {
	path := nodeLocalEnrollPreparePath
	if finish {
		path = nodeLocalEnrollFinishPath
	}
	p, ok := s.relayAuth(w, r, path)
	if !ok {
		return
	}
	var in struct {
		SessionID    string            `json:"session_id"` // ignored
		CredentialID string            `json:"credential_id"`
		PrepareID    string            `json:"prepare_id"`
		Assertion    ApprovalAssertion `json:"assertion"`
	}
	a := &in.Assertion
	okBody := approvalBody(r, &in)
	if finish {
		okBody = okBody && plainText(in.PrepareID, maxApprovalID) &&
			b64urlField(a.CredentialID) && b64urlField(a.AuthenticatorData) && b64urlField(a.ClientDataJSON) && b64urlField(a.Signature)
	} else {
		okBody = okBody && in.PrepareID == "" && *a == (ApprovalAssertion{}) && (in.CredentialID == "" || b64urlField(in.CredentialID))
	}
	if !okBody {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return
	}
	s.noteActivity(r, p.SessionID)
	body := map[string]any{"session_id": p.SessionID, "nonce": p.Nonce, "sig": p.Sig}
	if finish {
		body["prepare_id"] = in.PrepareID
		body["assertion"] = map[string]string{
			"credential_id": a.CredentialID, "authenticator_data": a.AuthenticatorData,
			"client_data_json": a.ClientDataJSON, "signature": a.Signature,
		}
	} else if in.CredentialID != "" {
		body["credential_id"] = in.CredentialID
	}
	got, err := node.Relay(r.Context(), path, body)
	if err != nil {
		s.approvalFailed(w, err)
		return
	}
	relayAnswer(w, got)
}
