package server

// G5-21: the GUI server's relay for the tool approval card (G5-09 page, G5-07 and G5-23 node routes). The browser
// signs its proof of possession for the node path; the server takes the session id from the cookie, forwards the
// browser's nonce and signature with a body it builds itself, ignores any session id the browser sends, and passes
// node refusals through with a fixed message. The server never signs and nothing here waits or retries.

import (
	"context"
	"encoding/json"
	"net/http"

	"skeinworks/shim/internal/store"
)

const (
	nodeToolProposalsPath    = "/v1/tool/proposals"
	nodeToolProposalsDeny    = "/v1/tool/proposals/deny"
	nodeToolGrantPreparePath = "/v1/tool-grant/prepare"
	nodeToolGrantDecidePath  = "/v1/tool-grant/decide"
	// toolProposalsPoPMethod is the method the node binds the proposal routes' proof to.
	toolProposalsPoPMethod = "proposals"
	maxToolGrantMinutes    = 15
)

// ToolGrantNode is the node's tool approval endpoints as the GUI server reaches them: one JSON POST to a node path,
// answering the body of a 200. A refusal is an *ApprovalError; any other error means the node did not answer.
type ToolGrantNode interface {
	Relay(ctx context.Context, path string, body map[string]any) ([]byte, error)
}

var _ ToolGrantNode = (*ApprovalClient)(nil)

// Relay sends one body to a node path over the approval client's socket.
func (c *ApprovalClient) Relay(ctx context.Context, path string, body map[string]any) ([]byte, error) {
	return c.post(ctx, path, body)
}

// AttachToolGrantRelay adds the four tool approval routes to s, answering from node. Process wiring calls it once,
// before the server takes requests (cmd/skein-shim).
func AttachToolGrantRelay(s *Server, node ToolGrantNode) {
	s.chatApprovalNode = node
	s.handle("POST /api/tool-grant/click", s.clickTrustApproval)
	s.handle("POST /api/tool-proposals", func(w http.ResponseWriter, r *http.Request) { s.toolProposalsRelay(w, r, node, false) })
	s.handle("POST /api/tool-proposals/deny", func(w http.ResponseWriter, r *http.Request) { s.toolProposalsRelay(w, r, node, true) })
	s.handle("POST /api/tool-grant/prepare", func(w http.ResponseWriter, r *http.Request) { s.toolGrantRelay(w, r, node, false) })
	s.handle("POST /api/tool-grant/decide", func(w http.ResponseWriter, r *http.Request) { s.toolGrantRelay(w, r, node, true) })
}

var toolGrantOptions = map[string]bool{"once": true, "time": true, "always": true, "modified": true}

// relayAnswer writes a 200 answer from the node only when it is a JSON object; anything else is a 503.
func relayAnswer(w http.ResponseWriter, got []byte) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(got, &obj) != nil {
		writeErr(w, http.StatusServiceUnavailable, "the node is not answering")
		return
	}
	writeJSON(w, http.StatusOK, obj)
}

func (s *Server) toolProposalsRelay(w http.ResponseWriter, r *http.Request, node ToolGrantNode, deny bool) {
	path := nodeToolProposalsPath
	if deny {
		path = nodeToolProposalsDeny
	}
	p, ok := s.relayAuth(w, r, path)
	if !ok {
		return
	}
	var in struct {
		SessionID  string `json:"session_id"` // ignored
		ProposalID string `json:"proposal_id"`
	}
	if !approvalBody(r, &in) || (deny && !plainText(in.ProposalID, maxApprovalID)) || (!deny && in.ProposalID != "") {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return
	}
	s.noteActivity(r, p.SessionID)
	body := map[string]any{"session": p.SessionID, "nonce": p.Nonce, "method": toolProposalsPoPMethod, "target": path, "sig": p.Sig}
	if deny {
		body["proposal_id"] = in.ProposalID
	}
	got, err := node.Relay(r.Context(), path, body)
	if err != nil {
		s.approvalFailed(w, err)
		return
	}
	relayAnswer(w, got)
}

func (s *Server) toolGrantRelay(w http.ResponseWriter, r *http.Request, node ToolGrantNode, decide bool) {
	path := nodeToolGrantPreparePath
	if decide {
		path = nodeToolGrantDecidePath
	}
	if st, msg := s.checkRequest(r, false); st != 0 {
		writeErr(w, st, msg)
		return
	}
	if uid, sid, ok := s.sessionFrom(r); ok && s.passkeySession(sid) == nil {
		hasPK := false
		_ = s.view(func(db *store.DB) error {
			hasPK = len(db.AppPasskeys(uid)) > 0
			return nil
		})
		if !hasPK {
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error": "Set up a passkey first in the Passkey menu, then sign in with your passkey to approve.",
				"code":  "passkey_setup_needed",
			})
		} else {
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error": "Sign in with your passkey to approve tool requests.",
				"code":  "passkey_signin_needed",
			})
		}
		return
	}
	p, ok := s.relayAuth(w, r, path)
	if !ok {
		return
	}
	var in struct {
		SessionID  string            `json:"session_id"` // ignored
		PrepareID  string            `json:"prepare_id"`
		ProposalID string            `json:"proposal_id"`
		Option     string            `json:"option"`
		Minutes    int               `json:"minutes"`
		Assertion  ApprovalAssertion `json:"assertion"`
	}
	a := &in.Assertion
	okBody := approvalBody(r, &in) && plainText(in.ProposalID, maxApprovalID) && toolGrantOptions[in.Option] &&
		in.Minutes >= 0 && in.Minutes <= maxToolGrantMinutes && (in.Option == "time") == (in.Minutes > 0)
	if decide {
		okBody = okBody && plainText(in.PrepareID, maxApprovalID) &&
			b64urlField(a.CredentialID) && b64urlField(a.AuthenticatorData) && b64urlField(a.ClientDataJSON) && b64urlField(a.Signature)
	} else {
		okBody = okBody && in.PrepareID == "" && *a == (ApprovalAssertion{})
	}
	if !okBody {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return
	}
	s.noteActivity(r, p.SessionID)
	body := map[string]any{"session_id": p.SessionID, "nonce": p.Nonce, "sig": p.Sig, "proposal_id": in.ProposalID, "option": in.Option, "minutes": in.Minutes}
	if decide {
		body["prepare_id"] = in.PrepareID
		body["assertion"] = map[string]string{
			"credential_id": a.CredentialID, "authenticator_data": a.AuthenticatorData,
			"client_data_json": a.ClientDataJSON, "signature": a.Signature,
		}
	}
	got, err := node.Relay(r.Context(), path, body)
	if err != nil {
		s.approvalFailed(w, err)
		return
	}
	if decide {
		if uid, sid, ok := s.sessionFrom(r); ok {
			s.noteTrustAfterDecide(sid, uid, got)
		}
	}
	relayAnswer(w, got)
}
