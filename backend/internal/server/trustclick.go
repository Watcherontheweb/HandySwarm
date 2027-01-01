package server

import (
	"encoding/json"
	"net/http"
	"time"
)

// clickTrustApproval approves one tool card with a click when this session's trust window is open.
// The window is checked here, on the server, against the session and the person. The browser cannot open it.
func (s *Server) clickTrustApproval(w http.ResponseWriter, r *http.Request) {
	if st, msg := s.checkRequest(r, false); st != 0 {
		writeErr(w, st, msg)
		return
	}
	me, sid, ok := s.sessionFrom(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Sign in first")
		return
	}
	if s.passkeySession(sid) == nil {
		writeErr(w, http.StatusUnauthorized, "Sign in with your passkey to approve tool requests.")
		return
	}
	win, why := s.trustOpen(r, sid, me)
	if win == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Approving needs your passkey.", "code": "trust_window_closed", "reason": why})
		return
	}
	var in struct {
		ProposalID string `json:"proposal_id"`
		Option     string `json:"option"`
		Minutes    int    `json:"minutes"`
		Action     string `json:"action"`
	}
	if !approvalBody(r, &in) || in.ProposalID == "" {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return
	}
	if in.Action != "" && in.Action != "approve" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "This action always needs your passkey.", "code": "always_passkey"})
		return
	}
	if in.Option == "" {
		in.Option = "once"
	}
	if !toolGrantOptions[in.Option] || in.Option == "deny" {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return
	}
	if in.Option == "always" || in.Option == "modified" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "This approval always needs your passkey.", "code": "always_passkey"})
		return
	}
	if in.Option == "time" {
		if in.Minutes < 1 || in.Minutes > maxToolGrantMinutes {
			writeErr(w, http.StatusBadRequest, "Choose between 1 and 15 minutes")
			return
		}
	} else if in.Minutes != 0 {
		writeErr(w, http.StatusBadRequest, "Bad request")
		return
	}
	node := s.chatApprovalNode
	if node == nil {
		writeErr(w, http.StatusServiceUnavailable, "Approvals are not available")
		return
	}
	got, err := node.Relay(r.Context(), "/v1/tool-grant/click", map[string]any{
		"proposal_id": in.ProposalID, "option": in.Option, "minutes": in.Minutes, "approver": me,
	})
	if err != nil {
		s.approvalFailed(w, err)
		return
	}
	opened := win.OpenedAt.UTC().Format(time.RFC3339)
	s.auditTrust(me, "approval.decide", in.ProposalID, "approved within the trust window opened at "+opened)
	relayAnswer(w, got)
}

func (s *Server) noteTrustAfterDecide(sid, uid string, got []byte) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(got, &obj) != nil {
		return
	}
	if _, ok := obj["entry_hash"]; !ok {
		return
	}
	s.openTrustWindow(sid, uid, "passkey approval")
}
