package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"skeinworks/shim/internal/node/swarmboard"
)

// Team board routes (/v1/swarm/boards*):
//
//	GET  /v1/swarm/boards                 session: list board sessions, rules, defaults
//	POST /v1/swarm/boards/plan            session: create pending_approval team plan
//	POST /v1/swarm/boards/rules/validate  session (co-owner+ if apply=true): strict JSON/MD rules
//	GET  /v1/swarm/boards/{id}            session or scoped agent token (board:read)
//	POST /v1/swarm/boards/{id}/approve    co-owner+: approve plan and mint scoped agent tokens
//	POST /v1/swarm/boards/{id}/cancel     co-owner+: cancel session and revoke agent tokens
//	POST /v1/swarm/boards/{id}/post       session or scoped agent token (board:post)
//	POST /v1/swarm/boards/{id}/read       session or scoped agent token (board:read)
//	POST /v1/swarm/boards/{id}/signoff    session or scoped agent token (board:verify)
//	POST /v1/swarm/boards/{id}/complete   session: close session (requires verifier sign-off)

func (s *swarmWiring) boards() *swarmboard.Store {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.boardStore == nil {
		st, err := swarmboard.OpenStore(s.boardDir)
		if err != nil {
			st, _ = swarmboard.OpenStore("")
		}
		s.boardStore = st
	}
	return s.boardStore
}

func bearerBoardToken(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		tok := strings.TrimSpace(h[7:])
		if strings.HasPrefix(tok, "sboard_") {
			return tok
		}
	}
	return strings.TrimSpace(r.Header.Get("X-Skein-Board-Token"))
}

func (s *swarmWiring) verifyBoardGetAuth(r *http.Request, sessionID string) (string, error) {
	if tok := bearerBoardToken(r); tok != "" && sessionID != "" {
		agentID, _, err := s.boards().VerifyAgentToken(tok, sessionID, swarmboard.ScopeBoardRead)
		if err != nil {
			return "", refuse(http.StatusUnauthorized, err.Error())
		}
		return agentID, nil
	}
	if _, ok := guiBridgePrincipal(r); ok {
		return "", nil
	}
	if _, err := s.verifyPoPValues(r.Method, r.URL.Path,
		strings.TrimSpace(r.Header.Get(swarmSessionHeader)),
		strings.TrimSpace(r.Header.Get(swarmNonceHeader)),
		strings.TrimSpace(r.Header.Get(swarmSigHeader))); err != nil {
		return "", err
	}
	return "", nil
}

func decodeBoardBody(r *http.Request, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, swarmDecompMaxBody+1))
	if err != nil || len(raw) > swarmDecompMaxBody {
		return refuse(http.StatusRequestEntityTooLarge, "body_too_large")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return refuse(http.StatusBadRequest, "bad_request")
	}
	return nil
}

// handleBoards serves /v1/swarm/boards* routes. Returns false for non-board paths.
func (s *swarmWiring) handleBoards(w http.ResponseWriter, r *http.Request) bool {
	const p = swarmDecompPrefix + "/boards"
	path := r.URL.Path
	if path != p && !strings.HasPrefix(path, p+"/") {
		return false
	}

	if path == p && r.Method == http.MethodGet {
		if _, err := s.verifyBoardGetAuth(r, ""); err != nil {
			writeSwarmErr(w, err)
			return true
		}
		st := s.boards()
		rules, digest := st.Rules()
		writeGate89(w, http.StatusOK, map[string]any{
			"sessions":          st.ListSessions(),
			"rules":             rules,
			"rules_hash":        digest,
			"proposed_defaults": swarmboard.ProposedDefaults(),
		})
		return true
	}

	if path == p+"/plan" && r.Method == http.MethodPost {
		q, err := s.authenticate(r)
		if err != nil {
			writeSwarmErr(w, err)
			return true
		}
		var req swarmboard.PlanRequest
		_ = q.decode("goal", &req.Goal)
		_ = q.decode("mode", &req.Mode)
		_ = q.decode("token_budget", &req.TokenBudget)
		_ = q.decode("round_budget", &req.RoundBudget)
		_ = q.decode("idle_timeout_sec", &req.IdleTimeoutSec)
		_ = q.decode("members", &req.Members)
		_ = q.decode("rules_source", &req.RulesSource)
		sess, err := s.boards().CreatePlan(req)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return true
		}
		writeGate89(w, http.StatusCreated, map[string]any{"session": sess})
		return true
	}

	if path == p+"/rules/validate" && r.Method == http.MethodPost {
		q, err := s.authenticate(r)
		if err != nil {
			writeSwarmErr(w, err)
			return true
		}
		var format, content string
		var apply bool
		_ = q.decode("format", &format)
		_ = q.decode("content", &content)
		_ = q.decode("apply", &apply)
		var cfg swarmboard.TeamRulesConfig
		switch strings.ToLower(strings.TrimSpace(format)) {
		case "json":
			cfg, err = swarmboard.ParseTeamRulesJSON([]byte(content))
		case "markdown", "md", "":
			cfg, err = swarmboard.ParseTeamRulesMarkdown(content)
		default:
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "unsupported_rules_format"})
			return true
		}
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return true
		}
		if apply {
			if err := s.requireAdmin(q.principal); err != nil {
				writeSwarmErr(w, err)
				return true
			}
			if err := s.boards().SetRules(cfg); err != nil {
				writeGate89(w, http.StatusInternalServerError, map[string]string{"error": "save_failed"})
				return true
			}
		}
		writeGate89(w, http.StatusOK, map[string]any{
			"valid":      true,
			"applied":    apply,
			"rules":      cfg,
			"rules_hash": cfg.Digest(),
		})
		return true
	}

	rest := strings.TrimPrefix(path, p+"/")
	parts := strings.SplitN(rest, "/", 2)
	sessionID := strings.TrimSpace(parts[0])
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}
	if sessionID == "" {
		writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return true
	}

	if action == "" && r.Method == http.MethodGet {
		if _, err := s.verifyBoardGetAuth(r, sessionID); err != nil {
			writeSwarmErr(w, err)
			return true
		}
		sess, ok := s.boards().GetSession(sessionID)
		if !ok {
			writeGate89(w, http.StatusNotFound, map[string]string{"error": "session_not_found"})
			return true
		}
		writeGate89(w, http.StatusOK, map[string]any{"session": sess})
		return true
	}

	if r.Method != http.MethodPost {
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return true
	}

	switch action {
	case "approve":
		q, err := s.authenticate(r)
		if err != nil {
			writeSwarmErr(w, err)
			return true
		}
		if err := s.requireAdmin(q.principal); err != nil {
			writeSwarmErr(w, err)
			return true
		}
		sess, tokens, err := s.boards().ApproveSession(sessionID)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return true
		}
		writeGate89(w, http.StatusOK, map[string]any{"session": sess, "agent_tokens": tokens})

	case "run":
		s.handleBoardRun(w, r, sessionID)

	case "cancel":
		q, err := s.authenticate(r)
		if err != nil {
			writeSwarmErr(w, err)
			return true
		}
		if err := s.requireAdmin(q.principal); err != nil {
			writeSwarmErr(w, err)
			return true
		}
		var reason string
		_ = q.decode("reason", &reason)
		sess, err := s.boards().CancelSession(sessionID, reason)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return true
		}
		writeGate89(w, http.StatusOK, map[string]any{"session": sess})

	case "post":
		var req swarmboard.PostRequest
		if tok := bearerBoardToken(r); tok != "" {
			agentID, _, err := s.boards().VerifyAgentToken(tok, sessionID, swarmboard.ScopeBoardPost)
			if err != nil {
				writeGate89(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
				return true
			}
			if err := decodeBoardBody(r, &req); err != nil {
				writeSwarmErr(w, err)
				return true
			}
			if req.AuthorID != "" && req.AuthorID != agentID {
				writeGate89(w, http.StatusForbidden, map[string]string{"error": "author_token_mismatch"})
				return true
			}
			req.AuthorID = agentID
		} else {
			q, err := s.authenticate(r)
			if err != nil {
				writeSwarmErr(w, err)
				return true
			}
			_ = q.decode("author_id", &req.AuthorID)
			_ = q.decode("kind", &req.Kind)
			_ = q.decode("claim", &req.Claim)
			_ = q.decode("method", &req.Method)
			_ = q.decode("check_status", &req.CheckStatus)
			_ = q.decode("cited_error", &req.CitedError)
			_ = q.decode("artifact", &req.Artifact)
			_ = q.decode("mentions", &req.Mentions)
			_ = q.decode("tokens_used", &req.TokensUsed)
		}
		post, sess, err := s.boards().Post(sessionID, req)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return true
		}
		writeGate89(w, http.StatusCreated, map[string]any{"post": post, "session": sess})

	case "read":
		var agentID string
		if tok := bearerBoardToken(r); tok != "" {
			id, _, err := s.boards().VerifyAgentToken(tok, sessionID, swarmboard.ScopeBoardRead)
			if err != nil {
				writeGate89(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
				return true
			}
			agentID = id
		} else {
			q, err := s.authenticate(r)
			if err != nil {
				writeSwarmErr(w, err)
				return true
			}
			_ = q.decode("agent_id", &agentID)
		}
		res, err := s.boards().ReadUnread(sessionID, agentID)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return true
		}
		writeGate89(w, http.StatusOK, res)

	case "signoff":
		var req swarmboard.SignOffRequest
		if tok := bearerBoardToken(r); tok != "" {
			agentID, _, err := s.boards().VerifyAgentToken(tok, sessionID, swarmboard.ScopeBoardVerify)
			if err != nil {
				writeGate89(w, http.StatusForbidden, map[string]string{"error": err.Error()})
				return true
			}
			if err := decodeBoardBody(r, &req); err != nil {
				writeSwarmErr(w, err)
				return true
			}
			req.VerifierID = agentID
		} else {
			q, err := s.authenticate(r)
			if err != nil {
				writeSwarmErr(w, err)
				return true
			}
			_ = q.decode("verifier_id", &req.VerifierID)
			_ = q.decode("approved", &req.Approved)
			_ = q.decode("summary", &req.Summary)
			_ = q.decode("artifact", &req.Artifact)
		}
		sess, err := s.boards().SignOff(sessionID, req)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return true
		}
		writeGate89(w, http.StatusOK, map[string]any{"session": sess})

	case "complete":
		if _, err := s.authenticate(r); err != nil {
			writeSwarmErr(w, err)
			return true
		}
		sess, err := s.boards().CompleteSession(sessionID)
		if err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return true
		}
		writeGate89(w, http.StatusOK, map[string]any{"session": sess})

	default:
		writeGate89(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	}
	return true
}
