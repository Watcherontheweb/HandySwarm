package server

import (
	"context"
	"net/http"
	"strings"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

const ownLineRefusal = "A reserved line works for bots that answer with the local model or OpenCode. Hermes and OpenClaw connect to the model server on their own, so HandySwarm can't hold a line for them."

// ownLineAllowed reports whether a bot answered by this agent can hold its own model-server line.
func ownLineAllowed(agent string) bool {
	return agent != workers.AgentHermes && agent != workers.AgentOpenClaw
}

// agentAdmin is implemented by the worker router: it reports which agents a bot can use and how the
// model server's lines are shared.
type agentAdmin interface {
	AgentStatuses(ctx context.Context) []workers.AgentStatus
	SetAgentAddress(id, address, apiKey string) error
	LineStatus(ctx context.Context, ownBots []string) workers.LineStatus
}

func (s *Server) admin() (agentAdmin, bool) {
	a, ok := s.adapter.(agentAdmin)
	return a, ok
}

// agentLinks: GET /api/agent-links lists the agent choices and whether each one is connected.
func (s *Server) agentLinks(r *http.Request, _ string) (any, error) {
	adm, ok := s.admin()
	if !ok {
		return map[string]any{"agents": []workers.AgentStatus{{ID: workers.AgentDirect, Label: "Local model (direct)", Connected: true, Detail: "Bots answer straight from the local model."}}}, nil
	}
	return map[string]any{"agents": adm.AgentStatuses(r.Context())}, nil
}

// setAgentLink: PUT /api/agent-links/{id} saves where an agent that runs as its own service listens.
// The key is write-only: it is never sent back.
func (s *Server) setAgentLink(r *http.Request, me string) (any, error) {
	adm, ok := s.admin()
	if !ok {
		return nil, fail(http.StatusNotFound, "Agent connections are not available here")
	}
	id, valid := workers.NormalizeAgent(r.PathValue("id"))
	if !valid || id == "" {
		return nil, fail(http.StatusNotFound, "Unknown agent")
	}
	var body struct {
		Address string `json:"address"`
		APIKey  string `json:"api_key"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	adult := false
	_ = s.view(func(db *store.DB) error {
		u := db.User(me)
		adult = u != nil && u.AccountType == model.Human && !u.IsMinor
		return nil
	})
	if !adult {
		return nil, fail(http.StatusForbidden, "Only adult members can change agent connections")
	}
	if err := adm.SetAgentAddress(id, strings.TrimSpace(body.Address), body.APIKey); err != nil {
		return nil, fail(http.StatusBadRequest, err.Error())
	}
	return map[string]any{"agents": adm.AgentStatuses(r.Context())}, nil
}

// linesStatus: GET /api/lines shows how many lines the model server has and which bots hold one.
func (s *Server) linesStatus(r *http.Request, _ string) (any, error) {
	adm, ok := s.admin()
	if !ok {
		return workers.LineStatus{Note: "Lines are not available here.", OwnLineBots: []workers.LineBot{}, SharedLines: []int{}}, nil
	}
	return adm.LineStatus(r.Context(), s.botProfiles.ownLineBots()), nil
}
