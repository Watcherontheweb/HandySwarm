package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/refusalroute"
	"skeinworks/shim/internal/node/swarmdecomp"
)

// Safety-refusal-aware routing routes (/v1/swarm/refusal*).
//
//	GET  /v1/swarm/refusal           session: slot config, counters, boundaries
//	POST /v1/swarm/refusal/config    co-owner+: set enabled, slot models, mode,
//	                                 blocked ranks, model profiles, indicator
//	POST /v1/swarm/refusal/preview   session: assignment-time decision for text
//	POST /v1/swarm/refusal/fallback  session: decision after a model reply
//
// Preview and fallback return fixed labels only; request text and replies are
// never stored or logged. Routing to the slot never changes node policy.

const refusalConfigFile = "refusal-routing.json"

type refusalState struct {
	dir string
	cfg refusalroute.Config
}

func openRefusalState(dir string) *refusalState {
	rs := &refusalState{dir: dir, cfg: refusalroute.DefaultConfig()}
	if dir != "" {
		if raw, err := os.ReadFile(filepath.Join(dir, refusalConfigFile)); err == nil {
			var c refusalroute.Config
			if json.Unmarshal(raw, &c) == nil && c.Normalize() == nil {
				rs.cfg = c
			}
		}
	}
	return rs
}

func (rs *refusalState) save() error {
	if rs.dir == "" {
		return nil
	}
	if err := os.MkdirAll(rs.dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(rs.cfg, "", "  ")
	if err != nil {
		return err
	}
	return benchWriteAtomic(filepath.Join(rs.dir, refusalConfigFile), append(raw, '\n'))
}

func (s *swarmWiring) refusal() *refusalState {
	if s.refusalState == nil {
		s.refusalState = openRefusalState(s.refusalDir)
	}
	return s.refusalState
}

func (s *swarmWiring) rankOfPrincipal(principal string) string {
	return rankOf(s.state(), principal)
}

func (s *swarmWiring) refusalStatus() map[string]any {
	rs := s.refusal()
	return map[string]any{
		"config": map[string]any{
			"enabled":        rs.cfg.Enabled,
			"slot_models":    rs.cfg.SlotModels,
			"slot_model":     rs.cfg.SlotModel(),
			"mode":           rs.cfg.Mode,
			"blocked_ranks":  rs.cfg.BlockedRanks,
			"model_profiles": rs.cfg.ModelProfiles,
			"show_indicator": rs.cfg.ShowIndicator,
		},
		"counters": rs.cfg.Counters,
		"boundaries": map[string]any{
			"names":         refusalroute.Boundaries,
			"policy_bypass": false,
			"statement":     "Routing a chunk to the abliterated slot changes only which model generates text. Existing tool permissions, prompt-injection checks, signed approvals and spend caps apply unchanged. Agent sandboxing and egress firewall enforcement are not enabled yet.",
		},
		"proposed_defaults": map[string]any{
			"enabled":        false,
			"slot_models":    []string{},
			"mode":           refusalroute.ModeFallbackFirst,
			"blocked_ranks":  []string{fold.RankMinor},
			"show_indicator": true,
			"label":          "proposed default",
		},
		"modes":      []string{refusalroute.ModeFallbackFirst, refusalroute.ModePreDispatch},
		"categories": []string{refusalroute.CategorySecurityAnalysis, refusalroute.CategoryMatureFiction, refusalroute.CategoryTroubleshooting, refusalroute.CategoryUserHint},
	}
}

// handleRefusal serves the refusal-routing routes. Returns false when the
// path is not a refusal route.
func (s *swarmWiring) handleRefusal(w http.ResponseWriter, r *http.Request) bool {
	const p = swarmDecompPrefix + "/refusal"
	path := r.URL.Path
	if path != p && !strings.HasPrefix(path, p+"/") {
		return false
	}
	switch {
	case path == p && r.Method == http.MethodGet:
		if _, ok := guiBridgePrincipal(r); !ok {
			if _, err := s.verifyPoPValues(r.Method, path,
				strings.TrimSpace(r.Header.Get(swarmSessionHeader)),
				strings.TrimSpace(r.Header.Get(swarmNonceHeader)),
				strings.TrimSpace(r.Header.Get(swarmSigHeader))); err != nil {
				writeSwarmErr(w, err)
				return true
			}
		}
		s.mu.Lock()
		st := s.refusalStatus()
		s.mu.Unlock()
		writeGate89(w, http.StatusOK, st)
	case path == p+"/config" && r.Method == http.MethodPost:
		q, err := s.authenticate(r)
		if err != nil {
			writeSwarmErr(w, err)
			return true
		}
		if err := s.requireAdmin(q.principal); err != nil {
			writeSwarmErr(w, err)
			return true
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		rs := s.refusal()
		next := rs.cfg
		next.SlotModels = append([]string(nil), rs.cfg.SlotModels...)
		if _, ok := q.fields["enabled"]; ok {
			_ = q.decode("enabled", &next.Enabled)
		}
		if _, ok := q.fields["slot_models"]; ok {
			next.SlotModels = nil
			if err := q.decode("slot_models", &next.SlotModels); err != nil {
				writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
				return true
			}
		}
		if _, ok := q.fields["mode"]; ok {
			_ = q.decode("mode", &next.Mode)
		}
		if _, ok := q.fields["blocked_ranks"]; ok {
			next.BlockedRanks = nil
			_ = q.decode("blocked_ranks", &next.BlockedRanks)
		}
		if _, ok := q.fields["model_profiles"]; ok {
			next.ModelProfiles = nil
			_ = q.decode("model_profiles", &next.ModelProfiles)
		}
		if _, ok := q.fields["show_indicator"]; ok {
			_ = q.decode("show_indicator", &next.ShowIndicator)
		}
		if err := next.Normalize(); err != nil {
			writeGate89(w, http.StatusBadRequest, map[string]string{"error": "invalid_refusal_config"})
			return true
		}
		prev := rs.cfg
		rs.cfg = next
		if err := rs.save(); err != nil {
			rs.cfg = prev
			writeGate89(w, http.StatusInternalServerError, map[string]string{"error": "save_failed"})
			return true
		}
		writeGate89(w, http.StatusOK, s.refusalStatus())
	case (path == p+"/preview" || path == p+"/fallback") && r.Method == http.MethodPost:
		q, err := s.authenticate(r)
		if err != nil {
			writeSwarmErr(w, err)
			return true
		}
		var text, hint, model, reply, id string
		var rerouted bool
		_ = q.decode("text", &text)
		_ = q.decode("hint", &hint)
		_ = q.decode("current_model", &model)
		_ = q.decode("reply", &reply)
		_ = q.decode("chunk_id", &id)
		_ = q.decode("already_rerouted", &rerouted)
		ch := refusalroute.Chunk{ID: id, Text: text, Hint: hint, CurrentModel: model}
		rank := s.rankOfPrincipal(q.principal)
		s.mu.Lock()
		rs := s.refusal()
		var d refusalroute.Decision
		fallback := path == p+"/fallback"
		if fallback {
			d = refusalroute.DecideFallback(rs.cfg, ch, reply, rerouted, rank)
		} else {
			d = refusalroute.DecideAssignment(rs.cfg, ch, rank)
		}
		rs.cfg.Record(d, fallback)
		_ = rs.save()
		s.mu.Unlock()
		writeGate89(w, http.StatusOK, map[string]any{"decision": d})
	default:
		writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
	}
	return true
}

// planRefusalRouting annotates every planned work unit with an
// assignment-time refusal-routing decision (labels only).
func (s *swarmWiring) planRefusalRouting(plan swarmdecomp.DecompositionPlan, job swarmdecomp.JobInput, hint, principal string) []refusalroute.Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs := s.refusal()
	rank := s.rankOfPrincipal(principal)
	out := make([]refusalroute.Decision, 0, len(plan.Units))
	for _, u := range plan.Units {
		text := job.Objective + "\n" + u.Title + "\n" + u.Payload
		d := refusalroute.DecideAssignment(rs.cfg, refusalroute.Chunk{ID: u.ID, Text: text, Hint: hint, CurrentModel: u.TargetWorkerID}, rank)
		rs.cfg.Record(d, false)
		out = append(out, d)
	}
	_ = rs.save()
	return out
}
