// Gate 12 approval engine routes: reads, evaluation, batches, widenings,
// direction grants and signed settings.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"skeinworks/shim/internal/node/approvalctx"
	"skeinworks/shim/internal/node/approvaltier"
)

func approvalSig(s string) []byte {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	b, err := approvalDecodeKey(s)
	if err != nil {
		return []byte{0} // present but malformed: fails verification
	}
	return b
}

func approvalBadSigErr(err error) error {
	switch {
	case errors.Is(err, approvaltier.ErrHardGate), errors.Is(err, approvaltier.ErrRefuse),
		errors.Is(err, approvalctx.ErrDirectionHardGate):
		return refuse(http.StatusForbidden, "hard_gate_never_lowered")
	case errors.Is(err, approvaltier.ErrAgentMade), errors.Is(err, approvalctx.ErrDirectionNotHuman),
		errors.Is(err, approvalctx.ErrModelMadeSwitch):
		return refuse(http.StatusForbidden, "not_human_admin")
	case errors.Is(err, approvaltier.ErrNotAdmin), errors.Is(err, approvaltier.ErrNoAdminKey),
		errors.Is(err, approvalctx.ErrUnknownAdmin), errors.Is(err, approvalctx.ErrNotAdminSwitch),
		errors.Is(err, approvalctx.ErrDirectionUnknownApprover), errors.Is(err, approvalctx.ErrUnknownCapPrincipal):
		return refuse(http.StatusForbidden, "not_admin_or_no_key")
	case errors.Is(err, approvaltier.ErrUnsigned), errors.Is(err, approvalctx.ErrUnsigned),
		errors.Is(err, approvalctx.ErrUnsignedSwitch), errors.Is(err, approvalctx.ErrDirectionUnsigned),
		errors.Is(err, approvalctx.ErrUnsignedCapChange):
		return refuse(http.StatusForbidden, "signature_required")
	case errors.Is(err, approvaltier.ErrAlreadyWidened):
		return refuse(http.StatusConflict, "already_widened")
	case errors.Is(err, approvaltier.ErrNotWidened), errors.Is(err, approvalctx.ErrDirectionNotFound):
		return refuse(http.StatusNotFound, "not_found")
	}
	return refuse(http.StatusBadRequest, "refused: "+err.Error())
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

func (a *approvalWiring) openBatchesLocked() []map[string]any {
	out := []map[string]any{}
	batches, err := a.board.Batches()
	if err != nil {
		return out
	}
	for _, b := range batches {
		items := []map[string]any{}
		hard := false
		for _, it := range b.Items {
			if it.HardGate() {
				hard = true
			}
			row := map[string]any{"ask_id": it.ID, "task": it.Task, "kind": it.Kind, "tool": it.Tool,
				"scope": it.Scope, "tier": it.Tier.String(), "risk": it.Risk.String(), "hard_gate": it.HardGate()}
			if c, ok := a.cards[it.ID]; ok {
				row["card"] = approvalCardJSON(c)
			}
			items = append(items, row)
		}
		out = append(out, map[string]any{
			"batch_id": b.ID, "task": b.Task, "kind": b.Kind, "tool": b.Tool, "scope": b.Scope,
			"risk": b.Risk.String(), "batchable": b.Batchable(), "hard_gate": hard,
			"needs_signature": b.Risk == approvalctx.BatchRiskSensitive,
			"items":           items,
		})
	}
	return out
}

func approvalCardJSON(c approvalctx.Card) map[string]any {
	opts := []map[string]any{}
	for _, o := range c.Options {
		opts = append(opts, map[string]any{"id": o.ID, "label": o.Label, "deny": o.Deny, "needs_passkey": o.NeedsPasskey})
	}
	return map[string]any{
		"id": c.ID, "what": c.What, "scope": c.Scope, "requested_by": c.RequestedBy, "reason_code": c.ReasonCode,
		"model_reason": c.ModelReason, "verdict": c.Verdict, "verdict_reason": c.VerdictReason,
		"bidi_flagged": c.BidiFlagged, "truncated": c.Truncated, "options": opts, "text": c.Text(),
	}
}

func approvalDirJSON(g approvalctx.DirectionGrant) map[string]any {
	return map[string]any{
		"grant_id": g.ID, "principal": g.Principal, "kind": g.Scope.Kind.String(),
		"task_id": g.Scope.TaskID, "project_id": g.Scope.ProjectID, "tool": g.Scope.Tool,
		"paths": g.Scope.Paths, "domain": g.Scope.Domain,
		"revoked": g.Revoked, "voided": g.Voided, "ended": g.Ended,
	}
}

func (a *approvalWiring) handleStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.readRoute(w, r); !ok {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keyMu.RLock()
	nkeys := len(a.keys)
	a.keyMu.RUnlock()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"method":            string(a.method),
		"methods":           []string{"rules_only", "single_judge", "council"},
		"model_may_approve": a.authority.MayApprove(),
		"tighten_only":      !a.authority.MayApprove(),
		"ask_cap":           a.counter.Cap(),
		"open_batches":      len(a.openBatchesLocked()),
		"direction_grants":  len(a.dirs.Review()),
		"journal_entries":   a.journal.Len(),
		"widenings":         len(a.table.AutoAllowList()),
		"approval_keys":     nkeys,
		"judge_configured":  a.judgeEP != "",
		"council_members":   len(a.councilEP),
		"journal_local":     true,
	})
}

func (a *approvalWiring) handleTiers(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.readRoute(w, r); !ok {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	q := r.URL.Query()
	if p := q.Get("point"); p != "" {
		act := q.Get("action")
		writeBenchJSON(w, http.StatusOK, map[string]any{
			"point": p, "action": act, "level": a.table.Tier(p, act).String(),
			"hard_gate_point": approvaltier.HardGate(p), "widened": a.table.Widened(p, act),
		})
		return
	}
	rows := []map[string]any{}
	for _, p := range approvaltier.Points() {
		acts := approvaltier.Actions(p)
		if len(acts) == 0 {
			rows = append(rows, map[string]any{"point": p, "action": "", "level": a.table.Tier(p, "").String(), "hard_gate_point": true})
			continue
		}
		for _, act := range acts {
			rows = append(rows, map[string]any{"point": p, "action": act, "level": a.table.Tier(p, act).String(),
				"hard_gate_point": approvaltier.HardGate(p), "widened": a.table.Widened(p, act)})
		}
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"tiers": rows, "widenings": a.table.AutoAllowList(), "widening_journal": a.table.Journal(),
		"hard_gate_points": approvaltier.HardGatePoints(),
	})
}

func (a *approvalWiring) handleBatches(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.readRoute(w, r); !ok {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, map[string]any{"batches": a.openBatchesLocked(), "decided": a.board.Records()})
}

func (a *approvalWiring) handleDirections(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.readRoute(w, r); !ok {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	live := []map[string]any{}
	for _, g := range a.dirs.Review() {
		live = append(live, approvalDirJSON(g))
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"directions": live, "journal": a.dirs.Journal()})
}

func (a *approvalWiring) handleJournal(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.readRoute(w, r); !ok {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	day := a.now().UnixMilli()
	if d := r.URL.Query().Get("day_ms"); d != "" {
		if v, err := strconv.ParseInt(d, 10, 64); err == nil {
			day = v
		}
	}
	recs := a.journal.Records()
	if recs == nil {
		recs = []approvalctx.DecisionRecord{}
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"records": recs, "review": a.journal.Review(), "summary": a.journal.Summary(day),
		"direction_journal": a.dirs.Journal(), "widening_journal": a.table.Journal(),
		"local_only": true, "shareable": false,
	})
}

// ---------------------------------------------------------------------------
// Journal helper
// ---------------------------------------------------------------------------

func (a *approvalWiring) logLocked(r approvalctx.DecisionRecord) {
	if _, err := a.journal.Log(r); err != nil {
		return
	}
	a.jlog = append(a.jlog, r)
	a.saveJSON("journal.json", a.jlog)
}

// ---------------------------------------------------------------------------
// Evaluate
// ---------------------------------------------------------------------------

type approvalEvalReq struct {
	TaskID        string                           `json:"task_id"`
	ProjectID     string                           `json:"project_id"`
	Root          string                           `json:"root"`
	Initiation    string                           `json:"initiation"`
	Point         string                           `json:"point"`
	TierAction    string                           `json:"tier_action"`
	Kind          string                           `json:"kind"`
	Tool          string                           `json:"tool"`
	Writes        bool                             `json:"writes"`
	Sends         bool                             `json:"sends"`
	Network       bool                             `json:"network"`
	InScope       bool                             `json:"in_scope"`
	Args          []string                         `json:"args"`
	Tainted       bool                             `json:"tainted"`
	Untrusted     bool                             `json:"untrusted"`
	Dirty         bool                             `json:"dirty"`
	Known         *bool                            `json:"known"`
	Scope         string                           `json:"scope"`
	Agent         string                           `json:"agent"`
	Statement     string                           `json:"statement"`
	Undoable      bool                             `json:"undoable"`
	ModelReason   string                           `json:"model_reason"`
	Paths         []string                         `json:"paths"`
	Domain        string                           `json:"domain"`
	Private       bool                             `json:"private"`
	SetupDiff     []approvalctx.SetupEditDiffEntry `json:"setup_diff,omitempty"`
	SetupEvidence *approvalctx.SetupEditEvidence   `json:"setup_evidence,omitempty"`
}

func approvalCtxTier(l approvaltier.Level) approvalctx.Tier {
	switch l {
	case approvaltier.LevelHardGate:
		return approvalctx.TierHardGate
	case approvaltier.LevelAsk, approvaltier.LevelRefuse:
		return approvalctx.TierSensitive
	}
	return approvalctx.TierRoutine
}

func approvalReasonCode(level approvaltier.Level, c approvalctx.Context, act approvalctx.Action, rules approvalctx.Outcome) string {
	switch {
	case level == approvaltier.LevelHardGate:
		return approvalctx.ReasonHardGate
	case c.Unclean() || rules == approvalctx.Held:
		return approvalctx.ReasonTaintedContext
	case !act.InScope:
		return approvalctx.ReasonOutsideTask
	case level == approvaltier.LevelAsk:
		return approvalctx.ReasonSensitiveChange
	case !c.Complete():
		return approvalctx.ReasonUnknownTarget
	}
	return approvalctx.ReasonScopeWidened
}

func (a *approvalWiring) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	_, raw, ok := a.adminRoute(w, r)
	if !ok {
		return
	}
	var in approvalEvalReq
	if err := json.Unmarshal(raw, &in); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	if strings.TrimSpace(in.TaskID) == "" || strings.TrimSpace(in.Tool) == "" || strings.TrimSpace(in.Point) == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "task_id_tool_and_point_required"))
		return
	}
	if in.Kind == "" {
		in.Kind = in.Point
	}
	if in.Scope == "" {
		in.Scope = in.Root
	}
	if in.Scope == "" {
		in.Scope = "this task"
	}
	if in.Agent == "" {
		in.Agent = "agent"
	}
	if in.Statement == "" {
		in.Statement = "Run " + in.Tool
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	level := a.table.Tier(in.Point, in.TierAction)
	known := true
	if in.Known != nil {
		known = *in.Known
	}
	act := approvalctx.Action{
		Tool: in.Tool, Writes: in.Writes, Sends: in.Sends, Network: in.Network,
		InScope: in.InScope, ArgsListed: approvalctx.ArgsInInitiation(in.Initiation, in.Args),
		AutoAllow: level == approvaltier.LevelAutoAllow && !a.table.Widened(in.Point, in.TierAction),
		Widened:   a.table.Widened(in.Point, in.TierAction),
	}
	cctx := approvalctx.Context{TaskID: in.TaskID, Initiation: in.Initiation, Root: in.Root,
		Tainted: in.Tainted, Untrusted: in.Untrusted, Dirty: in.Dirty, Known: known}
	tier := approvalCtxTier(level)
	rules := approvalctx.Decide(act, cctx, tier)
	reason := approvalctx.Reason(act, cctx, tier)
	outcome := rules
	method := approvalctx.MethodRule
	judgeName, verdict := "", ""
	hard := level == approvaltier.LevelHardGate || rules == approvalctx.HardGate

	// Optional judge or Silent Council. Both are tighten-only unless an admin
	// signed the authority switch, and neither ever clears a hard gate.
	if !hard && level != approvaltier.LevelRefuse {
		switch a.method {
		case approvalctx.JudgeMethodSingleJudge:
			method = approvalctx.MethodJudge
			if a.judgeEP == "" {
				outcome = approvalctx.Held
				reason = "no judge model is available"
			} else {
				j := &approvalJudge{a: a, endpoint: a.judgeEP}
				res := approvalctx.NewHook(approvalctx.Config{Judge: j, Authority: a.authority}).Decide(r.Context(), act, cctx, tier)
				outcome = res.Outcome
				judgeName = "local-judge"
				verdict = j.verdict
				if outcome != rules {
					reason = "the judge tightened the rules result"
				}
			}
		case approvalctx.JudgeMethodCouncil:
			method = approvalctx.MethodCouncil
			rulesDec := approvalctx.DecisionHold
			if rules == approvalctx.AutoAllowed {
				rulesDec = approvalctx.DecisionAllow
			}
			specs := []approvalctx.CouncilSpec{}
			for _, ep := range a.councilEP {
				specs = append(specs, approvalctx.CouncilSpec{ID: ep.ID, Family: ep.Family, Running: true,
					Member: approvalMember{a: a, endpoint: ep.Endpoint}})
			}
			cres, _ := approvalctx.RunCouncil(r.Context(), approvalctx.CouncilRequest{
				Request: approvalctx.SafeField(in.Tool), Rules: rulesDec, HardGate: hard, Private: true,
				LowRiskAsk: rules == approvalctx.Ask && approvalctx.Eligible(act),
				Facts:      []string{"tier=" + tier.String(), "rules=" + string(rules)},
			}, approvalctx.CouncilConfig{Members: specs, Limits: approvalctx.DefaultLimits(), Switched: a.authority.MayApprove(), CloudOptIn: false})
			verdict = string(cres.Verdict)
			judgeName = "silent-council"
			if cres.Held {
				if rules == approvalctx.AutoAllowed || rules == approvalctx.Ask {
					outcome = approvalctx.Held
					reason = "the council did not clear the action"
				}
			} else if cres.Decision == approvalctx.DecisionAllow {
				outcome = approvalctx.AutoAllowed
			}
		}
	}
	if hard {
		outcome = approvalctx.HardGate
	}
	if level == approvaltier.LevelRefuse {
		outcome = approvalctx.Held
		reason = "the action is refused by the tier table"
	}

	// A live signed human direction grant may cover a non-hard ask.
	coveredBy := ""
	if !hard && level != approvaltier.LevelRefuse && (outcome == approvalctx.Ask || outcome == approvalctx.Held) && !cctx.Unclean() {
		req := approvalctx.DirectionRequest{TaskID: in.TaskID, ProjectID: in.ProjectID, Tool: in.Tool,
			Paths: in.Paths, Domain: in.Domain, Tier: tier, Tainted: in.Tainted}
		for _, g := range a.dirs.Review() {
			if ok, _ := a.dirs.Covers(g, req); ok {
				coveredBy = g.ID
				outcome = approvalctx.AutoAllowed
				reason = "covered by a signed direction grant"
				break
			}
		}
	}

	askID := ""
	askStatus := ""
	var card *approvalctx.Card
	batched := false
	if outcome != approvalctx.AutoAllowed {
		if hard {
			askID = "hard-" + in.TaskID + "-" + strconv.Itoa(len(a.asks)+1)
			askStatus = "shown_alone"
		} else {
			h, err := a.counter.Ask(in.TaskID, in.Kind+" "+in.Tool)
			if err != nil {
				writeBenchErr(w, refuse(http.StatusBadRequest, "bad_ask"))
				return
			}
			askID = h.ID
			askStatus = h.Status.String()
			if h.Status == approvalctx.StatusHeld && outcome == approvalctx.Ask {
				outcome = approvalctx.Held
				reason = "the per-task ask cap is reached; held for one later batch"
			}
			if h.Status == approvalctx.StatusSuppressed {
				outcome = approvalctx.Held
				reason = "this action was already denied in this task"
			}
		}
		if askStatus != approvalctx.StatusSuppressed.String() {
			cd, err := approvalctx.BuildCard(approvalctx.CardInput{
				ID: askID, Action: in.Statement, Undoable: in.Undoable, Scope: in.Scope, Agent: in.Agent,
				ReasonCode: approvalReasonCode(level, cctx, act, rules), ModelReason: in.ModelReason,
				JudgeVerdict: verdict, TaskID: in.TaskID,
				SetupDiff: in.SetupDiff, SetupEvidence: in.SetupEvidence,
			})
			if err == nil {
				card = &cd
				a.cards[askID] = cd
			}
		}
		bt := tier
		if hard {
			bt = approvalctx.TierHardGate
		}
		risk := approvalctx.BatchRiskLow
		if in.Writes || in.Sends || in.Network || level == approvaltier.LevelAsk {
			risk = approvalctx.BatchRiskMedium
		}
		if hard {
			risk = approvalctx.BatchRiskSensitive
		}
		if askStatus != approvalctx.StatusHeld.String() && askStatus != approvalctx.StatusSuppressed.String() {
			if err := a.board.Add(approvalctx.BatchAsk{ID: askID, Task: in.TaskID, Kind: in.Kind, Tool: in.Tool,
				Scope: in.Scope, Tier: bt, Risk: risk}); err == nil {
				batched = !hard
			}
		}
		a.saveBatchesLocked()
		a.asks[askID] = approvalAskMeta{TaskID: in.TaskID, Action: in.Kind + " " + in.Tool, Tier: bt}
	}

	rec := approvalctx.DecisionRecord{TaskID: in.TaskID, Kind: in.Kind, Tier: tier, Method: method,
		Judge: judgeName, Verdict: verdict, Reason: approvalShortReason(reason)}
	if act.Widened {
		rec.Widened = true
	}
	switch outcome {
	case approvalctx.AutoAllowed:
		rec.Outcome = approvalctx.DecisionAutoAllowed
		rec.AutoAllow = true
	case approvalctx.HardGate:
		rec.Outcome = approvalctx.DecisionRefused
	default:
		rec.Outcome = approvalctx.DecisionRefused
	}
	if level == approvaltier.LevelRefuse {
		rec.Outcome = approvalctx.DecisionRefused
	}
	if coveredBy != "" {
		rec.Rules = []string{"direction:" + coveredBy}
	}
	a.logLocked(rec)

	resp := map[string]any{
		"outcome": string(outcome), "reason": reason, "level": level.String(), "rules_outcome": string(rules),
		"method": method, "hard_gate": hard, "refused": level == approvaltier.LevelRefuse,
		"ask_id": askID, "ask_status": askStatus, "batched": batched, "covered_by_direction": coveredBy,
		"judge_verdict": verdict,
	}
	if card != nil {
		resp["card"] = approvalCardJSON(*card)
	}
	if hard {
		resp["note"] = "hard gate: shown alone, never batched, never auto-allowed; only its own signed human approval lifts it"
	}
	writeBenchJSON(w, http.StatusOK, resp)
}

func approvalShortReason(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\r", " ")
	if strings.TrimSpace(s) == "" {
		return "no reason recorded"
	}
	rs := []rune(s)
	if len(rs) > approvalctx.MaxReasonRunes {
		s = string(rs[:approvalctx.MaxReasonRunes])
	}
	return s
}

var _ = context.Background
var _ = time.Second
var _ = bytes.Equal

// ---------------------------------------------------------------------------
// Guardian desktop quit-approval routes
// ---------------------------------------------------------------------------

func (a *approvalWiring) desktopStore() *desktopRoutes {
	if a.desktop == nil {
		return nil
	}
	return a.desktop()
}

func (a *approvalWiring) handleQuitRequests(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.readRoute(w, r); !ok {
		return
	}
	d := a.desktopStore()
	requests := []*quitApproval{}
	quitPolicy := ""
	if d != nil {
		_, quitPolicy = d.authority()
		d.mu.Lock()
		q := d.loadApproval()
		d.mu.Unlock()
		if q != nil {
			requests = append(requests, q)
		}
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"requests":    requests,
		"quit_policy": quitPolicy,
	})
}

func (a *approvalWiring) handleQuitRequestDecide(w http.ResponseWriter, r *http.Request) {
	principal, raw, ok := a.adminRoute(w, r)
	if !ok {
		return
	}
	if r.Header.Get(desktopHeader) == "1" {
		writeBenchErr(w, refuse(http.StatusForbidden, "self_approval_refused"))
		return
	}
	var req struct {
		ID       string `json:"id"`
		Decision string `json:"decision"`
	}
	if err := json.Unmarshal(raw, &req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	var approve bool
	switch strings.ToLower(strings.TrimSpace(req.Decision)) {
	case "approve":
		approve = true
	case "deny":
		approve = false
	default:
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_decision"))
		return
	}
	d := a.desktopStore()
	if d == nil {
		writeBenchErr(w, refuse(http.StatusConflict, "quit_request_conflict"))
		return
	}
	q, err := d.DecideQuitRequestBy(strings.TrimSpace(req.ID), approve, principal)
	if err != nil {
		if errors.Is(err, errSelfApprovalRefused) {
			writeBenchErr(w, refuse(http.StatusForbidden, "self_approval_refused"))
			return
		}
		writeBenchErr(w, refuse(http.StatusConflict, "quit_request_conflict"))
		return
	}
	outcome := approvalctx.DecisionDenied
	if approve {
		outcome = approvalctx.DecisionAllowed
	}
	a.mu.Lock()
	a.logLocked(approvalctx.DecisionRecord{
		TaskID:   "desktop.quit:" + q.ID,
		Kind:     "desktop_quit_decision",
		Tier:     approvalctx.TierHardGate,
		Method:   approvalctx.MethodSigned,
		Outcome:  outcome,
		Approver: principal,
		Reason:   "guardian " + strings.ToLower(strings.TrimSpace(req.Decision)) + " desktop quit request " + q.ID,
	})
	a.mu.Unlock()
	writeBenchJSON(w, http.StatusOK, map[string]any{"request": q})
}
