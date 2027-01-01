// Gate 12 approval engine mutations: batch decisions, signed tier widenings,
// signed direction grants and revocations, and signed admin settings.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"skeinworks/shim/internal/node/approvalctx"
	"skeinworks/shim/internal/node/approvaltier"
)

// ---------------------------------------------------------------------------
// Batch decisions
// ---------------------------------------------------------------------------

// ApprovalBatchPreimage is what a human signs to decide a sensitive batch.
func ApprovalBatchPreimage(batchID, decision, principal string, selected []string) []byte {
	return []byte(strings.Join(append([]string{approvalBatchDomain, batchID, decision, principal}, selected...), "\x00"))
}

func (a *approvalWiring) handleBatchDecide(w http.ResponseWriter, r *http.Request) {
	caller, raw, ok := a.adminRoute(w, r)
	if !ok {
		return
	}
	var in struct {
		BatchID   string   `json:"batch_id"`
		Decision  string   `json:"decision"`
		Selected  []string `json:"selected"`
		Signature string   `json:"signature"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	batch, found := a.board.Batch(in.BatchID)
	if !found {
		writeBenchErr(w, refuse(http.StatusNotFound, "unknown_batch"))
		return
	}
	dec := approvalctx.BatchDecision(in.Decision)
	hard := false
	for _, it := range batch.Items {
		if it.HardGate() {
			hard = true
		}
	}
	if hard && dec != approvalctx.BatchDecisionDeny {
		writeBenchErr(w, refuse(http.StatusForbidden, "hard_gate_needs_its_own_signed_approval"))
		return
	}
	signed := false
	if sig := approvalSig(in.Signature); len(sig) > 0 {
		pub, ok := a.humanKey(caller)
		if !ok || !ed25519.Verify(pub, ApprovalBatchPreimage(in.BatchID, in.Decision, caller, in.Selected), sig) {
			writeBenchErr(w, refuse(http.StatusForbidden, "bad_signature"))
			return
		}
		signed = true
	}
	if dec != approvalctx.BatchDecisionDeny && batch.Risk == approvalctx.BatchRiskSensitive && !signed {
		writeBenchErr(w, refuse(http.StatusForbidden, "signature_required"))
		return
	}
	recs, err := a.board.Decide(in.BatchID, approvalctx.BatchChoice{Decision: dec, Selected: in.Selected, Principal: caller, Signed: signed})
	if err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "refused: "+err.Error()))
		return
	}
	a.saveBatchesLocked()
	out := []map[string]any{}
	for _, rec := range recs {
		meta := a.asks[rec.AskID]
		jr := approvalctx.DecisionRecord{TaskID: rec.Task, Kind: "batch_decision", Tier: meta.Tier,
			Reason: approvalShortReason("batch " + string(dec) + " for " + rec.AskID)}
		if dec == approvalctx.BatchDecisionDeny {
			jr.Outcome = approvalctx.DecisionDenied
			jr.Method = approvalctx.MethodRule
			if meta.TaskID != "" {
				_ = a.counter.Deny(meta.TaskID, meta.Action)
			}
		} else {
			jr.Outcome = approvalctx.DecisionAllowed
			jr.Method = approvalctx.MethodRule
			if signed {
				jr.Method = approvalctx.MethodSigned
				jr.Approver = caller
			}
		}
		a.logLocked(jr)
		delete(a.cards, rec.AskID)
		out = append(out, map[string]any{"batch_id": rec.BatchID, "ask_id": rec.AskID, "task": rec.Task,
			"decision": string(rec.Decision), "principal": rec.Principal, "signed": rec.Signed})
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"records": out})
}

// ---------------------------------------------------------------------------
// Tier widenings
// ---------------------------------------------------------------------------

func (a *approvalWiring) applyWiden(op approvalWidenOp) error {
	e := approvaltier.AutoAllowEntry{Point: op.Point, Action: op.Action}
	sa := approvaltier.SignedAdmin{Principal: op.Principal, Origin: approvaltier.Origin(op.Origin),
		Body: approvaltier.Preimage(op.Op, op.Principal, e), Sig: approvalSig(op.Signature)}
	if op.Op == approvaltier.OpRemove {
		return a.table.RemoveAutoAllow(e, sa)
	}
	return a.table.AddAutoAllow(e, sa)
}

func (a *approvalWiring) handleWiden(w http.ResponseWriter, r *http.Request) {
	caller, raw, ok := a.adminRoute(w, r)
	if !ok {
		return
	}
	var op approvalWidenOp
	if err := json.Unmarshal(raw, &op); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	if op.Op == "" {
		op.Op = approvaltier.OpAdd
	}
	if op.Op != approvaltier.OpAdd && op.Op != approvaltier.OpRemove {
		writeBenchErr(w, refuse(http.StatusBadRequest, "unknown_op"))
		return
	}
	if op.Principal == "" {
		op.Principal = caller
	}
	if op.Principal != caller {
		writeBenchErr(w, refuse(http.StatusForbidden, "signer_is_not_the_caller"))
		return
	}
	if op.Origin == "" {
		op.Origin = string(approvaltier.OriginAdmin)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.applyWiden(op); err != nil {
		writeBenchErr(w, approvalBadSigErr(err))
		return
	}
	a.widenOps = append(a.widenOps, op)
	a.saveJSON("widenings.json", a.widenOps)
	jr := approvalctx.DecisionRecord{TaskID: "approval-settings", Kind: approvalctx.KindAutoAllowChange,
		Method: approvalctx.MethodSigned, Approver: caller, Reason: approvalShortReason(op.Op + " " + op.Point + " " + op.Action)}
	if op.Op == approvaltier.OpAdd {
		jr.Outcome = approvalctx.DecisionAllowed
		jr.ListAdded = true
		jr.Widened = true
	} else {
		jr.Outcome = approvalctx.DecisionRevoked
		jr.Method = approvalctx.MethodRevoke
		jr.ListRemoved = true
	}
	a.logLocked(jr)
	writeBenchJSON(w, http.StatusOK, map[string]any{"widenings": a.table.AutoAllowList(),
		"level": a.table.Tier(op.Point, op.Action).String()})
}

// ---------------------------------------------------------------------------
// Direction grants
// ---------------------------------------------------------------------------

func approvalScopeKind(s string) approvalctx.DirectionScopeKind {
	switch s {
	case "project":
		return approvalctx.DirectionProject
	case "standing":
		return approvalctx.DirectionStanding
	}
	return approvalctx.DirectionTask
}

func (d approvalDirScope) scope() approvalctx.DirectionScope {
	return approvalctx.DirectionScope{Kind: approvalScopeKind(d.Kind), TaskID: d.TaskID, ProjectID: d.ProjectID,
		Tool: d.Tool, Paths: d.Paths, Domain: d.Domain}
}

func (c approvalDirCard) card() approvalctx.AskCard {
	tier := approvalctx.TierRoutine
	if c.Tier == "hard_gate" {
		tier = approvalctx.TierHardGate
	}
	return approvalctx.AskCard{ID: c.ID, Tool: c.Tool, Tier: tier, TaskID: c.TaskID, ProjectID: c.ProjectID,
		Paths: c.Paths, Domain: c.Domain, Tainted: c.Tainted}
}

func (a *approvalWiring) replayDirection(op approvalDirOp) bool {
	switch op.Op {
	case "start_task":
		return a.dirs.StartTask(op.TaskID, op.ProjectID) == nil
	case "end_task":
		a.dirs.EndTask(op.TaskID)
		return true
	case "end_project":
		a.dirs.EndProject(op.ProjectID)
		return true
	case "revoke":
		return a.dirs.Revoke(op.GrantID, op.Principal, approvalSig(op.Signature)) == nil
	case "grant":
		if op.Card == nil || op.Scope == nil {
			return false
		}
		_, err := a.dirs.Grant(op.Card.card(), approvalctx.DirectionApproval{CardID: op.Card.ID, Principal: op.Principal,
			Origin: approvalctx.DirectionOrigin(op.Origin), Scope: op.Scope.scope(), Signature: approvalSig(op.Signature)})
		return err == nil
	}
	return false
}

func (a *approvalWiring) handleDirectionChange(w http.ResponseWriter, r *http.Request) {
	caller, raw, ok := a.adminRoute(w, r)
	if !ok {
		return
	}
	var op approvalDirOp
	if err := json.Unmarshal(raw, &op); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch op.Op {
	case "grant":
		if op.Card == nil || op.Scope == nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "card_and_scope_required"))
			return
		}
		if op.Principal == "" {
			op.Principal = caller
		}
		if op.Principal != caller {
			writeBenchErr(w, refuse(http.StatusForbidden, "signer_is_not_the_caller"))
			return
		}
		if op.Card.TaskID != "" {
			_ = a.dirs.StartTask(op.Card.TaskID, op.Card.ProjectID)
		}
		g, err := a.dirs.Grant(op.Card.card(), approvalctx.DirectionApproval{CardID: op.Card.ID, Principal: op.Principal,
			Origin: approvalctx.DirectionOrigin(op.Origin), Scope: op.Scope.scope(), Signature: approvalSig(op.Signature)})
		if err != nil {
			writeBenchErr(w, approvalBadSigErr(err))
			return
		}
		a.dirOps = append(a.dirOps, op)
		a.saveJSON("directions.json", a.dirOps)
		a.logLocked(approvalctx.DecisionRecord{TaskID: approvalTaskOr(op.Card.TaskID), Kind: approvalctx.KindDirectionGrant,
			Method: approvalctx.MethodSigned, Approver: caller, Outcome: approvalctx.DecisionAllowed, GrantCreated: true,
			Reason: "direction grant created by a signed human approval"})
		writeBenchJSON(w, http.StatusOK, map[string]any{"grant": approvalDirJSON(g)})
	case "revoke":
		if op.Principal == "" {
			op.Principal = caller
		}
		if op.Principal != caller {
			writeBenchErr(w, refuse(http.StatusForbidden, "signer_is_not_the_caller"))
			return
		}
		src, _ := a.dirs.GrantByID(op.GrantID)
		if err := a.dirs.Revoke(op.GrantID, op.Principal, approvalSig(op.Signature)); err != nil {
			writeBenchErr(w, approvalBadSigErr(err))
			return
		}
		a.dirOps = append(a.dirOps, op)
		a.saveJSON("directions.json", a.dirOps)
		a.logLocked(approvalctx.DecisionRecord{TaskID: approvalTaskOr(src.Scope.TaskID), Kind: approvalctx.KindDirectionGrant,
			Method: approvalctx.MethodRevoke, Approver: caller, Outcome: approvalctx.DecisionRevoked, GrantRevoked: true,
			Reason: "direction grant revoked by a signed human"})
		writeBenchJSON(w, http.StatusOK, map[string]any{"revoked": op.GrantID})
	case "end_task", "end_project":
		if op.Op == "end_task" {
			a.dirs.EndTask(op.TaskID)
		} else {
			a.dirs.EndProject(op.ProjectID)
		}
		a.dirOps = append(a.dirOps, op)
		a.saveJSON("directions.json", a.dirOps)
		writeBenchJSON(w, http.StatusOK, map[string]any{"ended": op.Op})
	default:
		writeBenchErr(w, refuse(http.StatusBadRequest, "unknown_op"))
	}
}

func approvalTaskOr(s string) string {
	if strings.TrimSpace(s) == "" {
		return "direction"
	}
	return s
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

func (a *approvalWiring) handleSettings(w http.ResponseWriter, r *http.Request) {
	caller, raw, ok := a.adminRoute(w, r)
	if !ok {
		return
	}
	var in struct {
		RegisterPublicKey string               `json:"register_public_key"`
		Method            string               `json:"method"`
		MethodSignature   string               `json:"method_signature"`
		AskCap            *int                 `json:"ask_cap"`
		AskCapSignature   string               `json:"ask_cap_signature"`
		Authority         *approvalAuthorityIn `json:"authority"`
		JudgeEndpoint     *string              `json:"judge_endpoint"`
		CouncilEndpoints  *[]approvalCouncilEP `json:"council_endpoints"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	if in.RegisterPublicKey != "" {
		k, err := approvalDecodeKey(in.RegisterPublicKey)
		if err != nil || len(k) != ed25519.PublicKeySize {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_public_key"))
			return
		}
		a.keyMu.Lock()
		_, exists := a.keys[caller]
		if !exists {
			a.keys[caller] = ed25519.PublicKey(k)
		}
		a.keyMu.Unlock()
		if exists {
			writeBenchErr(w, refuse(http.StatusConflict, "approval_key_already_registered"))
			return
		}
		a.saveKeysLocked()
	}
	if in.Method != "" {
		m := approvalctx.JudgeMethod(in.Method)
		if m == "judge" {
			m = approvalctx.JudgeMethodSingleJudge
		}
		err := a.settings.SetMethod(m, approvalctx.SignedAdmin{Principal: caller, Signature: approvalSig(in.MethodSignature)}, a.adminKey)
		if err != nil {
			writeBenchErr(w, approvalBadSigErr(err))
			return
		}
		a.method = m
	}
	if in.AskCap != nil {
		err := a.counter.Change(approvalctx.CapChange{Principal: caller, Cap: *in.AskCap, Signature: approvalSig(in.AskCapSignature)})
		if err != nil {
			writeBenchErr(w, approvalBadSigErr(err))
			return
		}
	}
	if in.Authority != nil {
		sw := approvalctx.AuthoritySwitch{Principal: caller, Allow: in.Authority.Allow, Origin: in.Authority.Origin,
			Nonce: in.Authority.Nonce, Signature: approvalSig(in.Authority.Signature)}
		if in.Authority.Principal != "" && in.Authority.Principal != caller {
			writeBenchErr(w, refuse(http.StatusForbidden, "signer_is_not_the_caller"))
			return
		}
		if err := a.authority.Set(sw); err != nil {
			writeBenchErr(w, approvalBadSigErr(err))
			return
		}
	}
	if in.JudgeEndpoint != nil {
		if *in.JudgeEndpoint != "" {
			if _, err := benchLoopbackURL(*in.JudgeEndpoint); err != nil {
				writeBenchErr(w, refuse(http.StatusBadRequest, "judge_endpoint_not_loopback"))
				return
			}
		}
		a.judgeEP = *in.JudgeEndpoint
	}
	if in.CouncilEndpoints != nil {
		for _, ep := range *in.CouncilEndpoints {
			if _, err := benchLoopbackURL(ep.Endpoint); err != nil {
				writeBenchErr(w, refuse(http.StatusBadRequest, "council_endpoint_not_loopback"))
				return
			}
		}
		a.councilEP = append([]approvalCouncilEP(nil), (*in.CouncilEndpoints)...)
	}
	a.saveSettingsLocked()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"method": string(a.method), "ask_cap": a.counter.Cap(), "model_may_approve": a.authority.MayApprove(),
		"judge_configured": a.judgeEP != "", "council_members": len(a.councilEP),
	})
}

type approvalAuthorityIn struct {
	Principal string `json:"principal"`
	Allow     bool   `json:"allow"`
	Origin    string `json:"origin"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}

func (a *approvalWiring) saveKeysLocked() {
	a.keyMu.RLock()
	defer a.keyMu.RUnlock()
	out := []approvalKeyEntry{}
	for p, k := range a.keys {
		out = append(out, approvalKeyEntry{Principal: p, PublicKey: approvalB64(k)})
	}
	a.saveJSON("keys.json", out)
}

var _ = strconv.Itoa

func approvalB64(b []byte) string { return b64url(b) }
