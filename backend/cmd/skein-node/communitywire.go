// Live skein-node wiring for the community tuning loop under /v1/bench/community/*:
//   - Scout tip intake & local idle-time test promotion (<stateDir>/bench/scout.json)
//   - Regular Daily Optimization option filtering & safe picks (<stateDir>/bench/optfile.json)
//   - Maximum Optimization allowlist, signed enable, A/B-tested auto-apply & revert (<stateDir>/bench/maxopt.json)
//   - Direct HTTPS stripped-header batch submission (strict zero-IP-logging collector policy)
//     with optional proxy/Tor poster support.
package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"sort"
	"strings"

	"skeinworks/shim/internal/node/community"
	"skeinworks/shim/internal/node/suite"
)

// ---------------------------------------------------------------------------
// Persisted state shapes (0600 JSON under <stateDir>/bench/)
// ---------------------------------------------------------------------------

type benchScoutTip struct {
	ID         string                         `json:"id"`
	Text       string                         `json:"text"`
	Status     string                         `json:"status"`
	LastIdleMs int64                          `json:"last_idle_ms,omitempty"`
	TestedAtMs int64                          `json:"tested_at_ms,omitempty"`
	Evidence   *community.BeforeAfterEvidence `json:"evidence,omitempty"`
}

type benchExperienceFile struct {
	Lessons []community.Lesson `json:"lessons"`
}

type benchScoutFile struct {
	Tips []benchScoutTip `json:"tips"`
}

type benchOptPick struct {
	OptionID string `json:"option_id"`
	Kind     string `json:"kind"`
	Label    string `json:"label"`
	PickedBy string `json:"picked_by"`
	AtMs     int64  `json:"at_ms"`
}

type benchOptFileState struct {
	Items  []community.OptItem `json:"items"`
	Picked []benchOptPick      `json:"picked"`
}

type benchMaxOptState struct {
	Enabled      bool                        `json:"enabled"`
	Admin        string                      `json:"admin"`
	AllowedKeys  []string                    `json:"allowed_keys"`
	Values       map[string]string           `json:"values"`
	Applied      []community.AutoApplyRecord `json:"applied"`
	PendingModel []community.ModelApproval   `json:"pending_model"`
}

// ---------------------------------------------------------------------------
// Initialization and persistence
// ---------------------------------------------------------------------------

func (b *benchWiring) initCommunity() {
	b.scout = community.NewIntake()
	b.scoutTips = map[string]benchScoutTip{}
	b.experience = community.NewExperienceStore()
	b.maxOpt = community.NewMaxOpt(b.policy.CommunityShareLvl)
	b.maxOptLimits = map[string]bool{}
	for _, k := range community.MaxOptAllowlist() {
		b.maxOptLimits[k] = true
	}
	b.directPoster = community.NewStrippedHTTPSPoster(nil)

	if b.dir == "" {
		return
	}
	var sf benchScoutFile
	if benchReadJSON(filepath.Join(b.dir, "scout.json"), &sf) {
		for _, t := range sf.Tips {
			if err := b.scout.IntakeTip(community.Tip{ID: t.ID, Text: t.Text}); err != nil {
				continue
			}
			rec := benchScoutTip{
				ID:     strings.TrimSpace(t.ID),
				Text:   community.SanitizeTipText(t.Text),
				Status: string(community.StatusUnproven),
			}
			if t.Status == string(community.StatusOffer) && t.LastIdleMs > 0 {
				if err := b.scout.AttachTest(community.TestResult{TipID: rec.ID, IdleMs: t.LastIdleMs, Passed: true, Evidence: t.Evidence}); err == nil {
					rec.Status = string(community.StatusOffer)
					rec.LastIdleMs = t.LastIdleMs
					rec.TestedAtMs = t.TestedAtMs
					if ev, ok := b.scout.Evidence(rec.ID); ok {
						rec.Evidence = &ev
					}
				}
			} else if t.Evidence != nil {
				rec.Evidence = t.Evidence
			}
			b.scoutTips[rec.ID] = rec
		}
	}
	var ef benchExperienceFile
	if benchReadJSON(filepath.Join(b.dir, "experience.json"), &ef) {
		for _, l := range ef.Lessons {
			if err := b.experience.Record(l); err != nil {
				continue
			}
			if l.Status == community.LessonVerifiedLocal && l.Evidence != nil {
				_ = b.experience.VerifyLocal(l.ID, community.TestResult{
					TipID:    l.ID,
					IdleMs:   1,
					Passed:   true,
					Evidence: l.Evidence,
				}, l.LastVerifiedAtMs)
			} else if l.Status == community.LessonStale && l.Evidence != nil {
				_ = b.experience.VerifyLocal(l.ID, community.TestResult{
					TipID:    l.ID,
					IdleMs:   1,
					Passed:   true,
					Evidence: l.Evidence,
				}, l.LastVerifiedAtMs)
				_ = b.experience.MarkStale(l.ID)
			}
		}
	}
	var of benchOptFileState
	if benchReadJSON(filepath.Join(b.dir, "optfile.json"), &of) {
		b.optFile = community.OptFile{Items: of.Items}
		b.optPicked = of.Picked
	}
	var ms benchMaxOptState
	if benchReadJSON(filepath.Join(b.dir, "maxopt.json"), &ms) {
		if len(ms.AllowedKeys) > 0 {
			b.maxOptLimits = map[string]bool{}
			for _, k := range ms.AllowedKeys {
				if community.MaxOptAllowlisted(k) {
					b.maxOptLimits[k] = true
				}
			}
		}
		for k, v := range ms.Values {
			b.maxOpt.SetValue(k, v)
		}
		if ms.Enabled && ms.Admin != "" {
			_ = b.maxOpt.Enable(ms.Admin, true)
		}
		// Replay previously applied records so Revert and Applied() work across restarts.
		if len(ms.Applied) > 0 {
			lim := community.Limits{Allowed: b.maxOptLimits}
			wasEnabled := b.maxOpt.Status().Enabled
			prevAdmin := b.maxOpt.Admin()
			if !wasEnabled {
				_ = b.maxOpt.Enable("restore", true)
			}
			for _, rec := range ms.Applied {
				if rec.HadPrevious {
					b.maxOpt.SetValue(rec.Key, rec.Previous)
				}
				_, _ = b.maxOpt.AutoApply(
					community.Tweak{Key: rec.Key, Value: rec.Value, Verified: true},
					community.ABResult{Key: rec.Key, Won: true, IdleOnly: true},
					lim,
				)
			}
			if !wasEnabled {
				b.maxOpt.Revoke()
			} else if prevAdmin != "" {
				_ = b.maxOpt.Enable(prevAdmin, true)
			}
		}
		for _, pm := range ms.PendingModel {
			_, _ = b.maxOpt.AutoApply(
				community.Tweak{Key: pm.Key, Value: pm.Value, Verified: true, Model: true},
				community.ABResult{},
				community.Limits{},
			)
		}
	}
}

func (b *benchWiring) saveScoutLocked() error {
	tips := make([]benchScoutTip, 0, len(b.scoutTips))
	for _, t := range b.scoutTips {
		tips = append(tips, t)
	}
	sort.Slice(tips, func(i, j int) bool { return tips[i].ID < tips[j].ID })
	return b.saveJSON("scout.json", benchScoutFile{Tips: tips})
}

func (b *benchWiring) saveOptFileLocked() error {
	items := b.optFile.Items
	if items == nil {
		items = []community.OptItem{}
	}
	picked := b.optPicked
	if picked == nil {
		picked = []benchOptPick{}
	}
	return b.saveJSON("optfile.json", benchOptFileState{Items: items, Picked: picked})
}

func (b *benchWiring) saveMaxOptLocked() error {
	allowed := make([]string, 0, len(b.maxOptLimits))
	for k, ok := range b.maxOptLimits {
		if ok {
			allowed = append(allowed, k)
		}
	}
	sort.Strings(allowed)
	vals := map[string]string{}
	for _, k := range community.MaxOptAllowlist() {
		if v, ok := b.maxOpt.Value(k); ok {
			vals[k] = v
		}
	}
	st := b.maxOpt.Status()
	return b.saveJSON("maxopt.json", benchMaxOptState{
		Enabled:      st.Enabled,
		Admin:        b.maxOpt.Admin(),
		AllowedKeys:  allowed,
		Values:       vals,
		Applied:      b.maxOpt.Applied(),
		PendingModel: b.maxOpt.ApprovalList(),
	})
}

func (b *benchWiring) adminRouteWithPrincipal(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	if r.Method != http.MethodPost {
		writeBenchErr(w, refuse(http.StatusMethodNotAllowed, "method_not_allowed"))
		return "", nil, false
	}
	principal, raw, err := b.authJSON(r)
	if err != nil {
		writeBenchErr(w, err)
		return "", nil, false
	}
	if err := b.requireAdmin(principal); err != nil {
		writeBenchErr(w, err)
		return "", nil, false
	}
	return principal, raw, true
}

// ---------------------------------------------------------------------------
// Scout routes
// ---------------------------------------------------------------------------

func (b *benchWiring) handleCommunityScoutList(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	tips := make([]benchScoutTip, 0, len(b.scoutTips))
	for _, t := range b.scoutTips {
		tips = append(tips, t)
	}
	sort.Slice(tips, func(i, j int) bool { return tips[i].ID < tips[j].ID })
	offers := b.scout.Offers()
	if offers == nil {
		offers = []community.Tip{}
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"tips":   tips,
		"offers": offers,
	})
}

type benchScoutIntakeReq struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

func (b *benchWiring) handleCommunityScoutIntake(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchScoutIntakeReq
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.scout.IntakeTip(community.Tip{ID: req.ID, Text: req.Text}); err != nil {
		code := "bad_tip"
		status := http.StatusBadRequest
		if errors.Is(err, community.ErrDuplicateTip) {
			code = "duplicate_tip"
			status = http.StatusConflict
		}
		writeBenchErr(w, refuse(status, code))
		return
	}
	id := strings.TrimSpace(req.ID)
	rec := benchScoutTip{
		ID:     id,
		Text:   community.SanitizeTipText(req.Text),
		Status: string(community.StatusUnproven),
	}
	b.scoutTips[id] = rec
	if err := b.saveScoutLocked(); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"tip": rec})
}

type benchScoutTestReq struct {
	TipID    string                         `json:"tip_id"`
	IdleMs   int64                          `json:"idle_ms"`
	Passed   bool                           `json:"passed"`
	Evidence *community.BeforeAfterEvidence `json:"evidence,omitempty"`
}

func (b *benchWiring) handleCommunityScoutTest(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchScoutTestReq
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if req.Passed {
		// Only a test run by the server could establish that a tip passed.
		writeBenchErr(w, refuse(http.StatusConflict, "ab_test_win_required"))
		return
	}
	evIn := req.Evidence
	if evIn != nil && evIn.TestedAtMs == 0 {
		cp := *evIn
		cp.TestedAtMs = b.now().UnixMilli()
		evIn = &cp
	}
	err := b.scout.AttachTest(community.TestResult{
		TipID:    strings.TrimSpace(req.TipID),
		IdleMs:   req.IdleMs,
		Passed:   req.Passed,
		Evidence: evIn,
	})
	if err != nil {
		status := http.StatusBadRequest
		code := "test_refused"
		switch {
		case errors.Is(err, community.ErrUnknownTip):
			status, code = http.StatusNotFound, "unknown_tip"
		case errors.Is(err, community.ErrTestFailed):
			id := strings.TrimSpace(req.TipID)
			if rec, ok := b.scoutTips[id]; ok {
				if ev, hasEv := b.scout.Evidence(id); hasEv {
					rec.Evidence = &ev
					rec.TestedAtMs = b.now().UnixMilli()
					b.scoutTips[id] = rec
					_ = b.saveScoutLocked()
				}
			}
			status, code = http.StatusConflict, "test_failed"
		case errors.Is(err, community.ErrBadTestEvidence):
			status, code = http.StatusBadRequest, "bad_evidence"
		case errors.Is(err, community.ErrNoIdleTime):
			status, code = http.StatusBadRequest, "no_idle_time"
		}
		writeBenchErr(w, refuse(status, code))
		return
	}
	id := strings.TrimSpace(req.TipID)
	rec := b.scoutTips[id]
	rec.Status = string(community.StatusOffer)
	rec.LastIdleMs = req.IdleMs
	rec.TestedAtMs = b.now().UnixMilli()
	if ev, ok := b.scout.Evidence(id); ok {
		rec.Evidence = &ev
	}
	b.scoutTips[id] = rec
	if err := b.saveScoutLocked(); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"tip": rec, "promoted": true})
}

// ---------------------------------------------------------------------------
// Regular Daily Optimization routes
// ---------------------------------------------------------------------------

func (b *benchWiring) handleCommunityOptimizeGet(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	settings, _ := community.SetLevel(community.Default(), b.policy.CommunityShareLvl, true)
	opts := community.DailyOptions(b.optFile, settings)
	drops := community.DailyDrops(b.optFile)
	picked := b.optPicked
	if picked == nil {
		picked = []benchOptPick{}
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"options": opts,
		"drops":   drops,
		"picked":  picked,
	})
}

type benchOptLoadReq struct {
	Items []community.OptItem `json:"items"`
}

func (b *benchWiring) handleCommunityOptimizeLoad(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchOptLoadReq
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.optFile = community.OptFile{Items: req.Items}
	if err := b.saveOptFileLocked(); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	settings, _ := community.SetLevel(community.Default(), b.policy.CommunityShareLvl, true)
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"options": community.DailyOptions(b.optFile, settings),
		"drops":   community.DailyDrops(b.optFile),
	})
}

type benchOptPickReq struct {
	OptionID   string `json:"option_id"`
	UserPicked bool   `json:"user_picked"`
}

func (b *benchWiring) handleCommunityOptimizePick(w http.ResponseWriter, r *http.Request) {
	principal, raw, ok := b.adminRouteWithPrincipal(w, r)
	if !ok {
		return
	}
	var req benchOptPickReq
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	settings, _ := community.SetLevel(community.Default(), b.policy.CommunityShareLvl, true)
	opts := community.DailyOptions(b.optFile, settings)
	var chosen *community.Option
	for i := range opts {
		if opts[i].ID == strings.TrimSpace(req.OptionID) {
			chosen = &opts[i]
			break
		}
	}
	if chosen == nil {
		writeBenchErr(w, refuse(http.StatusNotFound, "unknown_option"))
		return
	}
	if err := chosen.Apply(req.UserPicked); err != nil {
		if errors.Is(err, community.ErrModelNeedsApproval) {
			approvalReq, _ := chosen.ApprovalRequest()
			writeBenchJSON(w, http.StatusOK, map[string]any{
				"applied":                false,
				"needs_passkey_approval": true,
				"approval_request":       approvalReq,
			})
			return
		}
		if errors.Is(err, community.ErrNotPicked) {
			writeBenchErr(w, refuse(http.StatusBadRequest, "not_picked"))
			return
		}
		writeBenchErr(w, refuse(http.StatusBadRequest, "option_refused"))
		return
	}
	pick := benchOptPick{
		OptionID: chosen.ID,
		Kind:     chosen.Kind,
		Label:    chosen.Label,
		PickedBy: principal,
		AtMs:     b.now().UnixMilli(),
	}
	b.optPicked = append(b.optPicked, pick)
	if err := b.saveOptFileLocked(); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"applied":                true,
		"needs_passkey_approval": false,
		"pick":                   pick,
	})
}

// ---------------------------------------------------------------------------
// Maximum Optimization routes
// ---------------------------------------------------------------------------

func (b *benchWiring) handleCommunityMaxOptGet(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.maxOpt.SetLevel(b.policy.CommunityShareLvl)
	st := b.maxOpt.Status()
	allowed := make([]string, 0, len(b.maxOptLimits))
	for k, ok := range b.maxOptLimits {
		if ok {
			allowed = append(allowed, k)
		}
	}
	sort.Strings(allowed)
	vals := map[string]string{}
	for _, k := range community.MaxOptAllowlist() {
		if v, ok := b.maxOpt.Value(k); ok {
			vals[k] = v
		}
	}
	applied := b.maxOpt.Applied()
	if applied == nil {
		applied = []community.AutoApplyRecord{}
	}
	pending := b.maxOpt.ApprovalList()
	if pending == nil {
		pending = []community.ModelApproval{}
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"allowlist_version":       community.MaxOptAllowlistVersion,
		"allowlist":               community.MaxOptAllowlist(),
		"allowed_keys":            allowed,
		"enabled":                 st.Enabled,
		"level":                   st.Level,
		"active":                  st.Active(),
		"admin":                   b.maxOpt.Admin(),
		"values":                  vals,
		"applied":                 applied,
		"pending_model_approvals": pending,
	})
}

type benchMaxOptEnableReq struct {
	Enabled     bool     `json:"enabled"`
	SignedAdmin bool     `json:"signed_admin"`
	AllowedKeys []string `json:"allowed_keys,omitempty"`
}

func (b *benchWiring) handleCommunityMaxOptEnable(w http.ResponseWriter, r *http.Request) {
	principal, raw, ok := b.adminRouteWithPrincipal(w, r)
	if !ok {
		return
	}
	var req benchMaxOptEnableReq
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.maxOpt.SetLevel(b.policy.CommunityShareLvl)
	if req.Enabled {
		if err := b.maxOpt.Enable(principal, req.SignedAdmin); err != nil {
			writeBenchErr(w, refuse(http.StatusForbidden, "signed_admin_required"))
			return
		}
	} else {
		b.maxOpt.Revoke()
	}
	if len(req.AllowedKeys) > 0 {
		next := map[string]bool{}
		for _, k := range req.AllowedKeys {
			if community.MaxOptAllowlisted(k) {
				next[k] = true
			}
		}
		b.maxOptLimits = next
	}
	if err := b.saveMaxOptLocked(); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	st := b.maxOpt.Status()
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"enabled": st.Enabled,
		"level":   st.Level,
		"active":  st.Active(),
		"admin":   b.maxOpt.Admin(),
	})
}

type benchMaxOptApplyReq struct {
	Tweak struct {
		Key      string `json:"key"`
		Value    string `json:"value"`
		Verified bool   `json:"verified"`
		Model    bool   `json:"model"`
	} `json:"tweak"`
	AB struct {
		Key      string `json:"key"`
		Won      bool   `json:"won"`
		IdleOnly bool   `json:"idle_only"`
	} `json:"ab"`
}

func (b *benchWiring) handleCommunityMaxOptApply(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchMaxOptApplyReq
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.maxOpt.SetLevel(b.policy.CommunityShareLvl)
	tweak := community.Tweak{
		Key:      strings.TrimSpace(req.Tweak.Key),
		Value:    req.Tweak.Value,
		Verified: req.Tweak.Verified,
		Model:    req.Tweak.Model,
	}
	ab := community.ABResult{
		Key:      strings.TrimSpace(req.AB.Key),
		Won:      req.AB.Won,
		IdleOnly: req.AB.IdleOnly,
	}
	// The screen's claim is not evidence. This endpoint has no server-run A/B
	// test to consult. Model-change requests continue to the existing handler,
	// which refuses and queues them.
	if !tweak.Model {
		pre := community.CheckAutoApply(tweak, community.ABResult{Key: tweak.Key, Won: true, IdleOnly: true}, community.Limits{Allowed: b.maxOptLimits}, b.maxOpt.Status())
		if pre == nil {
			writeBenchErr(w, refuse(http.StatusConflict, "ab_test_win_required"))
			return
		}
		// Preserve the existing refusal reasons, and never apply on this path.
		tweak.Verified = false
		ab = community.ABResult{}
	}
	rec, err := b.maxOpt.AutoApply(tweak, ab, community.Limits{Allowed: b.maxOptLimits})
	if err != nil {
		_ = b.saveMaxOptLocked()
		status := http.StatusForbidden
		code := "maxopt_refused"
		switch {
		case errors.Is(err, community.ErrMaxOptModel):
			code = "model_needs_passkey_approval"
		case errors.Is(err, community.ErrMaxOptNotEnabled):
			code = "maxopt_not_enabled"
		case errors.Is(err, community.ErrMaxOptInactive):
			code = "maxopt_inactive"
		case errors.Is(err, community.ErrMaxOptNotVerified):
			code = "tweak_not_verified"
		case errors.Is(err, community.ErrMaxOptWidens):
			code = "tweak_widens_scope"
		case errors.Is(err, community.ErrMaxOptNotAllowlisted):
			code = "tweak_not_allowlisted"
		case errors.Is(err, community.ErrMaxOptABKey), errors.Is(err, community.ErrMaxOptNoABWin):
			status, code = http.StatusConflict, "ab_test_win_required"
		case errors.Is(err, community.ErrMaxOptOutsideLimits):
			code = "outside_admin_limits"
		case errors.Is(err, community.ErrMaxOptEmptyKey):
			status, code = http.StatusBadRequest, "empty_key"
		}
		writeBenchErr(w, refuse(status, code))
		return
	}
	if err := b.saveMaxOptLocked(); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"applied": true,
		"record":  rec,
	})
}

type benchMaxOptRevertReq struct {
	ID string `json:"id"`
}

func (b *benchWiring) handleCommunityMaxOptRevert(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchMaxOptRevertReq
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		applied := b.maxOpt.Applied()
		if len(applied) == 0 {
			writeBenchErr(w, refuse(http.StatusConflict, "nothing_to_revert"))
			return
		}
		id = applied[len(applied)-1].ID
	}
	if err := b.maxOpt.Revert(id); err != nil {
		writeBenchErr(w, refuse(http.StatusNotFound, "nothing_to_revert"))
		return
	}
	if err := b.saveMaxOptLocked(); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"reverted": true,
		"id":       id,
	})
}

// ---------------------------------------------------------------------------
// Community Send: Direct HTTPS (stripped identifying headers) by default,
// with optional Tor/proxy override when explicitly requested.
// ---------------------------------------------------------------------------

type benchCommunitySendReq struct {
	Endpoint string `json:"endpoint"`
	UseTor   bool   `json:"use_tor,omitempty"`
}

func (b *benchWiring) handleCommunitySend(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchCommunitySendReq
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
	}
	b.mu.Lock()
	if !b.policy.CommunityShareOpt {
		b.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusForbidden, "community_share_not_opted_in"))
		return
	}
	endpoint := strings.TrimSpace(req.Endpoint)
	if endpoint == "" {
		endpoint = b.communityEndpoint
	}
	if endpoint == "" {
		b.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusBadRequest, "missing_endpoint"))
		return
	}
	settings, err := community.SetLevel(community.Default(), b.policy.CommunityShareLvl, true)
	if err != nil {
		b.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_community_share_level"))
		return
	}
	rows := []community.ResultRow{}
	sv, lv := "", ""
	day := b.now().UnixMilli()
	for _, row := range b.store.Rows() {
		if row.Key.SuiteVersion == benchPrivateSuite {
			continue
		}
		if sv == "" {
			sv, lv = row.Key.SuiteVersion, row.Key.CategoryListVersion
		}
		if !suite.CompareAllowed(sv, row.Key.SuiteVersion) {
			continue
		}
		rows = append(rows, community.ResultRow{
			Category: row.Key.Category, Subtype: row.Key.Subtype,
			Speed: row.Speed.Value, MemoryBytes: int64(row.Memory.Value),
			Score: row.SuiteCorrectness.Value, TimestampMs: day,
		})
	}
	batch, err := community.BuildContribution(settings, rows, sv, lv, rand.Reader)
	if err != nil {
		b.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusForbidden, "nothing_to_share_at_this_level"))
		return
	}
	useTor := req.UseTor
	torPoster := b.torPoster
	directPoster := b.directPoster
	b.mu.Unlock()

	transport := "direct_https_stripped"
	if useTor {
		transport = "tor"
		err = community.Send(r.Context(), batch, endpoint, torPoster)
	} else {
		err = community.SendDirect(r.Context(), batch, endpoint, directPoster)
	}
	if err != nil {
		status := http.StatusBadGateway
		code := "send_failed"
		switch {
		case errors.Is(err, community.ErrNoTor):
			status, code = http.StatusServiceUnavailable, "no_tor"
		case errors.Is(err, community.ErrBadEndpoint):
			status, code = http.StatusBadRequest, "bad_endpoint"
		}
		writeBenchErr(w, refuse(status, code))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"sent":                 true,
		"transport":            transport,
		"headers_stripped":     true,
		"no_ip_logging_policy": true,
		"share_level":          settings.Level,
		"wire_rows":            batch.WireRows(),
		"rows_considered":      len(rows),
	})
}

// ---------------------------------------------------------------------------
// Strictly local Experience/Lesson store routes
// ---------------------------------------------------------------------------

func (b *benchWiring) saveExperienceLocked() error {
	if b.experience == nil {
		return nil
	}
	return b.saveJSON("experience.json", benchExperienceFile{Lessons: b.experience.List()})
}

func (b *benchWiring) handleCommunityExperienceList(w http.ResponseWriter, r *http.Request) {
	if !b.readRoute(w, r) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	lessons := b.experience.List()
	if lessons == nil {
		lessons = []community.Lesson{}
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"local_only": true,
		"lessons":    lessons,
		"markdown":   b.experience.RenderMarkdown(),
	})
}

type benchExperienceRecordReq struct {
	ID                string `json:"id"`
	Title             string `json:"title"`
	Summary           string `json:"summary"`
	SetupProfileLabel string `json:"setup_profile_label,omitempty"`
	SetupProfileHash  string `json:"setup_profile_hash,omitempty"`
}

func (b *benchWiring) handleCommunityExperienceRecord(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchExperienceRecordReq
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	err := b.experience.Record(community.Lesson{
		ID:                req.ID,
		Title:             req.Title,
		Summary:           req.Summary,
		SetupProfileLabel: req.SetupProfileLabel,
		SetupProfileHash:  req.SetupProfileHash,
		CreatedAtMs:       b.now().UnixMilli(),
	})
	if err != nil {
		status, code := http.StatusBadRequest, "bad_lesson"
		if errors.Is(err, community.ErrDuplicateLesson) {
			status, code = http.StatusConflict, "duplicate_lesson"
		}
		writeBenchErr(w, refuse(status, code))
		return
	}
	if err := b.saveExperienceLocked(); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	l, _ := b.experience.Get(req.ID)
	writeBenchJSON(w, http.StatusOK, map[string]any{"lesson": l})
}

type benchExperienceVerifyReq struct {
	ID       string                         `json:"id"`
	IdleMs   int64                          `json:"idle_ms"`
	Passed   bool                           `json:"passed"`
	Evidence *community.BeforeAfterEvidence `json:"evidence"`
}

func (b *benchWiring) handleCommunityExperienceVerify(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchExperienceVerifyReq
	if err := json.Unmarshal(raw, &req); err != nil {
		writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	err := b.experience.VerifyLocal(req.ID, community.TestResult{
		TipID:    strings.TrimSpace(req.ID),
		IdleMs:   req.IdleMs,
		Passed:   req.Passed,
		Evidence: req.Evidence,
	}, b.now().UnixMilli())
	if err != nil {
		status, code := http.StatusBadRequest, "verify_refused"
		switch {
		case errors.Is(err, community.ErrUnknownLesson):
			status, code = http.StatusNotFound, "unknown_lesson"
		case errors.Is(err, community.ErrTestFailed):
			_ = b.saveExperienceLocked()
			status, code = http.StatusConflict, "test_failed"
		case errors.Is(err, community.ErrNoIdleTime):
			status, code = http.StatusBadRequest, "no_idle_time"
		case errors.Is(err, community.ErrEvidenceRequired):
			status, code = http.StatusBadRequest, "evidence_required"
		}
		writeBenchErr(w, refuse(status, code))
		return
	}
	if err := b.saveExperienceLocked(); err != nil {
		writeBenchErr(w, refuse(http.StatusInternalServerError, "persist_failed"))
		return
	}
	l, _ := b.experience.Get(req.ID)
	writeBenchJSON(w, http.StatusOK, map[string]any{"lesson": l, "verified": true})
}
