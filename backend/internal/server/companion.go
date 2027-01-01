package server

// Kids' Parental Control Companion hub endpoints (Phase 2).
//
// Device endpoints (/api/companion/v1/*) are called by the handyswarm-guardian binary on a child's computer. They
// carry no browser session: pairing uses a single-use parent-issued code, and every later request is signed with the
// companion's Ed25519 key (method, request URI, body hash, counter, timestamp) with a strictly increasing counter.
// Parent endpoints (/api/guilds/{gid}/...) need a signed-in Workspace Owner or the Kid's adult guardian with
// Approve Child Requests. Kids and plain Standard Users are refused and the refusal is audited.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
)

func init() {
	companionRoutes = func(s *Server) {
		s.handle("POST /api/companion/v1/pair", s.companionPair)
		s.handle("GET /api/companion/v1/policy", s.companionSigned(s.companionPolicy))
		s.handle("POST /api/companion/v1/ledger", s.companionSigned(s.companionLedger))
		s.handle("POST /api/companion/v1/activity", s.companionSigned(s.companionActivity))
		s.handle("POST /api/companion/v1/events", s.companionSigned(s.companionEvents))
		s.handle("POST /api/companion/v1/heartbeat", s.companionSigned(s.companionHeartbeat))
		s.handle("POST /api/companion/v1/time-requests", s.companionSigned(s.companionTimeRequest))
		s.handle("GET /api/companion/v1/decisions", s.companionSigned(s.companionDecisions))

		s.handle("GET /api/companion/swarm-hint", s.api(s.companionSwarmHint))
		s.handle("GET /api/guilds/{gid}/companions", s.api(s.companionOverview))
		s.handle("POST /api/guilds/{gid}/companions/pair-offers", s.api(s.companionPairOffer))
		s.handle("GET /api/guilds/{gid}/kids/{uid}/companion", s.api(s.companionKidStatus))
		s.handle("PUT /api/guilds/{gid}/kids/{uid}/companion/plan", s.api(s.companionPutPlan))
		s.handle("GET /api/guilds/{gid}/kids/{uid}/companion/activity", s.api(s.companionKidActivity))
		s.handle("GET /api/guilds/{gid}/kids/{uid}/companion/presets", s.api(s.companionPresets))
		s.handle("POST /api/guilds/{gid}/kids/{uid}/companion/bonus", s.api(s.companionGrantBonus))
		s.handle("GET /api/guilds/{gid}/kids/{uid}/companion/digest", s.api(s.companionKidDigest))
		s.handle("GET /api/guilds/{gid}/kids/{uid}/companion/digest/weekly", s.api(s.companionKidWeeklyDigest))
		s.handle("POST /api/guilds/{gid}/kids/{uid}/companion/devices/{cid}/unpair", s.api(s.companionUnpairDevice))
		s.handle("POST /api/guilds/{gid}/kids/{uid}/companion/devices/{cid}/offline-code", s.api(s.companionRotateOfflineCode))
	}
}

var companionRoutes func(s *Server)

func companionModule() string {
	return "handyswarm/kidscompanion"
}

// ---------------------------------------------------------------- canonical JSON and signing (matches the companion)

func companionCanonical(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := companionWriteCanon(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func companionWriteCanon(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		b.WriteString(x.String())
	case string:
		enc, _ := json.Marshal(x)
		s := string(enc)
		s = strings.ReplaceAll(s, "\\u003c", "<")
		s = strings.ReplaceAll(s, "\\u003e", ">")
		s = strings.ReplaceAll(s, "\\u0026", "&")
		b.WriteString(s)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := companionWriteCanon(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := companionWriteCanon(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := companionWriteCanon(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("canonical: unsupported %T", v)
	}
	return nil
}

type companionSnapshot struct {
	CompanionID   string          `json:"companion_id"`
	KidID         string          `json:"kid_id"`
	PolicyVersion int64           `json:"policy_version"`
	IssuedAt      string          `json:"issued_at"`
	Plan          json.RawMessage `json:"plan"`
	Signature     string          `json:"signature"`
}

type companionGrant struct {
	GrantID   string `json:"grant_id"`
	KidID     string `json:"kid_id"`
	Minutes   int    `json:"minutes"`
	Source    string `json:"source"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Signature string `json:"signature"`
}

func companionHubKeys(db *store.DB, create bool) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	if priv, pub, ok := db.CompanionHubKey(); ok {
		pb, _ := base64.StdEncoding.DecodeString(priv)
		ub, _ := base64.StdEncoding.DecodeString(pub)
		return ed25519.PrivateKey(pb), ed25519.PublicKey(ub), nil
	}
	if !create {
		return nil, nil, errors.New("no hub key yet")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	db.SetCompanionHubKey(base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub), db.NowISO())
	priv2, pub2, _ := db.CompanionHubKey()
	pb, _ := base64.StdEncoding.DecodeString(priv2)
	ub, _ := base64.StdEncoding.DecodeString(pub2)
	_ = priv
	_ = pub
	return ed25519.PrivateKey(pb), ed25519.PublicKey(ub), nil
}

func companionSignSnapshot(priv ed25519.PrivateKey, s *companionSnapshot) error {
	raw, err := json.Marshal(struct {
		CompanionID   string          `json:"companion_id"`
		KidID         string          `json:"kid_id"`
		PolicyVersion int64           `json:"policy_version"`
		IssuedAt      string          `json:"issued_at"`
		Plan          json.RawMessage `json:"plan"`
	}{s.CompanionID, s.KidID, s.PolicyVersion, s.IssuedAt, s.Plan})
	if err != nil {
		return err
	}
	c, err := companionCanonical(raw)
	if err != nil {
		return err
	}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, append([]byte("governess-policy-v1:"), c...)))
	return nil
}

func companionSignGrant(priv ed25519.PrivateKey, g *companionGrant) error {
	raw, err := json.Marshal(struct {
		GrantID   string `json:"grant_id"`
		KidID     string `json:"kid_id"`
		Minutes   int    `json:"minutes"`
		Source    string `json:"source"`
		ExpiresAt string `json:"expires_at,omitempty"`
	}{g.GrantID, g.KidID, g.Minutes, g.Source, g.ExpiresAt})
	if err != nil {
		return err
	}
	c, err := companionCanonical(raw)
	if err != nil {
		return err
	}
	g.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, append([]byte("governess-grant-v1:"), c...)))
	return nil
}

// ---------------------------------------------------------------- presets (spec section 4.2, same as the companion)

func companionPreset(tier, kidID, guardianID, gid string) (map[string]any, string, error) {
	norm := ""
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "strict", "strict_elementary", "elementary":
		norm = "strict_elementary"
	case "guided", "guided_middle", "middle":
		norm = "guided_middle"
	case "balanced", "balanced_teen", "teen":
		norm = "balanced_teen"
	case "custom":
		norm = "custom"
	default:
		return nil, "", fail(http.StatusBadRequest, "Tier must be strict_elementary, guided_middle, balanced_teen or custom")
	}
	wk := func(s, e string) map[string]any {
		return map[string]any{"days": []string{"mon", "tue", "wed", "thu", "fri"}, "start": s, "end": e}
	}
	we := func(s, e string) map[string]any {
		return map[string]any{"days": []string{"sat", "sun"}, "start": s, "end": e}
	}
	p := map[string]any{
		"schema": "governess-plan-v1", "plan_id": "plan_" + norm, "policy_version": 1, "workspace_id": gid,
		"kid":  map[string]any{"user_id": kidID, "account_profile": "kid", "guardian_id": guardianID, "family_role": "child"},
		"tier": norm, "timezone": "America/Denver",
		"time": map[string]any{
			"spend_order": []string{"daily_allowance", "bank"}, "warnings_min": []int{10, 5, 1}, "save_grace_min": 2,
			"time_up_fallback": "school", "bank_expires_days": 0,
		},
		"earning": map[string]any{
			"chores": []map[string]any{{"id": "chore_dishes", "label": "Dishes", "reward_min": 10, "confirm": "parent"}},
		},
		"school_mode": map[string]any{
			"always_available": true,
			"apps_allow":       []string{"org.gnome.gedit", "libreoffice-*", "org.kde.kalzium", "gcompris-qt", "firefox:school-profile"},
			"sites_allow":      []string{"classroom.google.com", "*.instructure.com", "khanacademy.org", "*.kidsdistrict.example"},
			"block_games":      true,
			"game_signatures":  []string{"steam", "lutris", "heroic", "bottles", "minecraft*", "*.AppImage:game", "wine", "proton"},
		},
		"play_mode": map[string]any{"apps_block": []string{"discord"}, "sites_block_categories": []string{"adult", "gambling", "vpn_proxy", "games_unblocked"}},
		"requests":  map[string]any{"child_can_request_more_time": true, "max_requests_per_day": 3, "request_expiry_min": 120, "approver": "guardian", "offline_parent_code": true},
		"reporting": map[string]any{"visible_to": []string{"guardian", "owner"}, "detail": "apps_domains_durations", "retain_days": 30, "daily_digest_time": "20:00"},
		"swarm":     map[string]any{"keep_awake_for_swarm": true, "school_mode_swarm_work": "low_priority", "gaming_yields_gpu": true},
		"tamper":    map[string]any{"clock_jump_threshold_sec": 300, "on_tamper": "keep_policy_and_alert_parent"},
	}
	tm := p["time"].(map[string]any)
	ea := p["earning"].(map[string]any)
	pm := p["play_mode"].(map[string]any)
	rq := p["requests"].(map[string]any)
	factor := "1.5"
	switch norm {
	case "strict_elementary":
		tm["daily_allowance_min"] = map[string]int{"school_day": 30, "weekend": 60, "holiday": 60}
		tm["bank_cap_min"] = 120
		tm["play_windows"] = []map[string]any{wk("16:00", "19:00"), we("08:00", "19:00")}
		tm["bedtime_lock"] = map[string]string{"start": "19:30", "end": "06:30"}
		ea["school_trickle"] = map[string]any{"earn_min": 1, "per_school_min": 10, "daily_cap_min": 20, "counts_only_active": true}
		pm["web_policy"] = "allowlist_only"
		rq["max_request_min"] = 30
	case "balanced_teen":
		tm["daily_allowance_min"] = map[string]int{"school_day": 90, "weekend": 120, "holiday": 120}
		tm["bank_cap_min"] = 360
		tm["play_windows"] = []map[string]any{wk("15:00", "21:00"), we("08:00", "21:30")}
		tm["bedtime_lock"] = map[string]string{"start": "21:30", "end": "06:00"}
		ea["school_trickle"] = map[string]any{"earn_min": 1, "per_school_min": 15, "daily_cap_min": 30, "counts_only_active": true}
		pm["web_policy"] = "filtered_categories"
		rq["max_request_min"] = 60
		factor = "1.25"
	default:
		tm["daily_allowance_min"] = map[string]int{"school_day": 60, "weekend": 90, "holiday": 90}
		tm["bank_cap_min"] = 240
		tm["play_windows"] = []map[string]any{wk("15:30", "20:00"), we("08:00", "20:30")}
		tm["bedtime_lock"] = map[string]string{"start": "20:30", "end": "06:30"}
		ea["school_trickle"] = map[string]any{"earn_min": 1, "per_school_min": 10, "daily_cap_min": 30, "counts_only_active": true}
		pm["web_policy"] = "allowlist_plus_categories"
		rq["max_request_min"] = 60
	}
	fv, _ := strconv.ParseFloat(factor, 64)
	ea["chore_before_play_multiplier"] = map[string]any{"factor": fv, "applies_to": "school_trickle_and_chore_rewards", "before_local_time": "17:00"}
	ea["prompts"] = []map[string]any{{"when": "after_school_login", "text": "Do your chores first to earn " + factor + "x time today?"}}
	return p, norm, nil
}

// ---------------------------------------------------------------- permission checks

func companionIsKid(db *store.DB, uid string) bool {
	u := db.User(uid)
	return u != nil && (u.IsMinor || accountProfile(db, u) == "kid")
}

// companionGuardianOf returns the Kid's guardian id, or the workspace owner when none is set.
func companionGuardianOf(db *store.DB, gid, kid string) string {
	if u := db.User(kid); u != nil && u.GuardianID != nil && *u.GuardianID != "" {
		return *u.GuardianID
	}
	if g := db.Guild(gid); g != nil {
		return g.OwnerID
	}
	return ""
}

// companionParentCheck allows the workspace owner, or the Kid's adult guardian who holds Approve Child Requests.
func companionParentCheck(t *tx, gid, kid, me, action string) error {
	g := t.db.Guild(gid)
	if g == nil || t.db.Member(gid, me) == nil {
		return fail(http.StatusNotFound, "Unknown workspace")
	}
	u := t.db.User(me)
	deny := func(why string) error {
		t.audit(gid, action, kid, why, "blocked")
		return fail(http.StatusForbidden, why)
	}
	if u == nil || u.AccountType != model.Human {
		return deny("Only people can manage a child's companion")
	}
	if companionIsKid(t.db, me) {
		return deny("Kids cannot see or change parental controls")
	}
	ku := t.db.User(kid)
	if kid != "" {
		if ku == nil || t.db.Member(gid, kid) == nil || !companionIsKid(t.db, kid) {
			return fail(http.StatusNotFound, "Unknown Kid account")
		}
	}
	if g.OwnerID == me || t.db.ServerOwner() == me {
		return nil
	}
	if kid != "" && companionGuardianOf(t.db, gid, kid) == me {
		w := t.db.World(gid)
		if w != nil && (perms.Has(effective(w, me), perms.ApproveChildRequests) || perms.Has(effective(w, me), perms.Administrator)) {
			return nil
		}
	}
	if kid == "" {
		// overview: a guardian of at least one Kid may list
		for _, uid := range t.db.MembersOf(gid) {
			if companionIsKid(t.db, uid) && companionGuardianOf(t.db, gid, uid) == me {
				w := t.db.World(gid)
				if w != nil && (perms.Has(effective(w, me), perms.ApproveChildRequests) || perms.Has(effective(w, me), perms.Administrator)) {
					return nil
				}
			}
		}
	}
	return deny("Only the workspace owner or this child's guardian with Approve Child Requests can manage parental controls")
}

func companionCanSeeKid(db *store.DB, gid, kid, me string) bool {
	g := db.Guild(gid)
	if g == nil {
		return false
	}
	if g.OwnerID == me || db.ServerOwner() == me {
		return true
	}
	return companionGuardianOf(db, gid, kid) == me
}

// ---------------------------------------------------------------- device authentication

type companionDeviceHandler func(w http.ResponseWriter, r *http.Request, d *store.CompanionDevice, body []byte)

func companionJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) companionSigned(next companionDeviceHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		id := r.Header.Get("X-Companion-Id")
		ctr, _ := strconv.ParseInt(r.Header.Get("X-Companion-Counter"), 10, 64)
		sig, sigErr := base64.StdEncoding.DecodeString(r.Header.Get("X-Companion-Signature"))
		ts, tsErr := strconv.ParseInt(r.Header.Get("X-Companion-Timestamp"), 10, 64)
		var dev *store.CompanionDevice
		status, msg := 0, ""
		err := s.opt.Store.Update(func(db *store.DB) error {
			d := db.CompanionDevice(id)
			if d == nil || d.Revoked || sigErr != nil {
				status, msg = http.StatusUnauthorized, "unknown companion"
				return nil
			}
			pub, err := base64.StdEncoding.DecodeString(d.PublicKey)
			if err != nil || len(pub) != ed25519.PublicKeySize {
				status, msg = http.StatusUnauthorized, "unknown companion"
				return nil
			}
			sum := sha256.Sum256(body)
			m := r.Method + "\n" + r.URL.RequestURI() + "\n" + hex.EncodeToString(sum[:]) + "\n" + strconv.FormatInt(ctr, 10) + "\n" + r.Header.Get("X-Companion-Timestamp")
			if !ed25519.Verify(ed25519.PublicKey(pub), []byte(m), sig) {
				status, msg = http.StatusUnauthorized, "bad signature"
				db.EnsureCompanionTables()
				return nil
			}
			if tsErr != nil || abs64(time.Now().Unix()-ts) > 600 {
				status, msg = http.StatusUnauthorized, "stale request timestamp"
				return nil
			}
			if ctr <= d.Counter {
				status, msg = http.StatusUnauthorized, "replayed request counter"
				return nil
			}
			db.SetCompanionCounter(d.ID, ctr, db.NowISO())
			dev = d
			return nil
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "Internal error")
			return
		}
		if status != 0 {
			if dev2 := id; dev2 != "" {
				_ = s.opt.Store.Update(func(db *store.DB) error {
					if d := db.CompanionDevice(dev2); d != nil {
						db.AddAudit(&model.AuditEntry{ID: db.ID("au"), GuildID: d.WorkspaceID, ActorID: d.KidID, Action: "companion.auth", Target: d.ID, Detail: msg, Outcome: "blocked", CreatedAt: db.NowISO()})
					}
					return nil
				})
			}
			writeErr(w, status, msg)
			return
		}
		next(w, r, dev, body)
	}
}

func abs64(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

func companionCodeHash(code string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(code)))
	return hex.EncodeToString(h[:])
}

func (s *Server) companionPair(w http.ResponseWriter, r *http.Request) {
	var pr struct {
		Code      string `json:"code"`
		PublicKey string `json:"public_key"`
		OS        string `json:"os"`
		Hostname  string `json:"hostname"`
	}
	body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err := json.Unmarshal(body, &pr); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	pub, err := base64.StdEncoding.DecodeString(pr.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		writeErr(w, http.StatusBadRequest, "bad key")
		return
	}
	var out map[string]string
	status, msg := 0, ""
	err = s.opt.Store.Update(func(db *store.DB) error {
		db.EnsureCompanionTables()
		o := db.CompanionOfferByHash(companionCodeHash(pr.Code))
		if o == nil || o.UsedAt != "" || time.Now().Unix() > o.ExpiresAt {
			status, msg = http.StatusForbidden, "pairing code invalid, used or expired"
			return nil
		}
		db.UseCompanionOffer(o.CodeHash, db.NowISO())
		_, hubPub, err := companionHubKeys(db, true)
		if err != nil {
			return err
		}
		guardian := companionGuardianOf(db, o.WorkspaceID, o.KidID)
		d := &store.CompanionDevice{ID: db.ID("cmp"), WorkspaceID: o.WorkspaceID, KidID: o.KidID, GuardianID: guardian,
			PublicKey: pr.PublicKey, OS: pr.OS, Hostname: pr.Hostname, PairedAt: db.NowISO()}
		db.AddCompanionDevice(d)
		db.AddAudit(&model.AuditEntry{ID: db.ID("au"), GuildID: o.WorkspaceID, ActorID: o.KidID, Action: "companion.pair", Target: d.ID, Detail: "Child's computer paired (" + pr.OS + ")", Outcome: "allowed", CreatedAt: db.NowISO()})
		out = map[string]string{"companion_id": d.ID, "hub_key": base64.StdEncoding.EncodeToString(hubPub), "kid_id": o.KidID, "workspace_id": o.WorkspaceID, "guardian_id": guardian}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Internal error")
		return
	}
	if status != 0 {
		writeErr(w, status, msg)
		return
	}
	companionJSON(w, http.StatusOK, out)
}

func (s *Server) companionPolicy(w http.ResponseWriter, r *http.Request, d *store.CompanionDevice, body []byte) {
	if k := r.URL.Query().Get("kid"); k != "" && k != d.KidID {
		writeErr(w, http.StatusForbidden, "this companion may only fetch its assigned Kid's policy")
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	var snap *companionSnapshot
	err := s.opt.Store.Update(func(db *store.DB) error {
		p := db.LatestCompanionPlan(d.WorkspaceID, d.KidID)
		if p == nil || p.PolicyVersion <= since {
			return nil
		}
		priv, _, err := companionHubKeys(db, true)
		if err != nil {
			return err
		}
		snap = &companionSnapshot{CompanionID: d.ID, KidID: d.KidID, PolicyVersion: p.PolicyVersion, IssuedAt: time.Now().UTC().Format(time.RFC3339), Plan: companionPlanWithRetention(db, d.WorkspaceID, d.KidID, p.PlanJSON)}
		return companionSignSnapshot(priv, snap)
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Internal error")
		return
	}
	if snap == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	companionJSON(w, http.StatusOK, snap)
}

func companionBodyKidOK(body []byte, kid string) bool {
	var in struct {
		KidID string `json:"kid_id"`
	}
	_ = json.Unmarshal(body, &in)
	return in.KidID == "" || in.KidID == kid
}

func (s *Server) companionLedger(w http.ResponseWriter, r *http.Request, d *store.CompanionDevice, body []byte) {
	if !companionBodyKidOK(body, d.KidID) {
		writeErr(w, http.StatusForbidden, "this companion may only upload its assigned Kid's ledger")
		return
	}
	var in struct {
		Entries []json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	var max int64
	err := s.opt.Store.Update(func(db *store.DB) error {
		for _, e := range in.Entries {
			var seq struct {
				Seq int64 `json:"seq"`
			}
			if json.Unmarshal(e, &seq) != nil || seq.Seq <= 0 {
				continue
			}
			db.AddCompanionLedger(d.ID, d.KidID, seq.Seq, string(e), db.NowISO())
		}
		max = db.CompanionLedgerMaxSeq(d.ID)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Internal error")
		return
	}
	companionJSON(w, http.StatusOK, map[string]int64{"acked_seq": max})
}

func (s *Server) companionActivity(w http.ResponseWriter, r *http.Request, d *store.CompanionDevice, body []byte) {
	if !companionBodyKidOK(body, d.KidID) {
		writeErr(w, http.StatusForbidden, "this companion may only upload its assigned Kid's activity")
		return
	}
	var in struct {
		Records []json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	err := s.opt.Store.Update(func(db *store.DB) error {
		for _, e := range in.Records {
			var rec struct {
				Seq   int64  `json:"seq"`
				KidID string `json:"kid_id"`
			}
			if json.Unmarshal(e, &rec) != nil || rec.Seq <= 0 || (rec.KidID != "" && rec.KidID != d.KidID) {
				continue
			}
			db.AddCompanionActivity(d.ID, d.KidID, rec.Seq, string(e), db.NowISO())
		}
		// Records that arrive after a parent cleared reports from view, but started before that clear,
		// go straight to the archive (kept, never deleted) so they do not reappear in the parent's view.
		if cb := db.CompanionRetentionFor(d.WorkspaceID, d.KidID).ClearBeforeUTC; cb != "" {
			if cut, err := time.Parse(time.RFC3339Nano, cb); err == nil {
				db.ArchiveCompanionActivityThrough(d.KidID, cut, time.Now())
			}
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Internal error")
		return
	}
	companionJSON(w, http.StatusOK, map[string]any{})
}

func (s *Server) companionEvents(w http.ResponseWriter, r *http.Request, d *store.CompanionDevice, body []byte) {
	if !json.Valid(body) {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	err := s.opt.Store.Update(func(db *store.DB) error {
		db.AddCompanionEvent(d.ID, d.KidID, string(body), db.NowISO())
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Internal error")
		return
	}
	companionJSON(w, http.StatusOK, map[string]any{})
}

func (s *Server) companionHeartbeat(w http.ResponseWriter, r *http.Request, d *store.CompanionDevice, body []byte) {
	var rec *companionOfflineRecord
	if !json.Valid(body) || !companionBodyKidOK(body, d.KidID) {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	err := s.opt.Store.Update(func(db *store.DB) error {
		db.SetCompanionHeartbeat(d.ID, d.KidID, string(body), db.NowISO())
		rec = companionOfflineRecordFor(db, d.ID)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Internal error")
		return
	}
	out := map[string]any{}
	if rec != nil {
		out["offline_code"] = rec
	}
	companionJSON(w, http.StatusOK, out)
}

// ---------------------------------------------------------------- time-extension requests and decisions

// companionCardAuthor returns the built-in HandySwarm system bot that posts child time-request approval cards.
// It is always the system bot (never a user-created bot), so the card lands in a HandySwarm bot chat that the
// guardian and Owner can open from "Direct Bot Chats", even in a brand-new household with zero bots.
func companionCardAuthor(db *store.DB, gid, guardian string) string {
	for id, u := range db.AllUsers() {
		if u.AccountType == model.Agent && u.Username == "handyswarm-companion" {
			_ = id
			return u.ID
		}
	}
	owner := guardian
	u := &model.User{ID: db.ID("a"), Username: "handyswarm-companion", DisplayName: "HandySwarm", AccountType: model.Agent,
		AvatarColor: "#14b8a6", Status: "online", OwnerID: &owner,
		Agent: &model.AgentInfo{Title: "Kids' companion notices", Host: "local"}}
	db.AddUser(u)
	_ = gid
	return u.ID
}

// companionBotDM returns the direct chat between a parent and the HandySwarm system bot, creating it when missing.
// The parent is told about the bot (USER_UPDATE) and the new chat (CHANNEL_CREATE) so it shows up right away.
func companionBotDM(t *tx, person, bot string) *model.Channel {
	if person == "" {
		return nil
	}
	if c := t.db.FindDM(person, bot); c != nil {
		return c
	}
	c := &model.Channel{ID: t.db.ID("dm"), Kind: "dm", Name: "", Recipients: []string{person, bot}}
	t.db.AddChannel(c)
	if b := t.db.User(bot); b != nil {
		t.emit("USER_UPDATE", *b, map[string]bool{person: true})
	}
	t.emit("CHANNEL_CREATE", *c, audChannel(t.db, c))
	return c
}

func companionDM(t *tx, a, b string) *model.Channel {
	if c := t.db.FindDM(a, b); c != nil {
		return c
	}
	c := &model.Channel{ID: t.db.ID("dm"), Kind: "dm", Name: "", Recipients: []string{a, b}}
	t.db.AddChannel(c)
	t.emit("CHANNEL_CREATE", *c, audChannel(t.db, c))
	return c
}

func (s *Server) companionTimeRequest(w http.ResponseWriter, r *http.Request, d *store.CompanionDevice, body []byte) {
	var tr struct {
		RequestID string `json:"request_id"`
		KidID     string `json:"kid_id"`
		Minutes   int    `json:"minutes"`
		Reason    string `json:"reason"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if tr.KidID != "" && tr.KidID != d.KidID {
		writeErr(w, http.StatusForbidden, "this companion may only ask for its assigned Kid")
		return
	}
	if tr.Minutes <= 0 {
		tr.Minutes = 30
	}
	if tr.Minutes > 240 {
		writeErr(w, http.StatusBadRequest, "too many minutes")
		return
	}
	if tr.RequestID == "" {
		tr.RequestID = "req_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	var approvalID string
	status, msg := 0, ""
	err := s.update(d.KidID, func(t *tx) error {
		db := t.db
		db.EnsureCompanionTables()
		plan := companionPlanMap(db, d.WorkspaceID, d.KidID)
		rq := pmap(plan["requests"])
		if v, ok := rq["child_can_request_more_time"].(bool); ok && !v {
			status, msg = http.StatusForbidden, "Asking for more time is turned off by your parent."
			return nil
		}
		if mx, ok := toF(rq["max_request_min"]); ok && mx > 0 && float64(tr.Minutes) > mx {
			status, msg = http.StatusBadRequest, fmt.Sprintf("You can ask for at most %d minutes.", int(mx))
			return nil
		}
		expiry := 0.0
		if v, ok := toF(rq["request_expiry_min"]); ok && v > 0 {
			expiry = v
		}
		loc := time.Local
		if tz, _ := plan["timezone"].(string); tz != "" {
			if l, err := time.LoadLocation(tz); err == nil {
				loc = l
			}
		}
		today := time.Now().In(loc).Format("2006-01-02")
		todayCount := 0
		for _, q := range db.CompanionTimeRequestsForKid(d.KidID) {
			if tq, err := time.Parse(time.RFC3339Nano, q.CreatedAt); err == nil && tq.In(loc).Format("2006-01-02") == today {
				todayCount++
			}
		}
		for _, q := range db.CompanionTimeRequestsForKid(d.KidID) {
			if ap := db.Approval(q.ApprovalID); ap != nil && ap.Status == "pending" && expiry > 0 {
				if tq, err := time.Parse(time.RFC3339Nano, q.CreatedAt); err == nil && time.Since(tq) > time.Duration(expiry)*time.Minute {
					db.ExpireApproval(q.ApprovalID)
					continue
				}
			}
			if ap := db.Approval(q.ApprovalID); ap != nil && ap.Status == "pending" {
				status, msg = http.StatusConflict, "a request is already pending"
				return nil
			}
			if q.RequestID == tr.RequestID {
				approvalID = q.ApprovalID // idempotent resend
				return nil
			}
		}
		if mx, ok := toF(rq["max_requests_per_day"]); ok && mx >= 0 && float64(todayCount) >= mx {
			status, msg = http.StatusTooManyRequests, "You have used all of today's time requests."
			return nil
		}
		guardian := companionGuardianOf(db, d.WorkspaceID, d.KidID)
		kid := db.User(d.KidID)
		name := "Your child"
		if kid != nil {
			name = kid.DisplayName
		}
		bot := companionCardAuthor(db, d.WorkspaceID, guardian)
		ch := companionBotDM(t, guardian, bot)
		if ch == nil {
			ch = companionDM(t, d.KidID, guardian)
		}
		summary := fmt.Sprintf("%s asks for %d more minutes of play time", name, tr.Minutes)
		ap := &model.Approval{ID: db.ID("ap"), GuildID: d.WorkspaceID, ChannelID: ch.ID, RequesterID: d.KidID, ApproverID: guardian,
			Summary: summary, Reason: strings.TrimSpace(tr.Reason), Status: "pending", CreatedAt: db.NowISO()}
		if ap.Reason == "" {
			ap.Reason = "Requested from the child's computer"
		}
		db.AddApproval(ap)
		content := summary + "."
		if strings.TrimSpace(tr.Reason) != "" {
			content += " Reason: " + strings.TrimSpace(tr.Reason)
		}
		content += " React 👍 to approve or 👎 to deny."
		m := &model.Message{ID: db.ID("m"), ChannelID: ch.ID, AuthorID: bot, Content: content, CreatedAt: db.NowISO(), Kind: "approval", ApprovalID: ap.ID}
		db.AddMessage(m)
		t.emit("MESSAGE_CREATE", *m, audChannel(db, ch))
		t.emit("APPROVAL_UPDATE", *ap, audGuild(db, d.WorkspaceID, 0))
		db.AddCompanionTimeRequest(&store.CompanionTimeRequest{ID: db.ID("ctr"), CompanionID: d.ID, WorkspaceID: d.WorkspaceID, KidID: d.KidID,
			RequestID: tr.RequestID, ApprovalID: ap.ID, MessageID: m.ID, ChannelID: ch.ID, Minutes: tr.Minutes, Reason: tr.Reason, CreatedAt: db.NowISO()})
		// When the listed guardian is not the Workspace Owner, also put the same card in the owner's DM with the
		// child, so the owner can approve or deny it as the fallback approver.
		if g := db.Guild(d.WorkspaceID); g != nil && g.OwnerID != "" && g.OwnerID != guardian && g.OwnerID != d.KidID {
			oc := companionBotDM(t, g.OwnerID, bot)
			if oc == nil {
				oc = companionDM(t, d.KidID, g.OwnerID)
			}
			om := &model.Message{ID: db.ID("m"), ChannelID: oc.ID, AuthorID: bot, Content: content, CreatedAt: db.NowISO(), Kind: "approval", ApprovalID: ap.ID}
			db.AddMessage(om)
			t.emit("MESSAGE_CREATE", *om, audChannel(db, oc))
		}
		t.audit(d.WorkspaceID, "companion.time_request", name, summary, "allowed")
		approvalID = ap.ID
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Internal error")
		return
	}
	if status != 0 {
		writeErr(w, status, msg)
		return
	}
	companionJSON(w, http.StatusOK, map[string]string{"approval_id": approvalID, "request_id": tr.RequestID})
}

type companionDecision struct {
	Seq        int64           `json:"seq"`
	RequestID  string          `json:"request_id"`
	ApprovalID string          `json:"approval_id"`
	Status     string          `json:"status"`
	Grant      *companionGrant       `json:"grant,omitempty"`
	Chore      *companionChoreCredit `json:"chore,omitempty"`
}

// companionSettleDecisions assigns a decision sequence and signed grant the first time a decided request is seen.
func companionSettleDecisions(db *store.DB, cid string) error {
	for _, q := range db.CompanionTimeRequestsFor(cid) {
		if q.DecisionSeq != 0 {
			continue
		}
		ap := db.Approval(q.ApprovalID)
		if ap == nil || ap.Status == "pending" {
			continue
		}
		seq := db.NextCompanionDecisionSeq()
		grant := ""
		if ap.Status == "approved" {
			priv, _, err := companionHubKeys(db, true)
			if err != nil {
				return err
			}
			g := companionGrant{GrantID: "grant_" + ap.ID, KidID: q.KidID, Minutes: q.Minutes, Source: "extension"}
			if err := companionSignGrant(priv, &g); err != nil {
				return err
			}
			b, _ := json.Marshal(g)
			grant = string(b)
		}
		db.SetCompanionDecision(q.ID, seq, grant)
	}
	return nil
}

func (s *Server) companionDecisions(w http.ResponseWriter, r *http.Request, d *store.CompanionDevice, body []byte) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	out := []companionDecision{}
	err := s.opt.Store.Update(func(db *store.DB) error {
		db.EnsureCompanionTables()
		if err := companionSettleDecisions(db, d.ID); err != nil {
			return err
		}
		for _, q := range db.CompanionTimeRequestsFor(d.ID) {
			if q.DecisionSeq == 0 || q.DecisionSeq <= since {
				continue
			}
			dec := companionDecision{Seq: q.DecisionSeq, RequestID: q.RequestID, ApprovalID: q.ApprovalID, Status: "denied"}
			if ap := db.Approval(q.ApprovalID); ap != nil && ap.Status == "approved" {
				dec.Status = "approved"
			} else if ap != nil && ap.Status == "canceled" {
				dec.Status = "expired"
			}
			if q.GrantJSON != "" {
				var g companionGrant
				if json.Unmarshal([]byte(q.GrantJSON), &g) == nil {
					dec.Grant = &g
				}
			}
			out = append(out, dec)
		}
		for _, b := range db.CompanionBonusGrantsFor(d.ID) {
			if b.DecisionSeq <= since {
				continue
			}
			dec := companionDecision{Seq: b.DecisionSeq, Status: "approved"}
			var g companionGrant
			if json.Unmarshal([]byte(b.GrantJSON), &g) == nil {
				dec.Grant = &g
			}
			out = append(out, dec)
		}
		for _, c := range db.CompanionChoreCreditsFor(d.ID) {
			if c.DecisionSeq <= since {
				continue
			}
			dec := companionDecision{Seq: c.DecisionSeq, Status: "approved"}
			var cc companionChoreCredit
			if json.Unmarshal([]byte(c.ChoreJSON), &cc) == nil {
				dec.Chore = &cc
			}
			out = append(out, dec)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Internal error")
		return
	}
	companionJSON(w, http.StatusOK, map[string]any{"decisions": out})
}

// ---------------------------------------------------------------- parent endpoints

func companionChildMode(hb map[string]any) string {
	if m, ok := hb["mode"].(string); ok && m != "" {
		return m
	}
	switch hb["state"] {
	case "child_school":
		return "school"
	case "child_gaming", "child_play":
		return "play"
	case "child_locked":
		return "locked"
	}
	return ""
}

func companionSwarmLabel(hb map[string]any) string {
	st, _ := hb["state"].(string)
	if st == "child_gaming" {
		return "paused_for_gaming"
	}
	if st == "" {
		return ""
	}
	if hb["swarm_run"] == "pause" {
		return "paused"
	}
	return "swarm_ready"
}

func companionDeviceView(db *store.DB, d *store.CompanionDevice) map[string]any {
	v := map[string]any{"id": d.ID, "os": d.OS, "hostname": d.Hostname, "paired_at": d.PairedAt, "last_seen": d.LastSeen, "revoked": d.Revoked}
	if hb, at := db.CompanionHeartbeat(d.ID); hb != "" {
		var m map[string]any
		_ = json.Unmarshal([]byte(hb), &m)
		v["heartbeat"] = m
		v["heartbeat_at"] = at
		v["child_mode"] = companionChildMode(m)
		v["swarm"] = companionSwarmLabel(m)
		if g, ok := m["game_running"].(bool); ok {
			v["game_running"] = g
		} else {
			v["game_running"] = m["state"] == "child_gaming"
		}
	}
	if oc := db.CompanionOfflineCode(d.ID); oc != nil && !oc.Disabled {
		v["offline_code"] = map[string]any{"set": true, "version": oc.Version, "updated_at": oc.UpdatedAt}
	} else {
		v["offline_code"] = map[string]any{"set": false}
	}
	return v
}

func companionKidView(db *store.DB, gid, kid string) map[string]any {
	u := db.User(kid)
	v := map[string]any{"kid_id": kid, "guardian_id": companionGuardianOf(db, gid, kid)}
	if u != nil {
		v["display_name"] = u.DisplayName
	}
	devs := []map[string]any{}
	for _, d := range db.CompanionDevicesForKid(gid, kid) {
		if d.Revoked {
			continue // removed computers are no longer linked
		}
		devs = append(devs, companionDeviceView(db, d))
	}
	v["devices"] = devs
	if p := db.LatestCompanionPlan(gid, kid); p != nil {
		v["tier"] = p.Tier
		v["policy_version"] = p.PolicyVersion
		v["plan"] = json.RawMessage(p.PlanJSON)
		v["plan_approved_by"] = p.ApprovedBy
		v["plan_updated_at"] = p.CreatedAt
	} else {
		v["policy_version"] = 0
	}
	reqs := []map[string]any{}
	for _, q := range db.CompanionTimeRequestsForKid(kid) {
		st := ""
		if ap := db.Approval(q.ApprovalID); ap != nil {
			st = ap.Status
		}
		reqs = append(reqs, map[string]any{"request_id": q.RequestID, "approval_id": q.ApprovalID, "minutes": q.Minutes, "reason": q.Reason, "status": st, "channel_id": q.ChannelID, "created_at": q.CreatedAt})
	}
	v["time_requests"] = reqs
	v["ledger_entries"] = db.CompanionLedgerCountKid(kid)
	bal := companionBalance(db, kid)
	delete(bal, "applied_grants")
	v["balance"] = bal
	v["bonus_grants"] = companionBonusView(db, kid)
	v["chore_confirmations"] = companionChoreView(db, gid, kid)
	v["digest_delivery"] = companionDigestDeliveryView(db, gid, kid)
	return v
}

func (s *Server) companionOverview(r *http.Request, me string) (any, error) {
	gid := r.PathValue("gid")
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, "", me, "companion.view"); err != nil {
			return err
		}
		kids := []map[string]any{}
		for _, uid := range t.db.MembersOf(gid) {
			if companionIsKid(t.db, uid) && companionCanSeeKid(t.db, gid, uid, me) {
				kids = append(kids, companionKidView(t.db, gid, uid))
			}
		}
		sort.Slice(kids, func(i, j int) bool { return fmt.Sprint(kids[i]["display_name"]) < fmt.Sprint(kids[j]["display_name"]) })
		_, pub, _ := companionHubKeys(t.db, true)
		out = map[string]any{"kids": kids, "hub_key": base64.StdEncoding.EncodeToString(pub)}
		return nil
	})
	return out, err
}

func (s *Server) companionKidStatus(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.view"); err != nil {
			return err
		}
		out = companionKidView(t.db, gid, kid)
		return nil
	})
	return out, err
}

func (s *Server) companionPresets(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	out := map[string]any{}
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.view"); err != nil {
			return err
		}
		guardian := companionGuardianOf(t.db, gid, kid)
		for _, tier := range []string{"strict_elementary", "guided_middle", "balanced_teen", "custom"} {
			p, _, _ := companionPreset(tier, kid, guardian, gid)
			out[tier] = p
		}
		return nil
	})
	return map[string]any{"presets": out}, err
}

func (s *Server) companionPairOffer(r *http.Request, me string) (any, error) {
	gid := r.PathValue("gid")
	var body struct {
		KidID string `json:"kid_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.KidID == "" {
		return nil, fail(http.StatusBadRequest, "Pick a Kid account")
	}
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, body.KidID, me, "companion.pair_offer"); err != nil {
			return err
		}
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		code := hex.EncodeToString(b)
		exp := time.Now().Add(15 * time.Minute)
		t.db.AddCompanionOffer(store.CompanionOffer{CodeHash: companionCodeHash(code), WorkspaceID: gid, KidID: body.KidID, CreatedBy: me, CreatedAt: t.db.NowISO(), ExpiresAt: exp.Unix()})
		t.audit(gid, "companion.pair_offer", body.KidID, "Pairing code created for a child's computer", "allowed")
		out = map[string]any{"code": code, "kid_id": body.KidID, "expires_at": exp.UTC().Format(time.RFC3339)}
		return nil
	})
	return out, err
}

func (s *Server) companionPutPlan(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var body struct {
		Tier string         `json:"tier"`
		Plan map[string]any `json:"plan"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.plan"); err != nil {
			return err
		}
		guardian := companionGuardianOf(t.db, gid, kid)
		tier := body.Tier
		if tier == "" && body.Plan != nil {
			tier, _ = body.Plan["tier"].(string)
		}
		plan, norm, err := companionPreset(tier, kid, guardian, gid)
		if err != nil {
			return err
		}
		if body.Plan != nil {
			if norm != "custom" {
				return fail(http.StatusBadRequest, "A custom plan must use the custom tier")
			}
			for k, v := range body.Plan {
				plan[k] = v
			}
			plan["tier"] = "custom"
			plan["kid"] = map[string]any{}
		}
		plan["schema"] = "governess-plan-v1"
		plan["workspace_id"] = gid
		kidObj, _ := plan["kid"].(map[string]any)
		if kidObj == nil {
			kidObj = map[string]any{}
		}
		kidObj["user_id"] = kid
		kidObj["account_profile"] = "kid"
		kidObj["guardian_id"] = guardian
		plan["kid"] = kidObj
		version := int64(1)
		if prev := t.db.LatestCompanionPlan(gid, kid); prev != nil {
			version = prev.PolicyVersion + 1
		}
		plan["policy_version"] = version
		companionCarryRetention(t.db, gid, kid, plan)
		if err := companionValidatePlan(plan); err != nil {
			return err
		}
		raw, err := json.Marshal(plan)
		if err != nil {
			return err
		}
		canon, err := companionCanonical(raw)
		if err != nil {
			return err
		}
		t.db.AddCompanionPlan(&store.CompanionPlan{WorkspaceID: gid, KidID: kid, PolicyVersion: version, Tier: norm, PlanJSON: string(canon), AuthorID: me, ApprovedBy: me, CreatedAt: t.db.NowISO()})
		if _, _, err := companionHubKeys(t.db, true); err != nil {
			return err
		}
		t.audit(gid, "companion.plan", kid, fmt.Sprintf("Parental control plan published: %s, version %d", norm, version), "allowed")
		out = map[string]any{"kid_id": kid, "tier": norm, "policy_version": version, "plan": json.RawMessage(canon)}
		return nil
	})
	return out, err
}

type companionActivityRecord struct {
	Seq       int64   `json:"seq"`
	Kind      string  `json:"kind"`
	Name      string  `json:"name"`
	Mode      string  `json:"mode"`
	StartUTC  string  `json:"start_utc"`
	DurationS float64 `json:"duration_s"`
	Outcome   string  `json:"outcome,omitempty"`
}

func (s *Server) companionKidActivity(r *http.Request, me string) (any, error) {
	gid, kid := r.PathValue("gid"), r.PathValue("uid")
	var out map[string]any
	err := s.update(me, func(t *tx) error {
		if err := companionParentCheck(t, gid, kid, me, "companion.activity"); err != nil {
			return err
		}
		companionApplyRetention(t.db, gid, kid)
		recs := []companionActivityRecord{}
		apps := map[string]float64{}
		sites := map[string]float64{}
		modes := map[string]float64{}
		blocked := map[string]int{}
		for _, raw := range t.db.CompanionActivityVisibleForKid(kid) {
			var rec companionActivityRecord
			if json.Unmarshal(raw, &rec) != nil {
				continue
			}
			recs = append(recs, rec)
			mins := rec.DurationS / 60
			switch rec.Kind {
			case "app", "game":
				apps[rec.Name] += mins
				modes[rec.Mode] += mins
			case "site":
				sites[rec.Name] += mins
			case "blocked_app", "blocked_site":
				blocked[rec.Name]++
			case "mode":
				modes[rec.Mode] += mins
			}
		}
		items := func(m map[string]float64) []map[string]any {
			o := []map[string]any{}
			for k, v := range m {
				o = append(o, map[string]any{"name": k, "minutes": float64(int(v*10+0.5)) / 10})
			}
			sort.Slice(o, func(i, j int) bool { return o[i]["minutes"].(float64) > o[j]["minutes"].(float64) })
			return o
		}
		bl := []map[string]any{}
		for k, v := range blocked {
			bl = append(bl, map[string]any{"name": k, "attempts": v})
		}
		out = map[string]any{"kid_id": kid, "records": recs, "apps": items(apps), "sites": items(sites), "mode_minutes": modes, "blocked": bl}
		t.audit(gid, "companion.activity.view", kid, "Parent viewed the activity report", "allowed")
		return nil
	})
	return out, err
}

// companionIsTimeRequestApproval reports whether an approval card is a child's companion time-extension request.
func companionIsTimeRequestApproval(db *store.DB, approvalID string) bool {
	if approvalID == "" || !db.CompanionTablesExist() {
		return false
	}
	return db.CompanionTimeRequestByApproval(approvalID) != nil
}

// companionDecideCheck is the decision rule for a child's time-extension card. Allowed: the listed guardian
// (the existing Approve Child Requests check still applies afterwards), the Workspace Owner, the server owner,
// or an adult member holding Approve Child Requests or Administrator. Kids, agents and plain Standard Users
// without those permissions are refused with 403 and the refusal is audited.
func companionDecideCheck(t *tx, ap *model.Approval, me string) error {
	u := t.db.User(me)
	deny := func(why string) error {
		t.audit(ap.GuildID, "approval.decide", ap.Summary, why, "blocked")
		return fail(http.StatusForbidden, why)
	}
	if u == nil || u.AccountType != model.Human {
		return deny("Only people decide approvals")
	}
	if companionIsKid(t.db, me) {
		return deny("Kids cannot decide a child's time request")
	}
	if me == ap.ApproverID {
		return nil
	}
	g := t.db.Guild(ap.GuildID)
	if g != nil && g.OwnerID == me {
		return nil
	}
	if t.db.ServerOwner() == me {
		return nil
	}
	if w := t.db.World(ap.GuildID); w != nil && t.db.Member(ap.GuildID, me) != nil {
		if perms.Has(effective(w, me), perms.Administrator) || perms.Has(effective(w, me), perms.ApproveChildRequests) {
			return nil
		}
	}
	return deny("Only this child's guardian, the workspace owner, or an adult with Approve Child Requests can decide this")
}
