package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/store"
)

// G2-50: the GUI half of the idle lock. The node is authoritative (internal/node/session.Locks); fakeIdle stands in for
// it here, on top of the passkey fake.

type fakeIdle struct {
	*fakePasskey
	imu          sync.Mutex
	locked       map[string]bool
	lockErr      error
	activity     []string
	opens        []string
	openErr      error
	state        string
	limitMs      int64
	never        bool
	neverAllowed bool
	sets         []string
	limitOpens   []string
	limitState   string
	pendingMs    int64
	pendingNever bool
}

var _ IdleLockNode = (*Client)(nil)
var _ IdleLockNode = (*fakeIdle)(nil)

func (f *fakeIdle) lock(sid string) {
	f.imu.Lock()
	defer f.imu.Unlock()
	f.locked[sid] = true
}

func (f *fakeIdle) LockState(_ context.Context, sid string) (bool, error) {
	f.imu.Lock()
	defer f.imu.Unlock()
	if f.lockErr != nil {
		return false, f.lockErr
	}
	return f.locked[sid], nil
}

func (f *fakeIdle) Activity(_ context.Context, sid string) error {
	f.imu.Lock()
	defer f.imu.Unlock()
	if f.locked[sid] {
		return ErrIdleLocked
	}
	f.activity = append(f.activity, sid)
	return nil
}

func (f *fakeIdle) OpenUnlock(_ context.Context, sid, clientNode, guiOrigin string) (SignInTicket, error) {
	f.imu.Lock()
	defer f.imu.Unlock()
	if f.openErr != nil {
		return SignInTicket{}, f.openErr
	}
	if !f.locked[sid] {
		return SignInTicket{}, ErrIdleNotLocked
	}
	f.opens = append(f.opens, sid+"|"+clientNode+"|"+guiOrigin)
	f.state = "pending"
	return SignInTicket{SigningHost: "signer.example", RequestID: "unl-0001", Nonce: "unl-nonce-0001"}, nil
}

func (f *fakeIdle) UnlockResult(_ context.Context, sid, requestID, clientNode string) (string, error) {
	f.imu.Lock()
	defer f.imu.Unlock()
	if requestID != "unl-0001" || clientNode != pkNode {
		return "", ErrIdleUnlockRefused
	}
	if f.state == "done" {
		delete(f.locked, sid)
	}
	return f.state, nil
}

func (f *fakeIdle) IdleLimit(_ context.Context, principal string) (IdleLimitInfo, error) {
	f.imu.Lock()
	defer f.imu.Unlock()
	return IdleLimitInfo{LimitMs: f.limitMs, Never: f.never, NeverAllowed: f.neverAllowed}, nil
}

func (f *fakeIdle) SetIdleLimit(_ context.Context, sid string, ms int64, never bool) error {
	f.imu.Lock()
	defer f.imu.Unlock()
	if f.locked[sid] {
		return ErrIdleLocked
	}
	if err := f.checkLimit(ms, never); err != nil {
		return err
	}
	// As the node: the node path only lowers.
	if never || (!f.never && ms >= f.limitMs) {
		return ErrIdleNeedsPasskey
	}
	f.sets = append(f.sets, sid)
	f.limitMs, f.never = ms, never
	return nil
}

func (f *fakeIdle) checkLimit(ms int64, never bool) error {
	if never && !f.neverAllowed {
		return ErrIdleNeverRefused
	}
	if !never && (ms < 60000 || ms > 14400000 || ms%60000 != 0) {
		return ErrIdleLimitRefused
	}
	return nil
}

func (f *fakeIdle) OpenLimitChange(_ context.Context, sid, clientNode, guiOrigin string, ms int64, never bool) (SignInTicket, error) {
	f.imu.Lock()
	defer f.imu.Unlock()
	if f.locked[sid] {
		return SignInTicket{}, ErrIdleLocked
	}
	if err := f.checkLimit(ms, never); err != nil {
		return SignInTicket{}, err
	}
	f.limitOpens = append(f.limitOpens, sid+"|"+clientNode+"|"+guiOrigin)
	f.limitState, f.pendingMs, f.pendingNever = "pending", ms, never
	return SignInTicket{SigningHost: "signer.example", RequestID: "lim-0001", Nonce: "lim-nonce-0001"}, nil
}

func (f *fakeIdle) LimitChangeResult(_ context.Context, sid, requestID, clientNode string) (string, error) {
	f.imu.Lock()
	defer f.imu.Unlock()
	if requestID != "lim-0001" || clientNode != pkNode {
		return "", ErrIdleUnlockRefused
	}
	if f.limitState == "done" {
		f.limitMs, f.never = f.pendingMs, f.pendingNever
	}
	return f.limitState, nil
}

func (f *fakeIdle) activities() int {
	f.imu.Lock()
	defer f.imu.Unlock()
	return len(f.activity)
}

func newIdleEnv(t *testing.T, mut func(*Options)) (*pkEnv, *fakeIdle) {
	t.Helper()
	fi := &fakeIdle{locked: map[string]bool{}, limitMs: 15 * 60 * 1000}
	p := newPKEnv(t, true, func(o *Options) {
		fi.fakePasskey = o.Passkey.(*fakePasskey)
		o.Passkey = fi
		if mut != nil {
			mut(o)
		}
	})
	return p, fi
}

func lockedBody(t *testing.T, r pkResp) bool {
	t.Helper()
	var m map[string]any
	_ = json.Unmarshal(r.body, &m)
	return r.status == http.StatusLocked && m["error"] == "locked" && m["locked"] == true
}

func TestG2IdleLock_APICallRefusedWhileLocked(t *testing.T) {
	p, fi := newIdleEnv(t, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	jar := map[string]string{cookieSession: tok}
	if r := p.req("GET", "/api/jobs", nil, pkReq{cookies: jar, headers: p.proof(sid, key, "GET", "/api/jobs")}); r.status != 200 {
		t.Fatalf("unlocked: %d", r.status)
	}
	fi.lock(sid)
	touches, _, _ := p.fake.counts()
	for _, c := range []struct{ method, path string }{{"GET", "/api/jobs"}, {"POST", "/api/jobs"}, {"GET", "/api/gateway/ready"},
		{"GET", "/api/auth/pop-nonce"}, {"POST", "/api/auth/activity"}, {"GET", "/api/settings/idle-lock"}, {"GET", "/api/channels/x/messages"}} {
		r := p.req(c.method, c.path, map[string]string{}, pkReq{cookies: jar, headers: p.proof(sid, key, c.method, c.path)})
		if !lockedBody(t, r) || strings.Contains(string(r.body), "jobs\"") {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.status, r.body)
		}
	}
	if after, _, _ := p.fake.counts(); after != touches {
		t.Fatal("a locked request reached the proof check")
	}
	// The probe says only that the window is locked.
	m := p.req("GET", "/api/auth/session", nil, pkReq{cookies: jar}).json(t)
	if m["locked"] != true || m["signed_in"] != true || m["user_id"] != nil || len(m) != 2 {
		t.Fatalf("probe while locked: %v", m)
	}
	if p.row(sid) == nil {
		t.Fatal("the lock ended the session")
	}
	// A node that cannot answer fails closed.
	fi.lockErr = errors.New("node down")
	if r := p.req("GET", "/api/jobs", nil, pkReq{cookies: jar, headers: p.proof(sid, key, "GET", "/api/jobs")}); r.status != http.StatusServiceUnavailable {
		t.Fatalf("node error: %d", r.status)
	}
	fi.lockErr = nil
}

func TestG2IdleLock_UnlockReusesThePopupFlow(t *testing.T) {
	p, fi := newIdleEnv(t, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	jar := map[string]string{cookieSession: tok}
	if r := p.req("POST", "/api/auth/unlock/start", map[string]string{}, pkReq{cookies: jar}); r.status != http.StatusConflict {
		t.Fatalf("start while unlocked: %d %s", r.status, r.body)
	}
	fi.lock(sid)
	if r := p.req("POST", "/api/auth/unlock/start", map[string]string{}, pkReq{cookies: jar, addr: pkAddrOther}); r.status != http.StatusForbidden {
		t.Fatalf("start from another device: %d", r.status)
	}
	if r := p.req("POST", "/api/auth/unlock/start", map[string]string{}, pkReq{}); r.status != http.StatusUnauthorized {
		t.Fatalf("start without a session: %d", r.status)
	}
	r := p.req("POST", "/api/auth/unlock/start", map[string]string{}, pkReq{cookies: jar})
	m := r.json(t)
	if r.status != 200 || m["signing_host"] != "signer.example" || m["request_id"] != "unl-0001" || m["nonce"] != "unl-nonce-0001" {
		t.Fatalf("start: %d %v", r.status, m)
	}
	if len(fi.opens) != 1 || fi.opens[0] != sid+"|"+pkNode+"|"+p.origin {
		t.Fatalf("opens: %v", fi.opens)
	}
	if m := p.req("GET", "/api/auth/unlock/result", nil, pkReq{cookies: jar}).json(t); m["state"] != "pending" || m["unlocked"] != false {
		t.Fatalf("pending: %v", m)
	}
	fi.imu.Lock()
	fi.state = "done"
	fi.imu.Unlock()
	if m := p.req("GET", "/api/auth/unlock/result", nil, pkReq{cookies: jar}).json(t); m["state"] != "done" || m["unlocked"] != true {
		t.Fatalf("done: %v", m)
	}
	if r := p.req("GET", "/api/jobs", nil, pkReq{cookies: jar, headers: p.proof(sid, key, "GET", "/api/jobs")}); r.status != 200 {
		t.Fatalf("after unlock: %d", r.status)
	}
	// Sign-out works from a locked window, with no proof.
	fi.lock(sid)
	if r := p.req("POST", "/api/auth/logout", map[string]string{}, pkReq{cookies: jar}); r.status != 200 || p.row(sid) != nil {
		t.Fatalf("logout while locked: %d", r.status)
	}
}

func TestG2IdleLock_SecondWindowStaysUnlocked(t *testing.T) {
	p, fi := newIdleEnv(t, nil)
	k1, k2 := pkKey(1), pkKey(2)
	tok1, sid1 := p.signIn("u-owner", k1, false)
	tok2, sid2 := p.signIn("u-owner", k2, false)
	fi.lock(sid1)
	if r := p.req("GET", "/api/jobs", nil, pkReq{cookies: map[string]string{cookieSession: tok1}, headers: p.proof(sid1, k1, "GET", "/api/jobs")}); !lockedBody(t, r) {
		t.Fatalf("locked window: %d", r.status)
	}
	if r := p.req("GET", "/api/jobs", nil, pkReq{cookies: map[string]string{cookieSession: tok2}, headers: p.proof(sid2, k2, "GET", "/api/jobs")}); r.status != 200 {
		t.Fatalf("second window: %d %s", r.status, r.body)
	}
}

func TestG2IdleLock_AgentWorkAndApprovalsStayPending(t *testing.T) {
	p, fi := newIdleEnv(t, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	var gid, cid string
	var jobs int
	_ = p.db.View(func(db *store.DB) error {
		rd := db.Ready("u-madam")
		gid, jobs = rd.Guilds[0].ID, len(rd.Jobs)
		for _, c := range rd.Channels {
			if c.GuildID != nil && *c.GuildID == gid && c.Kind != "category" {
				cid = c.ID
				break
			}
		}
		return nil
	})
	if err := p.db.Update(func(db *store.DB) error {
		db.AddApproval(&model.Approval{ID: "ap-idle-1", GuildID: gid, ChannelID: cid, RequesterID: "u-madam", ApproverID: "u-madam", Summary: "synthetic",
			Status: model.ApprovalPending, CreatedAt: "2026-12-14T12:00:00.000Z"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fi.lock(sid)
	jar := map[string]string{cookieSession: tok}
	body := map[string]string{"decision": "approve"}
	if r := p.req("POST", "/api/approvals/ap-idle-1", body, pkReq{cookies: jar, headers: p.proof(sid, key, "POST", "/api/approvals/ap-idle-1")}); !lockedBody(t, r) {
		t.Fatalf("decide while locked: %d", r.status)
	}
	p.advance(2 * time.Hour)
	_ = p.db.View(func(db *store.DB) error {
		if a := db.Approval("ap-idle-1"); a == nil || a.Status != model.ApprovalPending {
			t.Errorf("approval after the lock: %+v", a)
		}
		if n := len(db.Ready("u-madam").Jobs); n != jobs {
			t.Errorf("jobs changed: %d -> %d", jobs, n)
		}
		return nil
	})
	if _, _, ends := p.fake.counts(); ends != 0 {
		t.Fatal("the lock ended the session at the node")
	}
}

func TestG2IdleLock_LockSurvivesReload(t *testing.T) {
	p, fi := newIdleEnv(t, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	jar := map[string]string{cookieSession: tok}
	fi.lock(sid)
	// A reload of the page (the passkey reload check) only removes power; the window stays locked.
	if r := p.req("POST", "/api/auth/passkey/reload", map[string]string{}, pkReq{cookies: jar}); r.status != 200 {
		t.Fatalf("reload: %d %s", r.status, r.body)
	}
	if m := p.req("GET", "/api/auth/session", nil, pkReq{cookies: jar}).json(t); m["locked"] != true {
		t.Fatalf("probe after reload: %v", m)
	}
	// The GUI keeps no unlock state of its own: every request asks the node again.
	if r := p.req("GET", "/api/jobs", nil, pkReq{cookies: jar, headers: p.proof(sid, key, "GET", "/api/jobs")}); !lockedBody(t, r) {
		t.Fatalf("after reload: %d", r.status)
	}
}

func TestG2IdleLock_ActivityCountsOnlyUserInput(t *testing.T) {
	p, fi := newIdleEnv(t, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	jar := map[string]string{cookieSession: tok}
	for i := 0; i < 3; i++ {
		if r := p.req("GET", "/api/jobs", nil, pkReq{cookies: jar, headers: p.proof(sid, key, "GET", "/api/jobs")}); r.status != 200 {
			t.Fatalf("poll: %d", r.status)
		}
	}
	if r := p.req("GET", "/api/auth/session", nil, pkReq{cookies: jar, headers: p.proof(sid, key, "GET", "/api/auth/session")}); r.status != 200 {
		t.Fatalf("probe: %d", r.status)
	}
	if n := fi.activities(); n != 0 {
		t.Fatalf("reads counted as activity: %d", n)
	}
	if r := p.req("POST", "/api/auth/activity", map[string]string{}, pkReq{cookies: jar}); r.status != http.StatusUnauthorized {
		t.Fatalf("activity without proof: %d", r.status)
	}
	if r := p.req("POST", "/api/auth/activity", map[string]string{}, pkReq{cookies: jar, headers: p.proof(sid, key, "POST", "/api/auth/activity")}); r.status != 200 {
		t.Fatalf("activity: %d %s", r.status, r.body)
	}
	if n := fi.activities(); n != 1 {
		t.Fatalf("activity counted %d times", n)
	}
	// A state-changing request is user input too.
	r := p.req("POST", "/api/jobs", map[string]string{}, pkReq{cookies: jar, headers: p.proof(sid, key, "POST", "/api/jobs")})
	if r.status == http.StatusLocked || r.status == http.StatusUnauthorized {
		t.Fatalf("post: %d", r.status)
	}
	if n := fi.activities(); n != 2 {
		t.Fatalf("a write was not counted: %d", n)
	}
	// A password session never reaches the lock.
	ptok := p.password("owner")
	if r := p.req("POST", "/api/auth/activity", map[string]string{}, pkReq{cookies: map[string]string{cookieSession: ptok}}); r.status != 200 || fi.activities() != 2 {
		t.Fatalf("password session: %d", r.status)
	}
}

func TestG2IdleLock_NeverOnlyInSoloMode(t *testing.T) {
	p, fi := newIdleEnv(t, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	jar := map[string]string{cookieSession: tok}
	get := func() map[string]any {
		return p.req("GET", "/api/settings/idle-lock", nil, pkReq{cookies: jar, headers: p.proof(sid, key, "GET", "/api/settings/idle-lock")}).json(t)
	}
	put := func(body any) int {
		return p.req("PUT", "/api/settings/idle-lock", body, pkReq{cookies: jar, headers: p.proof(sid, key, "PUT", "/api/settings/idle-lock")}).status
	}
	start := func(body any) int {
		return p.req("POST", limitStartPath, body, pkReq{cookies: jar, headers: p.proof(sid, key, "POST", limitStartPath)}).status
	}
	if m := get(); m["limit_ms"] != float64(900000) || m["never"] != false || m["never_allowed"] != false {
		t.Fatalf("default: %v", m)
	}
	if st := put(map[string]any{"limit_ms": 0, "never": true}); st != http.StatusForbidden {
		t.Fatalf("never outside solo: %d", st)
	}
	if st := start(map[string]any{"limit_ms": 0, "never": true}); st != http.StatusForbidden {
		t.Fatalf("never outside solo through the passkey: %d", st)
	}
	for _, ms := range []int64{0, 30000, 90000, 15000000} {
		if st := put(map[string]any{"limit_ms": ms}); st != http.StatusBadRequest {
			t.Errorf("limit %d: %d", ms, st)
		}
	}
	if st := put(map[string]any{"limit_ms": 5 * 60000, "x": 1}); st != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", st)
	}
	if st := put(map[string]any{"limit_ms": 5 * 60000}); st != 200 {
		t.Fatalf("five minutes: %d", st)
	}
	fi.neverAllowed = true
	if st := put(map[string]any{"limit_ms": 0, "never": true}); st != http.StatusConflict {
		t.Fatalf("never through the node path: %d", st)
	}
	if m := get(); m["never"] != false || m["limit_ms"] != float64(5*60000) || m["never_allowed"] != true {
		t.Fatalf("after a refused never: %v", m)
	}
	// A password session has no idle-lock setting.
	ptok := p.password("owner")
	if r := p.req("GET", "/api/settings/idle-lock", nil, pkReq{cookies: map[string]string{cookieSession: ptok}}); r.status != http.StatusNotFound {
		t.Fatalf("password session: %d", r.status)
	}
}

// G2-50b: lowering goes straight through; raising (or never) answers 409 and takes the passkey popup.
func TestG2IdleLock50b_RaiseTakesThePasskeyPopup(t *testing.T) {
	p, fi := newIdleEnv(t, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	jar := map[string]string{cookieSession: tok}
	put := func(body any) pkResp {
		return p.req("PUT", idleSettingPath, body, pkReq{cookies: jar, headers: p.proof(sid, key, "PUT", idleSettingPath)})
	}
	start := func(body any, addr string) pkResp {
		return p.req("POST", limitStartPath, body, pkReq{cookies: jar, addr: addr, headers: p.proof(sid, key, "POST", limitStartPath)})
	}
	result := func() pkResp {
		return p.req("GET", limitResultPath, nil, pkReq{cookies: jar, headers: p.proof(sid, key, "GET", limitResultPath)})
	}
	if r := put(map[string]any{"limit_ms": 10 * 60000}); r.status != 200 || len(fi.sets) != 1 {
		t.Fatalf("lower: %d %s", r.status, r.body)
	}
	if r := put(map[string]any{"limit_ms": 60 * 60000}); r.status != http.StatusConflict || !strings.Contains(string(r.body), "passkey") {
		t.Fatalf("raise through the node path: %d %s", r.status, r.body)
	}
	if r := result(); r.status != http.StatusNotFound {
		t.Fatalf("result with nothing open: %d", r.status)
	}
	if r := start(map[string]any{"limit_ms": 60 * 60000}, pkAddrOther); r.status != http.StatusForbidden {
		t.Fatalf("start from another device: %d", r.status)
	}
	if r := start(map[string]any{"limit_ms": 60 * 60000, "x": 1}, ""); r.status != http.StatusBadRequest {
		t.Fatalf("start with an unknown field: %d", r.status)
	}
	r := start(map[string]any{"limit_ms": 60 * 60000}, "")
	m := r.json(t)
	if r.status != 200 || m["signing_host"] != "signer.example" || m["request_id"] != "lim-0001" || m["nonce"] != "lim-nonce-0001" {
		t.Fatalf("start: %d %v", r.status, m)
	}
	if len(fi.limitOpens) != 1 || fi.limitOpens[0] != sid+"|"+pkNode+"|"+p.origin {
		t.Fatalf("opens: %v", fi.limitOpens)
	}
	if m := result().json(t); m["state"] != "pending" {
		t.Fatalf("pending: %v", m)
	}
	fi.imu.Lock()
	fi.limitState = "done"
	fi.imu.Unlock()
	if m := result().json(t); m["state"] != "done" {
		t.Fatalf("done: %v", m)
	}
	if fi.limitMs != 60*60000 {
		t.Fatalf("limit %d", fi.limitMs)
	}
	if r := result(); r.status != http.StatusNotFound {
		t.Fatal("a finished change answered twice")
	}
	// A locked window cannot start or read a limit change.
	fi.lock(sid)
	if r := start(map[string]any{"limit_ms": 120 * 60000}, ""); !lockedBody(t, r) {
		t.Fatalf("start while locked: %d", r.status)
	}
	if r := result(); !lockedBody(t, r) {
		t.Fatalf("result while locked: %d", r.status)
	}
}

// (c) The lock-screen paths are exactly the exempt ones; every other registered route, the proof nonce and the
// websocket included, gets 423 and nothing else for a locked session.
func TestG2IdleLock50b_LockedSessionGetsOnlyTheLockScreenPaths(t *testing.T) {
	want := map[string]bool{"POST " + unlockStartPath: true, "GET " + unlockResultPath: true, "HEAD " + unlockResultPath: true,
		"POST /api/auth/logout": true, "POST /api/auth/passkey/reload": true}
	if len(idleExempt) != len(want) {
		t.Fatalf("idleExempt changed: %v", idleExempt)
	}
	for k := range want {
		if !idleExempt[k] {
			t.Fatalf("idleExempt changed: %v", idleExempt)
		}
	}
	p, fi := newIdleEnv(t, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	jar := map[string]string{cookieSession: tok}
	fi.lock(sid)
	// The proof nonce, explicitly: a locked session gets no nonce to prove anything with.
	if r := p.req("GET", "/api/auth/pop-nonce", nil, pkReq{cookies: jar}); !lockedBody(t, r) || strings.Contains(string(r.body), "nonce") {
		t.Fatalf("pop nonce while locked: %d %s", r.status, r.body)
	}
	var routes []string
	if err := walkRoutes(p.srv.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes = append(routes, method+" "+route)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(routes) < 20 {
		t.Fatalf("only %d routes", len(routes))
	}
	// Sign-out ends the session: walk it last.
	sort.SliceStable(routes, func(i, j int) bool { return routes[j] == "POST /api/auth/logout" && routes[i] != routes[j] })
	param := regexp.MustCompile(`\{[^}]*\}`)
	exemptSeen := map[string]bool{}
	for _, rt := range routes {
		method, route, _ := strings.Cut(rt, " ")
		path := param.ReplaceAllString(route, "x")
		if !(isAPIPath(path) || path == "/ws") {
			continue
		}
		var body any
		if method != "GET" && method != "HEAD" {
			body = map[string]string{}
		}
		h := p.proof(sid, key, method, path)
		if path == "/ws" {
			h["Origin"] = p.origin
		}
		r := p.req(method, path, body, pkReq{cookies: jar, headers: h})
		switch {
		case idleExempt[method+" "+route]:
			exemptSeen[method+" "+route] = true
			if r.status == http.StatusLocked {
				t.Errorf("%s: an exempt lock-screen path was locked", rt)
			}
			// GET routes answer HEAD through the GetHead middleware.
			if method == "GET" && idleExempt["HEAD "+route] {
				exemptSeen["HEAD "+route] = true
				if rh := p.req("HEAD", path, nil, pkReq{cookies: jar}); rh.status == http.StatusLocked {
					t.Errorf("HEAD %s: an exempt lock-screen path was locked", route)
				}
			}
		case method == "GET" && route == "/api/auth/session":
			m := r.json(t)
			if m["locked"] != true || m["signed_in"] != true || len(m) != 2 {
				t.Errorf("probe: %v", m)
			}
		case method == "HEAD":
			if r.status != http.StatusLocked {
				t.Errorf("%s: %d", rt, r.status)
			}
		default:
			if !lockedBody(t, r) {
				t.Errorf("%s: %d %s", rt, r.status, r.body)
			}
		}
	}
	for k := range idleExempt {
		if !exemptSeen[k] {
			t.Errorf("exempt route %q not registered", k)
		}
	}
	if p.row(sid) != nil {
		t.Fatal("sign-out did not work from the locked window")
	}
}

func TestG2IdleLock_WebsocketStopsContent(t *testing.T) {
	p, fi := newIdleEnv(t, func(o *Options) { o.SessionCheck = time.Millisecond })
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	c := p.dialWS(tok)
	wsConnect(t, c, key)
	// A proved state-changing frame is user input; a read-only one is not.
	before := fi.activities()
	n := wsNonce(t, c)
	wsSend(t, c, map[string]any{"t": "typing", "pop": map[string]string{"nonce": n, "sig": wsFrameSig(key, n, "typing")}})
	wsNonce(t, c)
	if got := fi.activities(); got != before+1 {
		t.Fatalf("frame activity: %d -> %d", before, got)
	}
	fi.lock(sid)
	sawLocked := false
	for {
		m, err := wsRead(t, c)
		if err != nil {
			if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
				t.Fatalf("closed with %v", err)
			}
			break
		}
		if m["t"] == "locked" {
			sawLocked = true
		} else if sawLocked {
			t.Fatalf("content after the locked frame: %v", m)
		}
	}
	if !sawLocked {
		t.Fatal("no locked frame")
	}
	// A new socket for a locked window is refused before it opens.
	h := http.Header{}
	h.Set("Origin", p.origin)
	h.Set("Cookie", cookieSession+"="+tok)
	h.Set("X-Forwarded-For", pkAddr)
	_, res, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(p.ts.URL, "http")+"/ws", &websocket.DialOptions{HTTPHeader: h})
	if err == nil || res == nil || res.StatusCode != http.StatusLocked {
		t.Fatalf("dial while locked: %v %v", err, res)
	}
}

func TestG2IdleLock_FrameWhileLockedGetsTheLockedFrame(t *testing.T) {
	p, fi := newIdleEnv(t, nil)
	key := pkKey(1)
	tok, sid := p.signIn("u-owner", key, false)
	c := p.dialWS(tok)
	wsConnect(t, c, key)
	fi.lock(sid)
	wsSend(t, c, map[string]string{"t": "pop_nonce"})
	m, err := wsRead(t, c)
	if err != nil || m["t"] != "locked" {
		t.Fatalf("first answer while locked: %v %v", m, err)
	}
	wsClosedWith(t, c, websocket.StatusPolicyViolation)
}

func TestG2IdleLock_NewFilesHaveNoTimersGoroutinesOrForbiddenNames(t *testing.T) {
	forbidden := []string{"not_" + "before", "not" + "before", "unlock_" + "at", "unlock" + "at", "cool" + "ing", "cool" + "off", "delay_" + "until"}
	for _, name := range []string{"idlelock.go", "idlenode.go"} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"time.Sleep", "time.After", "time.NewTimer", "time.NewTicker", "time.Tick", "time.Now", "go func"} {
			if strings.Contains(string(src), bad) {
				t.Errorf("%s uses %s", name, bad)
			}
		}
		lower := strings.ToLower(string(src))
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
	}
}
