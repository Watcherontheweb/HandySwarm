// Package server is the SkeinWorks Go API shim: the REST routes and WebSocket gateway the M6 frontend expects
// (README "Go shim contract"), with cookie sessions, CSRF/Origin/Host checks, server-side guardrails, an audit log
// and static serving of frontend/dist with the full security headers.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime/debug"
	"skeinworks/shim/pkg/bugreport"

	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/hub"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/perms"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// Options configures a Server.
type Options struct {
	Store                store.Store
	DistDir              string          // built frontend; "" serves no static files
	AllowedOrigins       []string        // e.g. http://127.0.0.1:8787
	AllowedHosts         []string        // e.g. 127.0.0.1:8787
	SecureCookie         bool            // set when served over TLS
	DevLogin             bool            // enable /api/auth/dev-login. Only compiled into binaries built with -tags devlogin.
	LocalOnly            bool            // node is running locally and is not linked to a tailnet
	AllowDirectBootstrap bool            // allow local first-run owner creation without a terminal setup code
	BotProfilesPath      string          // optional JSON file for per-bot personality, soul file, and archive flags
	Argon                *auth.Params    // password hashing cost; nil = auth.Default
	AgentReplies         bool            // agents answer DMs and @mentions (through the guardrails and the worker adapter)
	Adapter              workers.Adapter // runs agent jobs; nil = workers.NewLocal(AgentDelay)
	HSTS                 bool            // send Strict-Transport-Security on HTTPS responses
	Demo                 bool            // play the scripted cross-talk once, on the first gateway connection
	AgentDelay           float64         // multiplier for local-runner and demo timings (1 = human-watchable; tests use ~0.01)
	SessionTTL           time.Duration
	SessionCheck         time.Duration   // how often an open socket re-checks its session (host commands revoke sessions out of band); default 15s
	AccountDelayBase     time.Duration   // first per-account delay after a failed login (0 = 250ms); doubles per failure
	AccountDelayMax      time.Duration   // cap of the per-account delay (0 = 4s)
	Whois                Whois           // tailnet daemon whois API; required by PeerIdentity (the Unix-socket listener)
	Devices              DeviceDirectory // the device mirror PeerIdentity resolves a tailnet id through; nil refuses every caller
	Now                  func() time.Time
	// Passkey is the node half of passkey sign-in (G2-44). Nil: the passkey routes answer 404 and no session has to
	// prove possession (password sessions only).
	Passkey PasskeyNode
	// PasskeyPendingMax ends a pending passkey sign-in (and its cookie); 0 = 10 minutes, negative = no limit. It only
	// ends a sign-in, it never grants anything.
	PasskeyPendingMax time.Duration
	Logf              func(format string, args ...any)
	// SwarmHintSocket is the Kids' companion's read-only swarm hint Unix socket (-swarm-hint-socket). Empty = off.
	SwarmHintSocket string
}

// Server implements http.Handler.
type Server struct {
	opt    Options
	argon  auth.Params
	hub    *hub.Hub
	limits struct {
		login, enroll, bootstrap, redeemAll *auth.Limiter
		account                             *auth.AccountDelay
	}
	gate   *auth.Gate // caps concurrent argon2id verifications
	router *Mux
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	demo   sync.Once
	pubMu  sync.Mutex // orders commit+publish and READY+register (see update)

	adapter   workers.Adapter
	jobsMu    sync.Mutex
	live      map[string]bool // jobs with a runJob goroutine
	cancelReq map[string]bool

	signins         *signinTable  // pending passkey sign-ins, memory only
	starts          *startLimiter // passkey sign-in starts per device (passkeylimit.go)
	botProfiles     *botProfileStore
	scheduledRunner ScheduledTurnRunner

	trustOnce  sync.Once
	trustState *trustState

	chatToolsOnce sync.Once
	intakeOnce    sync.Once
	intakeRun     *intakeRuntime
	chatToolsRT   *chatToolsRuntime

	agentActionsOnce sync.Once
	agentActionsRT   *agentActionsRuntime

	chatProposalMu   sync.Mutex
	chatProposalHook func(conversationID, proposalID, status string)
	chatApprovalNode ToolGrantNode

	toolSupportMu  sync.Mutex
	toolSupport    string
	toolSupportFor string
	toolSupportAt  time.Time

	pollMu sync.Mutex
	polls  map[string]*pollSub // HTTP long-poll gateway subscriptions (gateway_poll.go)

	attachMu sync.Mutex
	claimed  map[string]bool // uploads a message is sending with right now (see claimAttachments)
}

func New(opt Options) *Server {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.SessionTTL == 0 {
		opt.SessionTTL = 12 * time.Hour
	}
	if opt.SessionCheck == 0 {
		opt.SessionCheck = 15 * time.Second
	}
	if opt.AgentDelay == 0 {
		opt.AgentDelay = 1
	}
	if opt.Logf == nil {
		opt.Logf = bugreport.DefaultServerLog
	}
	outputLog := opt.Logf
	opt.Logf = func(format string, args ...any) {
		recordDiagnostic(format, args...)
		bugreport.Observe("server", fmt.Sprintf(format, args...))
		outputLog(format, args...)
	}
	if opt.Store == nil {
		opt.Store = store.NewMemory(opt.Now)
	}
	if opt.DevLogin && !devLoginCompiled {
		panic("dev login is not compiled into this binary (build with -tags devlogin)")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{opt: opt, argon: auth.Default, hub: hub.New(), ctx: ctx, cancel: cancel}
	if opt.Argon != nil {
		s.argon = *opt.Argon
	}
	s.limits.login = auth.NewLimiter(20, time.Minute, opt.Now)                                  // login attempts per tailnet node (and account)
	s.limits.enroll = auth.NewLimiter(10, 10*time.Minute, opt.Now)                              // invite redemptions per tailnet node (and account)
	s.limits.bootstrap = auth.NewLimiter(10, 10*time.Minute, opt.Now)                           // setup / recovery code attempts per tailnet node
	s.limits.redeemAll = auth.NewLimiter(30, time.Hour, opt.Now)                                // setup / recovery code attempts, all clients
	s.limits.account = auth.NewAccountDelay(opt.AccountDelayBase, opt.AccountDelayMax, opt.Now) // bounded per-account delay, never a hard block
	s.gate = auth.NewGate(4)
	s.adapter = opt.Adapter
	if s.adapter == nil {
		s.adapter = workers.NewLocal(opt.AgentDelay)
	}
	s.live, s.cancelReq = map[string]bool{}, map[string]bool{}
	s.signins = newSigninTable()
	s.starts = newStartLimiter(clockFunc(opt.Now), startBurst, startRefill, startMaxPeers)
	s.botProfiles = newBotProfileStore(opt.BotProfilesPath)
	s.routes()
	s.agentActions()
	s.startPruner()
	s.startDigestScheduler()
	s.startBotScheduler()
	s.SetSwarmHintSocket(opt.SwarmHintSocket)
	s.recoverJobs()
	return s
}

// startPruner removes expired sessions at start-up and every ten minutes.
func (s *Server) startPruner() {
	prune := func() {
		_ = s.opt.Store.Update(func(db *store.DB) error { db.PruneSessions(s.opt.Now()); return nil })
	}
	prune()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-t.C:
				prune()
			}
		}
	}()
}

// PruneSessions runs the pruner once (tests).
func (s *Server) PruneSessions() int {
	n := 0
	_ = s.opt.Store.Update(func(db *store.DB) error { n = db.PruneSessions(s.opt.Now()); return nil })
	return n
}

// Close stops stub agents and disconnects every socket.
func (s *Server) Close() {
	s.cancel()
	s.hub.CloseAll()
	s.wg.Wait()
}

// Hub exposes the gateway hub (tests).
func (s *Server) Hub() *hub.Hub { return s.hub }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if bugreport.RecordingEnabled() && !strings.HasPrefix(r.URL.Path, "/api/support/") {
		tr := &supportTraceWriter{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		defer func() {
			if v := recover(); v != nil {
				bugreport.Problem("crash", "panic serving %s %s: %v\n%s", r.Method, diagnosticPath(r), v, debug.Stack())
				panic(v)
			}
			bugreport.Debug("server", "%s %s -> %d (%s)", r.Method, diagnosticPath(r), tr.status, time.Since(start).Round(time.Millisecond))
		}()
		w = tr
	}
	securityHeaders(w.Header())
	if s.opt.LocalOnly {
		if _, ok := peerFrom(r); !ok && loopbackRequest(r) {
			r = withPeer(r, Peer{NodeID: "local-client"})
		}
	}
	if r.TLS != nil && s.opt.HSTS {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
	if !s.hostAllowed(r.Host) {
		writeErr(w, http.StatusMisdirectedRequest, "Unknown host")
		return
	}
	if r.URL.Path == "/health" {
		s.health(w, r)
		return
	}
	s.router.ServeHTTP(w, r)
}

// ---------------------------------------------------------------- errors and JSON

type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func fail(status int, msg string) error { return &httpError{status, msg} }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr uses {"error": "..."}: the shape frontend/src/lib/api.ts reads.
func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decode(r *http.Request, v any) error {
	if r.Body == nil {
		return nil
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10))
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return fail(http.StatusBadRequest, "Malformed JSON body")
	}
	return nil
}

// handler: an authenticated API endpoint. me is the signed-in user.
type handler func(r *http.Request, me string) (any, error)

func (s *Server) api(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if st, msg := s.checkRequest(r, false); st != 0 {
			writeErr(w, st, msg)
			return
		}
		me, sid, ok := s.sessionFrom(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "Sign in first")
			return
		}
		if st, msg := s.checkPoP(w, r, sid); st != 0 { // passkey sessions prove possession (passkeypop.go)
			writeErr(w, st, msg)
			return
		}
		s.noteActivity(r, sid) // a proved state-changing request is user input for the idle lock (idlelock.go)
		s.aaRememberSession(me, sid, r)
		out, err := h(r, me)
		if err != nil {
			if !strings.HasPrefix(r.URL.Path, "/api/support/") {
				bugreport.Observe("server", fmt.Sprintf("%s %s failed: %v", r.Method, diagnosticPath(r), err))
			}

			var he *httpError
			if errors.As(err, &he) {
				writeErr(w, he.status, he.msg)
				return
			}
			s.opt.Logf("internal error: %v", err)
			writeErr(w, http.StatusInternalServerError, "Internal error")
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// ---------------------------------------------------------------- transactions with events

// tx is one store update. Events are marshalled at emit time (a snapshot) and published only after the transaction
// commits; nothing is published if it rolls back. pubMu serialises commit+publish with READY+register, so every
// client sees events in commit order and READY is never older than the next event.
type tx struct {
	db  *store.DB
	me  string
	out []queued
}

type queued struct {
	frame []byte
	aud   map[string]bool
}

func (t *tx) emit(ev string, d any, aud map[string]bool) {
	b, err := json.Marshal(model.Event{T: ev, D: d})
	if err != nil {
		panic(err)
	}
	t.out = append(t.out, queued{b, aud})
}

func (s *Server) update(me string, f func(t *tx) error) error {
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	var out []queued
	err := s.opt.Store.Update(func(db *store.DB) error {
		t := &tx{db: db, me: me}
		ferr := f(t)
		out = t.out
		return ferr
	})
	if store.IsTxError(err) {
		return err // rolled back: nothing happened, so nothing is published
	}
	for _, q := range out {
		s.hub.Publish(q.frame, q.aud)
	}
	return err
}

func (s *Server) view(f func(db *store.DB) error) error { return s.opt.Store.View(f) }

// ---------------------------------------------------------------- audiences

func audGuild(db *store.DB, gid string, bit uint64) map[string]bool {
	w := db.World(gid)
	out := map[string]bool{}
	if w == nil {
		return out
	}
	for uid := range w.Members {
		if bit == 0 || perms.Has(guardrails.EffectivePerms(*w, uid).Effective, bit) {
			out[uid] = true
		}
	}
	return out
}

func audChannel(db *store.DB, c *model.Channel) map[string]bool {
	var out map[string]bool
	if c.Kind == "dm" {
		out = map[string]bool{}
		for _, u := range c.Recipients {
			out[u] = true
		}
	} else if c.GuildID == nil {
		return map[string]bool{}
	} else {
		out = audGuild(db, *c.GuildID, perms.ViewRooms)
	}
	// Chat-only people do not hear about rooms or bot chats they are not allowed to use.
	for uid := range out {
		if chatOnly(db, uid) && !channelAllowedForChatOnly(db, c, uid) {
			delete(out, uid)
		}
	}
	return out
}

// ---------------------------------------------------------------- audit + guard

func (t *tx) audit(gid, action, target, detail, outcome string) {
	e := &model.AuditEntry{ID: t.db.ID("au"), GuildID: gid, ActorID: t.me, Action: action, Target: target, Detail: detail, Outcome: outcome, CreatedAt: t.db.NowISO()}
	t.db.AddAudit(e)
	t.emit("AUDIT_ENTRY", *e, audGuild(t.db, gid, perms.ViewAuditLog))
}

// guard runs a guardrail verdict: a refusal is audited, then returned as 403 with the reason the UI shows.
func (t *tx) guard(gid, action, target string, v guardrails.Verdict) error {
	if v == nil {
		return nil
	}
	t.audit(gid, action, target, v.Error(), "blocked")
	return fail(http.StatusForbidden, v.Error())
}

// loopbackRequest reports a direct loopback caller with no proxy-forwarded address.
func loopbackRequest(r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("X-Forwarded-For")) != "" {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
