package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"skeinworks/shim/internal/modelname"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fsperm"
	"skeinworks/shim/internal/server"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// guiBridgePrincipalKey is a process-private context key carrying the
// authenticated, fold-verified human principal from the in-process GUI
// listener to p.api.ServeHTTP. External callers (Unix socket or HTTP headers)
// can never set this key.
type guiBridgePrincipalKey struct{}

func withGUIBridgePrincipal(ctx context.Context, principal string) context.Context {
	return context.WithValue(ctx, guiBridgePrincipalKey{}, principal)
}

// guiBridgeUserKey carries the signed-in GUI account id (the web UI's user
// record, which holds roles and the minor flag) for permission checks.
type guiBridgeUserKey struct{}

func withGUIBridgeUser(ctx context.Context, user string) context.Context {
	return context.WithValue(ctx, guiBridgeUserKey{}, user)
}

func guiBridgeUser(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	u, ok := r.Context().Value(guiBridgeUserKey{}).(string)
	return u, ok && u != ""
}

func guiBridgePrincipal(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	p, ok := r.Context().Value(guiBridgePrincipalKey{}).(string)
	return p, ok && p != ""
}

// guiLoopbackOnly refuses 0.0.0.0, ::, empty hosts, and any non-loopback
// address. Port 0 is allowed so tests and ephemeral setups can bind a free
// loopback port.
func guiLoopbackOnly(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("bad -gui-listen %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("-gui-listen %q needs a port", addr)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to listen on %q: loopback addresses only (127.0.0.1, ::1, localhost)", host)
	}
	return nil
}

// guiDefaults derives allowed Host headers and Origins for a bound loopback
// address.
func guiDefaults(addr string) (hosts, origins []string) {
	host, port, _ := net.SplitHostPort(addr)
	names := []string{host}
	if ip := net.ParseIP(host); (ip != nil && ip.To4() != nil) || host == "localhost" {
		names = []string{"127.0.0.1", "localhost"}
	} else if ip != nil {
		names = []string{"[" + host + "]"}
	}
	for _, n := range names {
		hosts = append(hosts, n+":"+port)
		origins = append(origins, "http://"+n+":"+port)
	}
	return hosts, origins
}

// guiOwnedByOther reports whether path is known to be owned by another user.
func guiOwnedByOther(path string) bool {
	ok, err := fsperm.OwnerIsCurrentUser(path)
	return err == nil && !ok
}

// checkGUINodeSocket verifies the node Unix socket and its directory before
// connecting, matching cmd/skein-shim's socket guard.
func checkGUINodeSocket(socket string, uid int) error {
	dir := filepath.Dir(socket)
	fi, err := os.Lstat(dir)
	switch {
	case err != nil:
		return fmt.Errorf("node socket directory %s cannot be inspected: %w", dir, err)
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("node socket directory %s is a symlink", dir)
	case !fi.IsDir():
		return fmt.Errorf("node socket directory %s is not a directory", dir)
	}
	if !fsperm.ModeIsOneOf(dir, fi, 0o700, 0o750) {
		perm := fi.Mode().Perm()
		return fmt.Errorf("node socket directory %s mode is %04o, want 0700 or 0750", dir, perm)
	}
	if guiOwnedByOther(dir) {
		return fmt.Errorf("node socket directory %s is owned by uid other than %d", dir, uid)
	}
	sfi, err := os.Lstat(socket)
	switch {
	case err != nil && errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("node socket %s cannot be inspected: %w", socket, err)
	case sfi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("node socket %s is a symlink", socket)
	case sfi.Mode()&os.ModeSocket == 0:
		return fmt.Errorf("node socket %s is not a socket", socket)
	}
	if guiOwnedByOther(socket) {
		return fmt.Errorf("node socket %s is owned by uid other than %d", socket, uid)
	}
	return nil
}

func guiConnectCheck(socket string) func() error {
	return func() error { return checkGUINodeSocket(socket, os.Getuid()) }
}

// guiBridgeBlockedPrefixes are internal/session-plumbing node endpoints that
// must only be reached through the GUI server's dedicated auth/lock/signing
// handlers, never through the generic /api/node/v1/* bridge.
var guiBridgeBlockedPrefixes = []string{
	"/v1/signin/",
	"/v1/session/",
	"/v1/lock/",
	"/v1/recover/",
	"/v1/sign/",
}

func isGUIBridgeBlocked(nodePath string) bool {
	for _, p := range guiBridgeBlockedPrefixes {
		if strings.HasPrefix(nodePath, p) || nodePath+"/" == p {
			return true
		}
	}
	return false
}

func writeGUIBridgeErr(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

// guiNodeBridge handles browser-authenticated /api/node/v1/* requests by
// validating the principal against the node's live session/fold state and
// dispatching in-process to p.api.ServeHTTP. Cryptographic signatures on
// entries, grants, directions, and policy switches are never forged here.
func (p *nodeProc) guiNodeBridge(w http.ResponseWriter, r *http.Request, principal, sessionID, nodePath string) {
	if isGUIBridgeBlocked(nodePath) {
		writeGUIBridgeErr(w, http.StatusNotFound, "not_found")
		return
	}
	resolved := ""
	if sessionID != "" && p.signIns != nil {
		if np, ok := p.signIns.SessionPrincipal(sessionID); ok && np != "" {
			resolved = np
		}
	}
	// A passkey sign-in can bind the node session to the local web UI's own
	// account id (for example "u-rt"). That id is a known human principal but
	// holds no rank, so the first-run owner was refused as not_admin on owner
	// settings such as the Engines screen. When the session principal is that
	// same GUI owner account and it has no rank of its own, act as the node's
	// owner principal, as the password path already does.
	if resolved != "" && resolved == principal {
		if st := p.committer.State(); st != nil {
			// Enrolling an approving passkey can record the GUI owner account
			// (for example "u-rt") as an admin. Admin is below co-owner, so
			// owner-only actions such as starting a benchmark were refused as
			// not_admin. The local server owner acts as the node's owner.
			if r := rankOf(st, resolved); r == "" || !fold.RankAtLeast(r, fold.RankCoOwner) {
				if owner := p.localGUIOwnerNodePrincipal(principal, st); owner != "" {
					resolved = owner
				}
			}
		}
	}
	if resolved == "" {
		st := p.committer.State()
		if st == nil {
			writeGUIBridgeErr(w, http.StatusServiceUnavailable, "no_state")
			return
		}
		pr := st.Principals[principal]
		if pr != nil && (pr.AccountType == "" || pr.AccountType == fold.AccountHuman) {
			resolved = principal
			if r := rankOf(st, principal); r == "" || !fold.RankAtLeast(r, fold.RankCoOwner) {
				if owner := p.localGUIOwnerNodePrincipal(principal, st); owner != "" {
					resolved = owner
				}
			}
		} else if owner := p.localGUIOwnerNodePrincipal(principal, st); owner != "" {
			// The local web UI's first-run owner account gets a random GUI id
			// (for example "u-rv"), which never equals the node's owner principal
			// id ("owner"). On this single-machine loopback listener, the GUI
			// server owner acts as the node's owner principal.
			resolved = owner
		} else if isLocalVoiceSpeakback(r.Method, nodePath) || (nodePath == "/v1/dock/badges" && (r.Method == http.MethodGet || r.Method == http.MethodHead)) {
			if owner := p.localGUIHumanVoicePrincipal(principal, st); owner != "" {
				resolved = owner
			} else {
				writeGUIBridgeErr(w, http.StatusForbidden, "unknown_principal")
				return
			}
		} else {
			writeGUIBridgeErr(w, http.StatusForbidden, "unknown_principal")
			return
		}
	}

	nr := r.Clone(withGUIBridgeUser(withGUIBridgePrincipal(r.Context(), resolved), principal))
	nr.URL.Path = nodePath
	nr.URL.RawPath = ""
	// Strip client-supplied PoP/session headers so a browser cannot smuggle
	// another session's credentials into the node handler.
	nr.Header.Del("X-Skein-Session")
	nr.Header.Del("X-Skein-Pop-Nonce")
	nr.Header.Del("X-Skein-Pop-Sig")

	p.api.ServeHTTP(w, nr)
}

// localGUIOwnerNodePrincipal returns the node's owner principal id when the
// signed-in GUI account is this local GUI's server owner and the node has
// exactly one active human owner principal. Otherwise it returns "".
func (p *nodeProc) localGUIOwnerNodePrincipal(guiUser string, st *fold.State) string {
	if guiUser == "" || p.gui == nil || p.gui.store == nil || st == nil {
		return ""
	}
	serverOwner := ""
	_ = p.gui.store.View(func(db *store.DB) error {
		serverOwner = db.ServerOwner()
		return nil
	})
	if serverOwner == "" || serverOwner != guiUser {
		return ""
	}
	found := ""
	for id, pr := range st.Principals {
		if pr == nil || pr.Rank != fold.RankOwner {
			continue
		}
		if pr.AccountType != "" && pr.AccountType != fold.AccountHuman {
			continue
		}
		if found != "" {
			return ""
		}
		found = id
	}
	return found
}

func isLocalVoiceSpeakback(method, nodePath string) bool {
	switch {
	case nodePath == "/v1/voice/speak" && method == http.MethodPost:
		return true
	case nodePath == "/v1/voice/transcribe" && method == http.MethodPost:
		// Chat microphone: recorded speech is turned into text by the household's local speech-to-text.
		return true
	case nodePath == "/v1/voice/config" && (method == http.MethodGet || method == http.MethodHead):
		return true
	case strings.HasPrefix(nodePath, "/v1/audio/") && (method == http.MethodGet || method == http.MethodHead):
		return true
	}
	return false
}

// localGUIHumanVoicePrincipal lets any signed-in human household account (adults and minors)
// use the household's local speakback voice server without granting admin node access.
func (p *nodeProc) localGUIHumanVoicePrincipal(guiUser string, st *fold.State) string {
	if guiUser == "" || p.gui == nil || p.gui.store == nil || st == nil {
		return ""
	}
	isHuman := false
	_ = p.gui.store.View(func(db *store.DB) error {
		if u := db.User(guiUser); u != nil && u.AccountType == model.Human {
			isHuman = true
		}
		return nil
	})
	if !isHuman {
		return ""
	}
	found := ""
	for id, pr := range st.Principals {
		if pr == nil || pr.Rank != fold.RankOwner {
			continue
		}
		if pr.AccountType != "" && pr.AccountType != fold.AccountHuman {
			continue
		}
		if found != "" {
			return ""
		}
		found = id
	}
	return found
}

// guiWiring holds the in-process web UI server, listener, and local GUI SQLite
// store when skein-node serve runs with -gui-listen.
type guiWiring struct {
	store  store.Store
	closer io.Closer
	srv    *server.Server
	hs     *http.Server
	ln     net.Listener
	addr   string

	closeOnce sync.Once
	done      chan struct{}
}

func (g *guiWiring) Addr() string {
	if g == nil {
		return ""
	}
	return g.addr
}

func (g *guiWiring) Close() {
	if g == nil {
		return
	}
	g.closeOnce.Do(func() {
		if g.srv != nil {
			g.srv.Close()
		}
		server.StopManagedImageServer()
		if g.hs != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = g.hs.Shutdown(ctx)
			cancel()
		}
		if g.ln != nil {
			_ = g.ln.Close()
		}
		if g.done != nil {
			<-g.done
		}
		if g.closer != nil {
			_ = g.closer.Close()
		}
	})
}

// startGUI opens the local GUI SQLite store, wires all live node sources
// against this node's own Unix socket plus the in-process /api/node/v1/*
// bridge, and starts serving the loopback HTTP listener.
func (p *nodeProc) startGUI(o serveOpts) error {
	if o.guiListen == "" {
		return nil
	}
	if err := guiLoopbackOnly(o.guiListen); err != nil {
		return err
	}
	if o.dist != "" {
		st, err := os.Stat(filepath.Join(o.dist, "index.html"))
		if err != nil || st.IsDir() {
			return fmt.Errorf("no index.html in -dist %q: build the frontend first", o.dist)
		}
	}
	dbPath := o.guiDB
	if dbPath == "" {
		dbPath = filepath.Join(o.state, "gui", "app.db")
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return fmt.Errorf("gui db directory: %w", err)
	}
	st, err := store.OpenSQLite(dbPath, time.Now)
	if err != nil {
		return fmt.Errorf("open gui db %s: %w", dbPath, err)
	}

	ln, err := net.Listen("tcp", o.guiListen)
	if err != nil {
		_ = st.Close()
		return fmt.Errorf("gui listen %s: %w", o.guiListen, err)
	}
	bound := ln.Addr().String()
	hosts, origins := guiDefaults(bound)
	if p.localOrigins != nil {
		p.localOrigins.Allow(origins...)
	}

	check := guiConnectCheck(o.socket)
	if err := check(); err != nil {
		_ = ln.Close()
		_ = st.Close()
		return err
	}

	pcClient := server.NewClient(o.socket)
	pcClient.SetConnectCheck(check)

	llmAdapter := workers.NewLLM(func() workers.EngineEndpoint {
		if p.models == nil {
			return workers.EngineEndpoint{}
		}
		id, ep, ok := p.models.resolveEngine("")
		if !ok {
			return workers.EngineEndpoint{}
		}
		return workers.EngineEndpoint{ID: id, Endpoint: ep, Prefix: p.models.enginePrefix(id), APIKey: p.models.engineAPIKey(id), Paid: p.models.enginePaid(id)}
	})
	llmAdapter.SetPinnedResolver(func(model string) (workers.EngineEndpoint, bool) {
		if p.models == nil || !strings.HasPrefix(model, "local-") {
			return workers.EngineEndpoint{}, false
		}
		profile, ok := p.models.flow().servers().get(model)
		if !ok {
			return workers.EngineEndpoint{}, false
		}
		return workers.EngineEndpoint{ID: profile.ID, Endpoint: profile.endpoint(), Prefix: "/v1"}, true
	})
	llmAdapter.SetSwarmContext(func(ctx context.Context) string {
		var parts []string
		if p.swarm != nil {
			if txt := p.swarm.SwarmSummaryText(ctx); txt != "" {
				parts = append(parts, txt)
			}
		}
		var botNames []string
		_ = st.View(func(db *store.DB) error {
			for _, u := range db.AllUsers() {
				if u != nil && u.Agent != nil && strings.TrimSpace(u.DisplayName) != "" {
					botNames = append(botNames, u.DisplayName)
				}
			}
			return nil
		})
		if len(botNames) > 0 {
			parts = append(parts, "Bots in this workspace: "+strings.Join(botNames, ", "))
		}
		return strings.Join(parts, "\n")
	})
	if p.models != nil {
		llmAdapter.SetModelUseObserver(p.models.observeModelUse)
	}
	if p.lanPeer != nil {
		llmAdapter.SetPeerChatFallback(p.lanPeer.ForwardChatToBestPeer)
		llmAdapter.SetPeerBudgetResolver(p.lanPeer.BestPeerContextBudget)
	}
	// Bots answer through the agent software they are set to; "direct" bots go to the local model as before.
	botRouter := workers.NewRouter(llmAdapter)
	botRouter.Add(workers.AgentHermes, workers.NewHermesHTTP(filepath.Join(o.state, "gui", "agent-links.json")))
	botRouter.Add(workers.AgentOpenCode, workers.NewOpenCodeExec(filepath.Join(o.state, "gui", "agents", "opencode"), "", llmAdapter))
	botRouter.Add(workers.AgentOpenClaw, workers.OpenClawStub{})
	opts := server.Options{
		Store:                st,
		Adapter:              botRouter,
		DistDir:              o.dist,
		AllowedHosts:         hosts,
		AllowedOrigins:       origins,
		AgentReplies:         true,
		AllowDirectBootstrap: true,
		LocalOnly:            localOnlyActive,
		BotProfilesPath:      filepath.Join(o.state, "gui", "bot-profiles.json"),
		Devices:              st,
		Passkey:              pcClient,
		SwarmHintSocket:      o.swarmHintSocket,
	}
	srv := server.New(opts)
	wireIntake(p, srv, o.state)
	server.RegisterSwarmHintServer(srv)
	server.SetBackupKeyStatePath(filepath.Join(o.state, "gui", "backupkey-status.json"))
	server.SetAttachmentDir(filepath.Join(o.state, "gui", "attachments"))
	server.SetRoutingPrefsPath(filepath.Join(o.state, "gui", "routing-prefs.json"))
	server.SetImageGenDir(filepath.Join(o.state, "gui", "imagegen"))
	server.SetEngineSpend(func() server.EngineSpend {
		if p.models == nil {
			return server.EngineSpend{}
		}
		id, _, ok := p.models.resolveEngine("")
		if !ok {
			return server.EngineSpend{PaidList: p.models.paidEngineList}
		}
		return server.EngineSpend{Paid: p.models.enginePaid(id), EngineID: id, PaidList: p.models.paidEngineList}
	})
	server.SetNodeSheetInfo(func() server.NodeSheetInfo {
		if p.committer == nil {
			return server.NodeSheetInfo{}
		}
		st := p.committer.State()
		if st == nil {
			return server.NodeSheetInfo{}
		}
		node := ""
		if len(p.nodeKey) == ed25519.PrivateKeySize {
			node = hex.EncodeToString(p.nodeKey.Public().(ed25519.PublicKey))
		}
		return server.NodeSheetInfo{Household: st.Household, Generation: st.Sheet.Generation, SignPub: st.Sheet.SignPub, OK: true,
			CanEnrollInitial: node != "" && st.InitialSheetEnrollmentAllowed(node)}
	})
	server.SetNodeInitialSheetEnrollment(p.enrollInitialSheet)
	server.SetPasskeyRP(func(r *http.Request) server.PasskeyRP {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if host == "127.0.0.1" || host == "::1" {
			host = "localhost"
		}
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		return server.PasskeyRP{RPID: host, Origins: []string{scheme + "://" + r.Host}}
	})

	tc, err := server.NewTurnClient(o.socket)
	if err != nil {
		srv.Close()
		_ = ln.Close()
		_ = st.Close()
		return err
	}
	tc.SetConnectCheck(check)

	pc, err := server.NewPendingClient(o.socket)
	if err != nil {
		srv.Close()
		_ = ln.Close()
		_ = st.Close()
		return err
	}
	pc.SetConnectCheck(check)

	ac, err := server.NewApprovalClient(o.socket)
	if err != nil {
		srv.Close()
		_ = ln.Close()
		_ = st.Close()
		return err
	}
	ac.SetConnectCheck(check)

	sc, err := server.NewSetBClient(o.socket)
	if err != nil {
		srv.Close()
		_ = ln.Close()
		_ = st.Close()
		return err
	}
	sc.SetConnectCheck(check)

	server.AttachTurnProxy(srv, tc)
	server.AttachPendingList(srv, pc)
	server.SetNodeApprovalStatus(func(userID string) server.NodeApprovalStatus {
		canApprove, canEnroll := p.localOwnerApprovalStatus(guiDBPath(o), userID)
		return server.NodeApprovalStatus{CanApprove: canApprove, CanEnroll: canEnroll}
	})
	server.AttachApprovalRelay(srv, ac)
	server.AttachToolGrantRelay(srv, ac)
	srv.SetChatApprovalNode(ac)
	server.AttachLocalEnrollRelay(srv, ac)
	server.SetBSource(srv, sc, nil)
	server.AttachNodeBridge(srv, p.guiNodeBridge)
	wireModelLines(p, srv, llmAdapter)
	server.SetAgentNodeCall(p.callNodeAsUser)
	server.SetAgentNodeSessionCall(p.callNodeSessionAsUser)

	hubStore := newModelHubStore(o.state)
	var guiHandler http.Handler = wrapModelSearchHandler(hubStore, srv)
	if localOnlyActive && p.signing != nil {
		guiHandler = localOnlySigningMount(p.signing, guiHandler, p.signingHost)
	}
	dr := newDesktopRoutes(p, o.state, modelname.Wrap(guiHandler))
	p.desktop = dr
	hs := &http.Server{
		Handler:           dr,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = hs.Serve(ln)
	}()

	p.gui = &guiWiring{
		store:  st,
		closer: st,
		srv:    srv,
		hs:     hs,
		ln:     ln,
		addr:   bound,
		done:   done,
	}
	return nil
}
