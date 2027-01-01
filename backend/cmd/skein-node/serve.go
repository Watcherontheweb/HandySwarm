package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"skeinworks/shim/internal/modelname"
	"slices"
	"syscall"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/convread"
	"skeinworks/shim/internal/node/embedded"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fsperm"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/projection"
	"skeinworks/shim/internal/node/recovery"
	"skeinworks/shim/internal/node/session"
	"skeinworks/shim/internal/node/signing"
	"skeinworks/shim/internal/node/wauthn"
)

// skein-node serve (G2-47): the long-running node process. One process holds one of each: the authority log, the
// committer (with the duplicate guard over the signature verifier), the passkey verifier whose per-credential sign
// counter every passkey assertion shares (entries, sign-ins, unlocks), the recovery token store and board (shared by
// the terminal adapter, the page ceremony and the signing routes), the sign-in and session registry and the idle locks.
// The node socket serves the API; the signing hostname is served on the embedded tailnet node only.

var (
	errNoGenesis  = errors.New("the state directory has no committed household: run skein-node init first")
	errNoIdentity = errors.New("the embedded tailnet node has not joined yet: run skein-node init first")
	errNotBuilt   = errors.New("the embedded tailnet node is not built into this binary")
)

// serveListenAddr is where the signing hostname listens on the tailnet node.
var serveListenAddr = ":443"

// serveStarted, when set (tests), is told the signing listener's address once everything is up.
var serveStarted func(signingAddr string)

type serveOpts struct {
	state           string
	socket          string
	signingHost     string
	hostname        string
	allowUIDs       []uint32
	gatewaySocket   string
	modelUser       string // the account the model server runs as; the gateway doctor expects it to own the socket directory
	nodeGroup       string // the group the node and the model server share; the doctor expects it on the socket
	poolTokens      int
	shareTable      string
	egressListen    string
	dockModelListen string
	dockMCPListen   string
	dockAgents      string
	enableAppStore  bool
	guiListen       string
	dist            string
	guiDB           string
	peerListen      string
	headless        bool
	swarmHintSocket string
}

// nodeProc is everything one serving node process holds.
type nodeProc struct {
	api          *api.Server
	signing      http.Handler
	committer    *api.LogCommitter
	commits      *revokingCommitter
	bridge       *session.Bridge
	signIns      *session.SignIns
	requests     *signing.Store // signing requests (G2-55), shared by the signing page and the socket API
	locks        *session.Locks
	adapter      *recovery.NodeAdapter
	tokens       *recovery.TokenStore
	board        *recovery.Board
	passkeys     *api.PasskeyVerifier
	log          *authlog.Log
	proj         *projection.DB
	turns        *turnWiring        // G4-09: the turn wiring, nil when the node serves no turns
	egress       *egressWiring      // optional loopback egress proxy
	dock         *dockWiring        // optional loopback agent docking listeners
	swarm        *swarmWiring       // adaptive swarm sizing, decomposition, tuning & watchdog routes
	voice        *voiceWiring       // local speech-in (STT) and talk-back (TTS) routes
	bench        *benchWiring       // local benchmarker routes, results and user benchmark policy
	training     *trainWiring       // local opt-in Training Suite policy, dataset, runs and LoRA adapter registry
	approvals    *approvalWiring    // Gate 12 approval engine: tiers, cards, batches, directions, judge/council, journal
	household    *householdWiring   // household onboarding, minor-guardian admission, convsync, nodelink & quorum freshness
	models       *modelWiring       // model sourcing, browser, verification, job sorter & sandboxed runner
	chat         *chatWiring        // live chat: /v1/setb/*, /v1/conv/*, /v1/peer-recover/*
	gui          *guiWiring         // optional opt-in web GUI (-gui-listen)
	desktop      *desktopRoutes     // desktop shell preferences and quit-approval store
	peerLn       net.Listener       // optional opt-in peer sync listener (-peer-listen)
	peerSrv      *http.Server       // serves household.PeerHandler() + LAN peer sync when -peer-listen is set
	lanPeer      *lanPeerManager    // native LAN discovery, mutual Ed25519 pairing & peer sync
	remoteJobs   *remoteJobWiring   // cross-machine authenticated job placement, execution & per-peer permissions
	remoteModels *remoteModelWiring // cross-machine authenticated model control (start/stop/swap) & task-driven swap
	scheduler    *nodeScheduler     // background idle/window bench & watchdog scheduler
	nodeKey      ed25519.PrivateKey // G5-30: countersigns the client record on a tool grant
	signingHost  string             // the configured signing hostname, answered with the tool proposals (D130)
	localOrigins *localOriginGuard  // exact live loopback origins allowed for local-only WebAuthn assertions
	guiDBPath    string
}

func (p *nodeProc) Close() {
	if p.scheduler != nil {
		p.scheduler.Close()
	}
	if p.peerSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = p.peerSrv.Shutdown(ctx)
		cancel()
	}
	if p.lanPeer != nil {
		p.lanPeer.Close()
	}
	if p.peerLn != nil {
		_ = p.peerLn.Close()
	}
	nodeProposals.DetachFile()
	nodeGrantUse.DetachFile()
	if p.gui != nil {
		p.gui.Close()
	}
	if p.models != nil {
		p.models.Close()
	}
	if p.household != nil {
		p.household.Close()
	}
	if p.approvals != nil {
		p.approvals.Close()
	}
	if p.bench != nil {
		p.bench.Close()
	}
	if p.swarm != nil {
		p.swarm.Close()
	}
	if p.dock != nil {
		p.dock.Close()
	}
	if p.egress != nil {
		p.egress.Close()
	}
	if p.api != nil {
		_ = p.api.Close()
	}
	if p.proj != nil {
		_ = p.proj.Close()
	}
}

// ed25519PoP is the signing store's proof-of-possession check: an Ed25519 signature by the session key.
type ed25519PoP struct{}

func (ed25519PoP) Verify(sessionPub, requestBytes, sig []byte) error {
	if len(sessionPub) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(sessionPub), requestBytes, sig) {
		return errors.New("skein-node: proof of possession refused")
	}
	return nil
}

// buildNode assembles the node from its state directory. whois resolves signing-host callers.
func buildNode(ctx context.Context, o serveOpts, clock func() int64, rnd io.Reader, whois peer.Whois) (*nodeProc, error) {
	ks, err := keystore.Open(o.state)
	if err != nil {
		return nil, err
	}
	nodeKey, err := ks.LoadNodeKey()
	if err != nil {
		return nil, errNoGenesis
	}
	log, err := authlog.OpenWithClock(o.state, clock)
	if err != nil {
		return nil, err
	}
	all, err := log.All()
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, errNoGenesis
	}
	cps, err := log.Checkpoints()
	if err != nil {
		return nil, err
	}
	heads := make([][]string, 0, len(cps))
	for _, c := range cps {
		heads = append(heads, c.Heads)
	}
	res, err := fold.Resolve(all, heads)
	if err != nil {
		return nil, err
	}
	p := &nodeProc{log: log, nodeKey: nodeKey, signingHost: o.signingHost, guiDBPath: guiDBPath(o)}
	// G5-30: this node countersigns client records (plan 3.4); the committer
	// verifies them against the registered serving-node key.
	{
		npub := nodeKey.Public().(ed25519.PublicKey)
		fold.RegisterNodeKey(keystore.NodeID(npub), npub)
	}
	ok := false
	defer func() {
		if !ok {
			p.Close()
		}
	}()
	p.proj, err = projection.Open(o.state)
	if err != nil {
		return nil, err
	}
	origin := signingSchemeFor(o.signingHost) + "://" + o.signingHost
	rpID := o.signingHost
	if h, _, err := net.SplitHostPort(o.signingHost); err == nil {
		rpID = h // a loopback development node's hostname carries its port
	}
	wcfg := wauthn.Config{RPID: rpID, Origins: []string{origin}}
	p.passkeys, err = newAssertionVerifier(wcfg)
	if err != nil {
		return nil, err
	}
	p.localOrigins = newLocalOriginGuard(origin)
	pub := nodeKey.Public().(ed25519.PublicKey)
	admitter := &authlog.Admitter{Log: log, NodeKey: nodeKey, Node: hex.EncodeToString(pub)}
	existingHashes := make([]string, 0, len(all))
	for _, ae := range all {
		if h, herr := entry.Hash(ae); herr == nil {
			existingHashes = append(existingHashes, h)
		}
	}
	loopbackVerifier := newLocalLoopbackAssertionVerifier(p.passkeys, p.localOrigins, existingHashes)
	p.committer, err = api.NewCommitter(api.CommitterConfig{Log: log,
		DisableAppStore: !appStoreCompiled,
		Verifier:        &fold.Guard{Inner: api.NewSignatureVerifier(loopbackVerifier), Res: res},
		Projection:      p.proj, Admitter: admitter})
	if err != nil {
		return nil, err
	}
	p.commits = &revokingCommitter{inner: p.committer}
	state := p.committer.State
	if p.tokens, err = recovery.NewTokenStore(genesis.DefaultPolicy(), clock, rnd); err != nil {
		return nil, err
	}
	if p.board, err = recovery.NewBoard(p.tokens, wcfg); err != nil {
		return nil, err
	}
	p.adapter, err = recovery.NewNodeAdapter(recovery.NodeAdapterConfig{Context: ctx, Log: log, Committer: p.commits,
		Admitter: admitter, Tokens: p.tokens, Board: p.board, CeremonyBase: origin + signing.RecoverRegisterPath})
	if err != nil {
		return nil, err
	}
	pageCeremony, err := recovery.NewPageCeremony(recovery.PageCeremonyConfig{Node: p.adapter, Board: p.board, Clock: clock, Rand: rnd})
	if err != nil {
		return nil, err
	}
	recoverSheet, err := signing.NewRecoverSheet(signing.RecoverSheetConfig{Head: signing.FoldSheetHead(state), Clock: clock,
		Rand: rnd, TTLMs: genesis.DefaultPolicy().SigningRequestTTLMs})
	if err != nil {
		return nil, err
	}
	certVerifier, err := api.NewSessionCertVerifier(wcfg, state, p.passkeys)
	if err != nil {
		return nil, err
	}
	reg := foldClients{state: state}
	dbPath := guiDBPath(o)
	localReg := localOnlyClients{inner: reg, owner: func() string { return localGUIOwnerID(dbPath) }}
	convRings := convread.NewRingSet()
	p.signIns = session.NewSignIns(session.SignInsConfig{Clock: clock, NodeID: keystore.NodeID(pub), Registry: localReg, TierReg: localReg,
		Verifier: localAppPasskeyVerifier{inner: certVerifier, dbPath: dbPath, wcfg: wcfg, origins: p.localOrigins}, Zeroer: convRings, Folds: foldRevocations{state: state}, SigningHost: o.signingHost})
	// G2-47a: committed session.revoke and session.revoke_all entries end the live sessions they name.
	p.bridge = session.NewBridge(p.signIns)
	p.commits.bridge = p.bridge
	// G2-47R: certificates are pinned at the position after the latest committed entry, so a later revoke_all ends them.
	if st := state(); st != nil {
		p.signIns.NoteFoldPos(st.Applied + 1)
	}
	p.commits.noter = p.signIns
	unlocks, err := api.NewUnlockVerifier(wcfg, state)
	if err != nil {
		return nil, err
	}
	unlocks.ShareCounters(p.passkeys)
	limits, err := api.NewLedgerIdleLimits(api.LedgerIdleLimitsConfig{Log: log, Committer: p.commits, NodeKey: nodeKey})
	if err != nil {
		return nil, err
	}
	var idleLimits session.IdleLimits = limits
	var unlockVerifier session.UnlockVerifier = unlocks
	if localOnlyActive {
		idleLimits = localIdleLimits{inner: limits, guiOwner: func() string { return localGUIOwnerID(dbPath) }, ledgerOwner: func() string {
			if st := state(); st != nil {
				return st.Owner
			}
			return ""
		}}
		unlockVerifier = localUnlockVerifier{inner: unlocks, dbPath: dbPath, wcfg: wcfg, origins: p.localOrigins}
	}
	p.locks, err = session.NewLocks(session.LocksConfig{SignIns: p.signIns, Clock: clock, Limits: idleLimits, Verifier: unlockVerifier,
		Store: session.NewFileLockStore(filepath.Join(o.state, "session-locks.json"))})
	if err != nil {
		return nil, err
	}
	p.requests = signing.NewStore(clock, rnd, ed25519PoP{})
	allowUIDs := append([]uint32(nil), o.allowUIDs...)
	if o.guiListen != "" {
		selfUID := fsperm.CurrentSocketUID()
		if !slices.Contains(allowUIDs, selfUID) {
			allowUIDs = append(allowUIDs, selfUID)
		}
	}
	p.api, err = api.New(api.Config{StateDir: o.state, Socket: o.socket, AllowUIDs: allowUIDs, OwnerID: state().Owner,
		Committer: p.commits})
	if err != nil {
		return nil, err
	}
	api.RegisterPasskey(p.api, api.NewLockingPasskey(p.signIns, p.locks))
	api.RegisterRecovery(p.api, p.adapter)
	api.RegisterIdleLock(p.api, p.locks)
	api.RegisterReload(p.api, p.signIns)
	// Signing requests (G2-55): the GUI opens them over the socket; the signing page reads and signs them from the
	// same store, and the result commits the signed entry through the socket server's committer.
	api.RegisterSigning(p.api, p.requests, o.signingHost)
	// G4-09: the turn routes. They are mounted whatever the gateway state is: with no
	// gateway socket the service is nil and every turn route answers 503.
	if err := registerTurn(p, o); err != nil {
		return nil, err
	}
	// G4-19: the pending list and the approval route, over the node's real fold state and
	// sign-in registry. The decide route's production decider refuses with 501 until the
	// approval-entry design is ruled on.
	if err := registerPending(p); err != nil {
		return nil, err
	}
	if o.state != "" {
		nodeProposals.AttachFile(filepath.Join(o.state, "tool-proposals.json"))
		// S7: chat turns do not survive a restart, so proposals they waited on are withdrawn.
		nodeProposals.WithdrawChatTurns()
		if err := registerChatProposals(p); err != nil {
			return nil, err
		}
		nodeGrantUse.AttachFile(filepath.Join(o.state, "tool-grant-use.json"))
	}
	// G5-20: the tool check route. It answers a proposed call and runs nothing.
	if err := registerTool(p); err != nil {
		return nil, err
	}
	// G5-18: agent members reach the tool check only with their own key, in rooms they were added to.
	if err := registerAgentTool(p); err != nil {
		return nil, err
	}
	// G5-25: the tool-grant routes read cards from the node's open proposals.
	if err := registerToolGrantClick(p); err != nil {
		return nil, err
	}
	if err := registerToolGrant(p, proposalGrantAdapter{nodeProposals}); err != nil {
		return nil, err
	}
	if err := registerLocalOwnerEnroll(p, dbPath, clock); err != nil {
		return nil, err
	}
	// G5-14: the standing approvals list, revoke and decide routes.
	if err := registerStanding(p); err != nil {
		return nil, err
	}
	if err := registerGate89(p, o.enableAppStore); err != nil {
		return nil, err
	}
	if err := registerEgressProxy(p, o); err != nil {
		return nil, err
	}
	if err := ensureLookupEgress(p); err != nil {
		return nil, err
	}
	if err := registerDock(p, o); err != nil {
		return nil, err
	}
	if err := registerSwarmDecomp(p, o.state); err != nil {
		return nil, err
	}
	if err := registerVoice(p, o.state); err != nil {
		return nil, err
	}
	if err := registerBench(p, o.state); err != nil {
		return nil, err
	}
	if err := registerTraining(p, o.state); err != nil {
		return nil, err
	}
	if err := registerApprovals(p, o.state); err != nil {
		return nil, err
	}
	if err := registerHousehold(p, o.state, clock, rnd, whois); err != nil {
		return nil, err
	}
	if err := registerModels(p, o.state); err != nil {
		return nil, err
	}
	p.models.flow().verify = unlocks
	p.models.flow().dbPath = dbPath
	p.models.flow().servers()
	if p.models.torFetcher == nil {
		p.models.torFetcher = modelTorFetcher{}
	}
	registerHeadless(p, o.state)
	registerRemoteJobs(p, o.state)
	registerRemoteModels(p, o.state)
	if err := registerChat(p, o.state, clock, rnd, convRings); err != nil {
		return nil, err
	}
	p.scheduler = newNodeScheduler(schedulerConfig{
		Bench:        p.bench,
		Swarm:        p.swarm,
		BenchRun:     p.bench.runScheduledBench,
		CatalogCheck: p.bench.checkNewModelsCatalog,
	})

	// G2-54: every signing route identifies its caller through the fold's tailnet binding; an unbound tailnet id is
	// refused, except on the enrolment routes (see enrolmentRoutes).
	whois = foldWhois{inner: whois, state: state}
	bucket := peer.NewBucket(5, 40, clock)
	hosts := []string{o.signingHost}
	if localOnlyActive {
		// Loopback signing pages arrive as localhost. An IP-literal signing host
		// is refused by the signing handler, so localhost must be accepted too.
		hosts = append(hosts, "localhost")
	}
	base := signing.NewHandler(signing.HandlerConfig{Whois: whois, Bucket: bucket, Store: p.requests,
		Hostnames: hosts, Origins: []string{origin}, RPID: rpID,
		Recover: recoverSheet, RecoverRegister: p.board, RecoverPage: pageCeremony})
	signIn := signing.NewSignInHandler(base, signing.SignInConfig{Whois: whois, Bucket: bucket, SignIns: pageSignIns{s: p.signIns},
		Hostnames: hosts})
	// KeepSignInOpener stays outermost (FX9): COOP unsafe-none on /signin/ only, and it serves page_signin_return.js.
	p.signing = modelname.Wrap(signing.KeepSignInOpener(enrolmentRoutes(signing.NewUnlockHandler(signIn, signing.UnlockConfig{Whois: whois, Bucket: bucket,
		Unlocks: p.locks, Hostnames: hosts}))))
	ok = true
	return p, nil
}

// newAssertionVerifier is the production passkey verifier (G2-52); its per-credential counter is the process's one.
func newAssertionVerifier(cfg wauthn.Config) (*api.PasskeyVerifier, error) {
	return api.NewPasskeyVerifier(cfg)
}

func parseServe(args []string, stderr io.Writer) (serveOpts, error) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o serveOpts
	var uids uidList
	fs.StringVar(&o.state, "state", "", "state directory (required)")
	fs.StringVar(&o.socket, "socket", "", "node API unix socket path (required)")
	fs.StringVar(&o.signingHost, "signing-host", "", "signing hostname on the tailnet (required)")
	fs.StringVar(&o.hostname, "hostname", "", "generic tailnet name to join as (optional)")
	fs.Var(&uids, "allow-uid", "allowed uid on the socket (repeatable)")
	// G4-09: the model gateway. An empty socket means turns are off and the turn
	// routes answer 503; the pool budget is the whole node's when no share table is
	// given (single-user is the default).
	fs.StringVar(&o.gatewaySocket, "gateway-socket", "", "model gateway unix socket path (empty turns turns off)")
	fs.StringVar(&o.modelUser, "gateway-model-user", defaultModelUser, "account the model server runs as (owns the gateway socket directory)")
	fs.StringVar(&o.nodeGroup, "gateway-node-group", defaultNodeGroup, "group shared by the node and the model server (owns the gateway socket)")
	fs.IntVar(&o.poolTokens, "pool-tokens", defaultPoolTokens, "model gateway token budget for the whole node")
	fs.StringVar(&o.shareTable, "share-table", "", "share table file: a JSON object of group to tokens (optional)")
	fs.StringVar(&o.egressListen, "egress-listen", "", "loopback address for the egress proxy (optional, e.g. 127.0.0.1:3128)")
	fs.StringVar(&o.dockModelListen, "dock-model-listen", "", "loopback address for the docked-agent OpenAI-compatible model endpoint (optional)")
	fs.StringVar(&o.dockMCPListen, "dock-mcp-listen", "", "loopback address for the docked-agent MCP gateway (optional)")
	fs.StringVar(&o.dockAgents, "dock-agents", "", "comma-separated docked agent IDs to issue bearer tokens for (default: hermes,openclaw)")
	fs.BoolVar(&o.enableAppStore, "enable-app-store", false, "mount Gate 9 App Store HTTP routes (/v1/store/*); only available in builds with -tags appstore (coming in v2)")
	fs.StringVar(&o.guiListen, "gui-listen", "", "loopback address to serve the web UI directly from skein-node (optional, e.g. 127.0.0.1:8080)")
	fs.StringVar(&o.dist, "dist", "", "path to built frontend dist directory for -gui-listen (optional)")
	fs.StringVar(&o.guiDB, "gui-db", "", "path to local GUI SQLite database for -gui-listen (default: <state>/gui/app.db)")
	fs.StringVar(&o.peerListen, "peer-listen", "", "opt-in address to serve household peer sync (PeerHandler); disabled when empty")
	fs.StringVar(&o.swarmHintSocket, "swarm-hint-socket", "", "read-only swarm hint Unix socket served by the Kids' companion (optional; empty = off)")
	fs.BoolVar(&o.headless, "headless", false, "run as a background headless swarm node without starting the web GUI listener")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if o.state == "" || o.socket == "" || o.signingHost == "" || fs.NArg() != 0 {
		return o, errors.New("usage: skein-node serve -state <dir> -socket <path> -signing-host <name> [-allow-uid <n>]... [-hostname <name>] [-gateway-socket <path>] [-gateway-model-user <name>] [-gateway-node-group <name>] [-pool-tokens <n>] [-share-table <path>]")
	}
	if o.guiListen != "" {
		if err := guiLoopbackOnly(o.guiListen); err != nil {
			return o, err
		}
	}
	o.allowUIDs = []uint32(uids)
	return o, nil
}

// runServe is skein-node serve. Exit codes as init: 0 stopped cleanly, 1 failure, 2 refused (usage, no household,
// no tailnet identity, embedded node not built in). Output never carries a key, nonce, seed or token.
func runServe(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	watchDesktopParent(ctx, stop)
	return serveMain(ctx, args, os.Stdout, os.Stderr)
}

func serveMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	o, err := parseServe(args, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "skein-node serve:", err)
		return 2
	}
	// G6-19: the backup target warning, once, at start. It only warns; serve never
	// runs a backup and starts no timer.
	warnBackupTarget(o.state, stderr)
	// G6-21: the rebuild notice, once, at start. It only warns; serve never rebuilds,
	// restarts or schedules anything.
	warnUpdateRebuild(o.state, stderr)
	driver, err := newServeDriver(filepath.Join(o.state, "tailnet"))
	if err != nil {
		if errors.Is(err, embedded.ErrNoEmbeddedNode) {
			err = errNotBuilt
		}
		fmt.Fprintln(stderr, "skein-node serve:", err)
		return 2
	}
	clock := func() int64 { return time.Now().UnixMilli() }
	if inited, initErr := ensureLocalStateInitialized(ctx, o, driver, clock, rand.Reader); initErr != nil {
		fmt.Fprintln(stderr, "skein-node serve:", initErr)
		return 1
	} else if inited {
		fmt.Fprintln(stdout, "skein-node: auto-initialized fresh local state directory")
	}
	p, err := buildNode(ctx, o, clock, rand.Reader, embedded.NewWhois(driver))
	if err != nil {
		fmt.Fprintln(stderr, "skein-node serve:", err)
		if errors.Is(err, errNoGenesis) {
			return 2
		}
		return 1
	}
	defer p.Close()
	node, err := embedded.NewNode(embedded.NodeConfig{StateDir: o.state, Hostname: o.hostname, Driver: driver})
	if err != nil {
		fmt.Fprintln(stderr, "skein-node serve:", err)
		return 1
	}
	defer node.Close()
	if _, ok := node.Identity(); !ok {
		fmt.Fprintln(stderr, "skein-node serve:", errNoIdentity)
		return 2
	}
	if err := node.Start(ctx); err != nil {
		fmt.Fprintln(stderr, "skein-node serve:", err)
		return 1
	}
	addr := serveListenAddr
	if _, port, err := net.SplitHostPort(o.signingHost); err == nil && addr == ":443" {
		addr = ":" + port
	}
	ln, err := node.Listen(addr)
	if err != nil {
		fmt.Fprintln(stderr, "skein-node serve:", err)
		return 1
	}
	if err := p.api.Start(); err != nil {
		_ = ln.Close()
		fmt.Fprintln(stderr, "skein-node serve:", err)
		return 1
	}
	if p.lanPeer != nil {
		p.lanPeer.headless = o.headless
	}
	if o.headless {
		fmt.Fprintln(stdout, "skein-node: running in headless mode")
	} else if o.guiListen != "" {
		if err := p.startGUI(o); err != nil {
			_ = ln.Close()
			fmt.Fprintln(stderr, "skein-node serve:", err)
			return 1
		}
		fmt.Fprintf(stdout, "skein-node: serving the web UI on http://%s\n", p.gui.Addr())
	}
	if o.peerListen != "" {
		if err := p.startPeer(o.peerListen); err != nil {
			_ = ln.Close()
			fmt.Fprintln(stderr, "skein-node serve:", err)
			return 1
		}
		fmt.Fprintf(stdout, "skein-node: serving household peer sync on %s\n", p.peerLn.Addr().String())
	}
	// G3-56: start the Gate 3 sync services after the Gate 2 ones. One driver, one ticker; the ticker only emits a
	// checkpoint and sends a heads notice, and nothing depends on it for correctness.
	sync, err := startGate3Sync(ctx, p, clock)
	if err != nil {
		_ = ln.Close()
		fmt.Fprintln(stderr, "skein-node serve:", err)
		return 1
	}
	defer sync.Close()
	go sync.Run(ctx)
	fmt.Fprintf(stdout, "skein-node: serving the node API and the signing hostname %s\n", o.signingHost)
	if serveStarted != nil {
		serveStarted(ln.Addr().String())
	}
	if err := embedded.Serve(ctx, ln, p.signing, embedded.ServeConfig{}); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, "skein-node serve:", err)
		return 1
	}
	fmt.Fprintln(stdout, "skein-node: stopped")
	return 0
}

// startPeer binds addr and serves household.PeerHandler() for opt-in peer sync.
func (p *nodeProc) startPeer(addr string) error {
	if p == nil || p.household == nil {
		return errors.New("skein-node: no household wiring for -peer-listen")
	}
	h := p.household.PeerHandler()
	if p.lanPeer != nil {
		h = p.lanPeer.PeerHandler(h)
	}
	if h != nil {
		h = modelname.Wrap(h)
	}
	if h == nil {
		return errors.New("skein-node: peer handler is unavailable")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("skein-node: peer-listen %q: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}
	p.peerLn = ln
	p.peerSrv = srv
	if p.lanPeer != nil {
		if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
			p.lanPeer.StartDiscovery(tcpAddr.Port)
		}
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}
