package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fsperm"
	"skeinworks/shim/internal/node/projection"
)

// Refusals of this package. Compare with errors.Is.
var (
	// ErrInsecureDirMode refuses a socket directory whose mode is not 0750.
	ErrInsecureDirMode = errors.New("api: insecure socket directory mode")
	// ErrStaleSocket refuses a stale path that is not a socket owned by the
	// service user.
	ErrStaleSocket = errors.New("api: stale socket not owned by service user")
	// ErrUnsupportedBuild refuses to start on a build without peer credentials.
	ErrUnsupportedBuild = errors.New("api: peer credentials require linux")
	// ErrBadEntry refuses a malformed entry body.
	ErrBadEntry = errors.New("api: malformed entry")
	// ErrNoCommitter refuses a commit when no committer is wired.
	ErrNoCommitter = errors.New("api: no committer wired")
)

// Guard is the duplicate and freeze check that runs before a commit. The node
// wires fold.Guard (G2-25's duplicate and freeze verifier wrapper) here; tests
// inject a fake with the same shape. A Guard refusal means the entry is a
// duplicate of one already folded, or that the fold is frozen, so nothing is
// appended and nothing is applied.
type Guard interface {
	Verify(e entry.Entry) error
}

// Committer runs admission, fold and commit for one entry and returns the
// entry hash and the fold position the entry landed at.
type Committer interface {
	Commit(e entry.Entry) (hash string, pos uint64, err error)
}

// Config builds a Server.
type Config struct {
	StateDir  string
	Socket    string
	AllowUIDs []uint32
	OwnerID   string
	Committer Committer
	Guard     Guard
}

// Server is the Unix-socket HTTP API. It never serves a file: the GUI reads
// authority only through the endpoints below.
type Server struct {
	stateDir  string
	socket    string
	allow     map[uint32]bool
	db        *projection.DB
	committer Committer
	ownerID   string

	peerUIDFn func(net.Conn) (uint32, error)

	mu   sync.Mutex
	ln   net.Listener
	done chan struct{}
}

// New builds a Server from cfg. When both a Committer and a Guard are given,
// the Guard is wired into the node's commit and apply path: every entry runs
// the duplicate and freeze check before admission, fold and commit, under one
// lock, so a duplicate or a frozen fold can never reach the log.
func New(cfg Config) (*Server, error) {
	if cfg.StateDir == "" || cfg.Socket == "" {
		return nil, errors.New("api: state dir and socket are required")
	}
	allow := map[uint32]bool{}
	for _, u := range cfg.AllowUIDs {
		allow[u] = true
	}
	db, err := projection.Open(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	committer := cfg.Committer
	if cfg.Committer != nil && cfg.Guard != nil {
		committer = &guardedCommit{g: cfg.Guard, c: cfg.Committer}
	}
	s := &Server{
		stateDir:  cfg.StateDir,
		socket:    cfg.Socket,
		allow:     allow,
		db:        db,
		committer: committer,
		ownerID:   cfg.OwnerID,
		peerUIDFn: defaultPeerUID,
		done:      make(chan struct{}),
	}
	return s, nil
}

func defaultPeerUID(c net.Conn) (uint32, error) {
	uid, _, _, err := peerCred(c)
	return uid, err
}

// ConnAllowed reports whether uid may talk to the node.
func (s *Server) ConnAllowed(uid uint32) bool { return s.allow[uid] }

// Start prepares the socket directory and socket, then serves in the
// background. An existing socket directory must already be mode 0750; a
// directory this call creates is set to 0750 whatever the umask is.
func (s *Server) Start() error {
	if !Supported() {
		return ErrUnsupportedBuild
	}
	dir := filepath.Dir(s.socket)
	_, statErr := os.Stat(dir)
	existed := statErr == nil
	if statErr != nil && !os.IsNotExist(statErr) {
		return statErr
	}
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if existed {
		if !fsperm.ModeIs(dir, fi, 0750) {
			return fmt.Errorf("%w: %s is mode %04o", ErrInsecureDirMode, dir, fi.Mode().Perm())
		}
	} else if err := os.Chmod(dir, 0750); err != nil {
		return err
	}
	if err := clearStaleSocket(s.socket); err != nil {
		return err
	}
	ln, err := net.Listen("unix", s.socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(s.socket, 0660); err != nil {
		ln.Close()
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	go s.serve(ln)
	return nil
}

// clearStaleSocket removes path only when it is a socket owned by the service
// user. Anything else at that path is refused rather than removed.
func clearStaleSocket(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%w: %s is not a socket", ErrStaleSocket, path)
	}
	owned, err := fsperm.OwnerIsCurrentUser(path)
	if err != nil {
		return err
	}
	if !owned {
		return fmt.Errorf("%w: %s is owned by another user", ErrStaleSocket, path)
	}
	return os.Remove(path)
}

func (s *Server) serve(ln net.Listener) {
	cl := &credListener{Listener: ln, srv: s}
	srv := &http.Server{Handler: s}
	srv.Serve(cl)
}

// Wait blocks until Close.
func (s *Server) Wait() error {
	<-s.done
	return nil
}

// Close stops the server and closes the projection database.
func (s *Server) Close() error {
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	return s.db.Close()
}

// credListener drops every connection whose peer uid is not allowed before a
// single request byte is read.
type credListener struct {
	net.Listener
	srv *Server
}

func (l *credListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, err := l.srv.peerUIDFn(c)
		if err != nil || !l.srv.ConnAllowed(uid) {
			c.Close()
			continue
		}
		return c, nil
	}
}

// ServeHTTP routes the four endpoints. There is no file route: anything else
// is 404.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/v1/pos":
		s.handlePos(w, r)
	case r.Method == http.MethodGet && path == "/v1/feed":
		s.handleFeed(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/v1/principals/") && strings.HasSuffix(path, "/authz"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/principals/"), "/authz")
		s.handleAuthz(w, r, id)
	case r.Method == http.MethodPost && path == "/v1/entries":
		s.handleEntries(w, r)
	case IsSigningPath(path):
		SigningHandler(s).ServeHTTP(w, r)
	case IsReloadPath(path):
		// G2-47a: /v1/session/reload sits under the passkey /v1/session/ prefix, so it is matched first.
		ReloadHandler(s).ServeHTTP(w, r)
	case IsPasskeyPath(path):
		// G2-47: the passkey sign-in and session endpoints (G2-45), the recovery endpoints (G2-51) and the idle
		// lock endpoints (G2-50) are registered per server; an unregistered one answers 503.
		PasskeyHandler(s).ServeHTTP(w, r)
	case IsRecoveryPath(path):
		RecoveryHandler(s).ServeHTTP(w, r)
	case IsIdleLockPath(path):
		IdleLockHandler(s).ServeHTTP(w, r)
	default:
		// G3-04: the mount table. A family mounted with Mount is dispatched
		// here, behind the same peer-credential check as every route above.
		if h, ok := s.mountedHandler(path); ok {
			h.ServeHTTP(w, r)
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (s *Server) handlePos(w http.ResponseWriter, r *http.Request) {
	pos, err := s.foldPos()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]uint64{"fold_pos": pos})
}

func (s *Server) foldPos() (uint64, error) {
	var v string
	err := s.db.Reader().QueryRow("SELECT value FROM meta WHERE key='fold_pos'").Scan(&v)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	return strconv.ParseUint(v, 10, 64)
}

type feedPrincipal struct {
	ID                string `json:"id"`
	AccountType       string `json:"account_type"`
	DisplayNameOpaque string `json:"display_name_opaque"`
	Rank              string `json:"rank"`
	Status            string `json:"status"`
}

type feedDevice struct {
	NodeID    string `json:"node_id"`
	Tier      string `json:"tier"`
	Status    string `json:"status"`
	TailnetID string `json:"tailnet_id"` // the tailnet stable node id the device is bound to; "" when unbound
}

type feedResponse struct {
	After         uint64          `json:"after"`
	Principals    []feedPrincipal `json:"principals"`
	Devices       []feedDevice    `json:"devices"`
	ServerOwnerID string          `json:"server_owner_id"`
}

func (s *Server) handleFeed(w http.ResponseWriter, r *http.Request) {
	after := uint64(0)
	if a := r.URL.Query().Get("after"); a != "" {
		v, err := strconv.ParseUint(a, 10, 64)
		if err != nil {
			http.Error(w, "bad after", http.StatusBadRequest)
			return
		}
		after = v
	}
	resp := feedResponse{After: after, ServerOwnerID: s.ownerID}
	rows, err := s.db.Reader().Query("SELECT id, account_type, display_name_opaque, rank, status FROM principals ORDER BY id")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for rows.Next() {
		var p feedPrincipal
		if err := rows.Scan(&p.ID, &p.AccountType, &p.DisplayNameOpaque, &p.Rank, &p.Status); err != nil {
			rows.Close()
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp.Principals = append(resp.Principals, p)
	}
	rows.Close()
	drows, err := s.db.Reader().Query( // One row per node: the mirror is keyed by node id, so a node holding two device rows (a device and the one a sheet
		// recovery added) is reported as its active row, or the first by status and id, the same on every poll.
		"SELECT node_id, tier, status, tailnet_id FROM devices ORDER BY node_id, CASE status WHEN 'active' THEN 0 ELSE 1 END, status, tailnet_id, principal")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for drows.Next() {
		var d feedDevice
		if err := drows.Scan(&d.NodeID, &d.Tier, &d.Status, &d.TailnetID); err != nil {
			drows.Close()
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if n := len(resp.Devices); n > 0 && resp.Devices[n-1].NodeID == d.NodeID {
			continue
		}
		resp.Devices = append(resp.Devices, d)
	}
	drows.Close()
	writeJSON(w, resp)
}

type authzResponse struct {
	ID          string `json:"id"`
	AccountType string `json:"account_type"`
	Rank        string `json:"rank"`
	Status      string `json:"status"`
	Allow       bool   `json:"allow"`
}

// handleAuthz answers from the node's own projection only. The GUI mirror is
// never consulted, and no request body or header can change the answer.
func (s *Server) handleAuthz(w http.ResponseWriter, r *http.Request, id string) {
	var at, rk, st string
	err := s.db.Reader().QueryRow(
		"SELECT account_type, rank, status FROM principals WHERE id=?", id).Scan(&at, &rk, &st)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "unknown principal", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, authzResponse{
		ID: id, AccountType: at, Rank: rk, Status: st, Allow: st == "active",
	})
}

type commitResponse struct {
	EntryHash string `json:"entry_hash"`
	FoldPos   uint64 `json:"fold_pos"`
}

// guardError marks a refusal that came from the Guard rather than the
// committer, so the handler can answer 409 instead of 400.
type guardError struct{ err error }

func (g *guardError) Error() string { return g.err.Error() }
func (g *guardError) Unwrap() error { return g.err }

// guardedCommit is the node's commit and apply path with fold.Guard wired in:
// the duplicate and freeze check runs first, under one lock, and the committer
// only runs for an entry the Guard accepts.
type guardedCommit struct {
	g  Guard
	c  Committer
	mu sync.Mutex
}

func (gc *guardedCommit) Commit(e entry.Entry) (string, uint64, error) {
	gc.mu.Lock()
	defer gc.mu.Unlock()
	if err := gc.g.Verify(e); err != nil {
		return "", 0, &guardError{err: err}
	}
	hash, pos, err := gc.c.Commit(e)
	if err != nil {
		return "", 0, err
	}
	return hash, pos, nil
}

func (s *Server) handleEntries(w http.ResponseWriter, r *http.Request) {
	var e entry.Entry
	if err := json.NewDecoder(r.Body).Decode(&e); err != nil {
		http.Error(w, ErrBadEntry.Error(), http.StatusBadRequest)
		return
	}
	if s.committer == nil {
		http.Error(w, ErrNoCommitter.Error(), http.StatusServiceUnavailable)
		return
	}
	hash, pos, err := s.committer.Commit(e)
	if err != nil {
		var ge *guardError
		if errors.As(err, &ge) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, commitResponse{EntryHash: hash, FoldPos: pos})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
