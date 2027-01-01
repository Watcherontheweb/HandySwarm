// Node display name ("peer node" identity). Every machine in the swarm,
// including this one, appears as its own peer node entry. A node's name
// defaults to the computer's name from the operating system (the hostname)
// and can be renamed from inside HandySwarm. The name and the computer name
// stay on the node: the display name is only ever served to a loopback
// client and is never sent to peers or off the LAN.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	NodeNameMinLen   = 1
	NodeNameMaxLen   = 64
	nodeNameFileName = "node-name.json"
	nodeNameMaxBody  = 4 << 10
)

var ErrNodeNameInvalid = errors.New("node name is not valid")

// ValidateNodeName checks a user-chosen node display name: 1..64 characters,
// letters, digits, spaces, hyphen, underscore and dot only. Control
// characters, path separators and anything else are refused.
func ValidateNodeName(name string) error {
	n := strings.TrimSpace(name)
	runes := []rune(n)
	if len(runes) < NodeNameMinLen || len(runes) > NodeNameMaxLen {
		return ErrNodeNameInvalid
	}
	for _, r := range runes {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == ' ', r == '-', r == '_', r == '.':
		default:
			return ErrNodeNameInvalid
		}
	}
	return nil
}

// OSNodeName returns the computer's name from the operating system, cleaned
// so it can be used as a display name. It returns "" when no usable name is
// available; callers fall back to a neutral label.
func OSNodeName() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	return sanitizeNodeName(h)
}

func sanitizeNodeName(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if runes := []rune(out); len(runes) > NodeNameMaxLen {
		out = string(runes[:NodeNameMaxLen])
	}
	return out
}

// nodeNameStore holds this node's display name: an optional user override
// persisted in the node settings directory, defaulting to the OS hostname.
type nodeNameStore struct {
	mu       sync.Mutex
	path     string
	hostname func() string
	override string
}

// NewNodeNameStore opens the display name store in dir. hostname supplies the
// computer name (defaults to OSNodeName); tests inject a fixed name.
func NewNodeNameStore(dir string, hostname func() string) (*nodeNameStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("node name: no settings directory")
	}
	if hostname == nil {
		hostname = OSNodeName
	}
	s := &nodeNameStore{path: filepath.Join(dir, nodeNameFileName), hostname: hostname}
	s.load()
	return s, nil
}

func (s *nodeNameStore) load() {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var rec struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(raw, &rec) != nil {
		return
	}
	if ValidateNodeName(rec.Name) == nil {
		s.override = strings.TrimSpace(rec.Name)
	}
}

// Default is the computer's name from the operating system.
func (s *nodeNameStore) Default() string { return s.hostname() }

// Name is the node's display name: the user override when set, otherwise the
// computer name.
func (s *nodeNameStore) Name() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.override != "" {
		return s.override
	}
	return s.hostname()
}

// Overridden reports whether a user-chosen name is in effect.
func (s *nodeNameStore) Overridden() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.override != ""
}

// Set validates and stores a new display name, persisting it so it survives a
// restart.
func (s *nodeNameStore) Set(name string) (string, error) {
	n := strings.TrimSpace(name)
	if err := ValidateNodeName(n); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.override
	s.override = n
	if err := s.persist(); err != nil {
		s.override = prev
		return "", err
	}
	return n, nil
}

// Reset clears the override and restores the computer name.
func (s *nodeNameStore) Reset() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.override = ""
	_ = os.Remove(s.path)
	return s.hostname()
}

func (s *nodeNameStore) persist() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(struct {
		Name string `json:"name"`
	}{Name: s.override})
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, raw, 0o600)
}

// NodeNameView is the local-only JSON view of this node's display name.
type NodeNameView struct {
	Name         string `json:"name"`
	ComputerName string `json:"computer_name"`
	Overridden   bool   `json:"overridden"`
}

func nodeNameView(s *nodeNameStore) NodeNameView {
	return NodeNameView{Name: s.Name(), ComputerName: s.Default(), Overridden: s.Overridden()}
}

// NodeNameHandler serves the local-only node display name API. GET reads the
// name, PUT or POST with {"name": "..."} renames it and DELETE resets it to
// the computer name. Only loopback clients are served; the computer name is
// never sent to peers or off the node.
func NodeNameHandler(store *nodeNameStore) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !nodeNameLoopback(r) {
			nodeNameWriteErr(w, http.StatusForbidden, "local_only")
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			nodeNameWriteJSON(w, http.StatusOK, nodeNameView(store))
		case http.MethodPut, http.MethodPost:
			var body struct {
				Name string `json:"name"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, nodeNameMaxBody)).Decode(&body); err != nil {
				nodeNameWriteErr(w, http.StatusBadRequest, "invalid_body")
				return
			}
			name, err := store.Set(body.Name)
			if err != nil {
				nodeNameWriteErr(w, http.StatusBadRequest, "invalid_name")
				return
			}
			nodeNameWriteJSON(w, http.StatusOK, NodeNameView{Name: name, ComputerName: store.Default(), Overridden: true})
		case http.MethodDelete:
			name := store.Reset()
			nodeNameWriteJSON(w, http.StatusOK, NodeNameView{Name: name, ComputerName: name, Overridden: false})
		default:
			nodeNameWriteErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		}
	})
}

func nodeNameLoopback(r *http.Request) bool {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

func nodeNameWriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func nodeNameWriteErr(w http.ResponseWriter, code int, msg string) {
	nodeNameWriteJSON(w, code, map[string]string{"error": msg})
}

var localNodeNameStore = struct {
	sync.Mutex
	store *nodeNameStore
}{}

// LocalNodeNameStore returns the process-wide node display name store,
// created on first use under the user's config directory.
func LocalNodeNameStore() *nodeNameStore {
	localNodeNameStore.Lock()
	defer localNodeNameStore.Unlock()
	if localNodeNameStore.store == nil {
		dir, err := os.UserConfigDir()
		if err != nil || strings.TrimSpace(dir) == "" {
			dir = os.TempDir()
		}
		s, err := NewNodeNameStore(filepath.Join(dir, "skein-node"), nil)
		if err != nil {
			s, _ = NewNodeNameStore(os.TempDir(), nil)
		}
		localNodeNameStore.store = s
	}
	return localNodeNameStore.store
}
