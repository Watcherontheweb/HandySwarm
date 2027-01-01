package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// Refusals of the mount registry. Compare with errors.Is.
var (
	// ErrBadMountPrefix refuses a prefix that is not a path under /v1/.
	ErrBadMountPrefix = errors.New("api: bad mount prefix")
	// ErrMountConflict refuses a prefix that is already mounted or that
	// overlaps a mounted or built-in prefix.
	ErrMountConflict = errors.New("api: mount prefix conflicts with an existing route")
)

// mountRoot is the only place a family may be mounted.
const mountRoot = "/v1/"

// reservedMountPrefixes are the built-in endpoint families of server.go. A
// mount may never take one of them, and never a prefix that would overlap one
// in either direction, so a new family can be added without editing server.go
// and without ever shadowing an existing endpoint.
var reservedMountPrefixes = []string{
	"/v1/signin/",
	"/v1/session/",
	"/v1/recover/",
	"/v1/pos",
	"/v1/feed",
	"/v1/principals/",
	"/v1/entries",
	"/v1/sign/",
	"/v1/lock/",
}

// mountTable is the route registry of one Server. It is held beside the Server
// rather than in it, so server.go keeps its shape.
type mountTable struct {
	mu       sync.RWMutex
	prefixes []string
	handlers map[string]http.Handler
}

// mountRegistry maps *Server to its mount table.
var mountRegistry sync.Map // *Server -> *mountTable

// Mount registers h for every request path under prefix, which must be a path
// under /v1/ (a trailing slash is allowed and ignored). It refuses a prefix
// that is already mounted, a prefix that overlaps one already mounted, and a
// prefix that overlaps a built-in family.
//
// A mounted handler runs inside the same http.Server as the built-in routes,
// behind the same credListener: the SO_PEERCRED check that drops a
// disallowed connection before a single request byte is read applies to it
// exactly as it does to a built-in route, and so do the body limits the
// handlers themselves read. The Guard and the committer are reached through
// the Server, not through the route.
func Mount(s *Server, prefix string, h http.Handler) error {
	if s == nil {
		return errors.New("api: nil server")
	}
	if h == nil {
		return errors.New("api: nil mount handler")
	}
	p, err := normaliseMountPrefix(prefix)
	if err != nil {
		return err
	}
	v, _ := mountRegistry.LoadOrStore(s, &mountTable{handlers: map[string]http.Handler{}})
	tbl, ok := v.(*mountTable)
	if !ok {
		return errors.New("api: mount table")
	}
	tbl.mu.Lock()
	defer tbl.mu.Unlock()
	if _, dup := tbl.handlers[p]; dup {
		return fmt.Errorf("%w: %s is already mounted", ErrMountConflict, p)
	}
	for _, other := range tbl.prefixes {
		if overlapsPrefix(p, other) {
			return fmt.Errorf("%w: %s overlaps the mounted %s", ErrMountConflict, p, other)
		}
	}
	for _, res := range reservedMountPrefixes {
		if overlapsPrefix(p, res) {
			return fmt.Errorf("%w: %s overlaps the built-in %s", ErrMountConflict, p, res)
		}
	}
	tbl.handlers[p] = h
	tbl.prefixes = append(tbl.prefixes, p)
	return nil
}

// normaliseMountPrefix checks prefix and returns it without a trailing slash.
func normaliseMountPrefix(prefix string) (string, error) {
	p := strings.TrimRight(prefix, "/")
	if p == "" {
		return "", fmt.Errorf("%w: %q is empty", ErrBadMountPrefix, prefix)
	}
	if !strings.HasPrefix(p, mountRoot) || len(p) == len(mountRoot) {
		return "", fmt.Errorf("%w: %q must be a path under %s", ErrBadMountPrefix, prefix, mountRoot)
	}
	if strings.ContainsAny(p, "?#") || strings.ContainsAny(p, " \t\n\r") {
		return "", fmt.Errorf("%w: %q", ErrBadMountPrefix, prefix)
	}
	return p, nil
}

// overlapsPrefix reports whether a and b are the same path or one is a prefix
// of the other, in either direction.
func overlapsPrefix(a, b string) bool {
	return strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

// mountedHandler returns the handler mounted for path, choosing the longest
// matching prefix. It is the only place server.go consults the registry.
func (s *Server) mountedHandler(path string) (http.Handler, bool) {
	v, ok := mountRegistry.Load(s)
	if !ok {
		return nil, false
	}
	tbl, ok := v.(*mountTable)
	if !ok {
		return nil, false
	}
	tbl.mu.RLock()
	defer tbl.mu.RUnlock()
	var (
		best string
		h    http.Handler
	)
	for p, hh := range tbl.handlers {
		if strings.HasPrefix(path, p) && len(p) > len(best) {
			best, h = p, hh
		}
	}
	if h == nil {
		return nil, false
	}
	return h, true
}
