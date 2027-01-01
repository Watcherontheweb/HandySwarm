package server

import (
	"net/http"
	"strings"
)

// Mux is a small method router built on the standard library ServeMux.
// It keeps the route spelling the handlers already use, including {name}
// path values, and sends both unknown paths and unsupported methods to the
// same fallback the previous router used.
type Mux struct {
	byMethod map[string]*http.ServeMux
	paths    *http.ServeMux
	routes   []string
	seenPath map[string]bool
	mws      []func(http.Handler) http.Handler
	notFound http.HandlerFunc
	methodNA http.HandlerFunc
	built    http.Handler
}

func NewMux() *Mux {
	return &Mux{
		byMethod: map[string]*http.ServeMux{},
		paths:    http.NewServeMux(),
		seenPath: map[string]bool{},
	}
}

func muxPattern(pattern string) string {
	if strings.HasSuffix(pattern, "/*") {
		return strings.TrimSuffix(pattern, "*")
	}
	return pattern
}

func (m *Mux) muxFor(method string) *http.ServeMux {
	if m.byMethod[method] == nil {
		m.byMethod[method] = http.NewServeMux()
	}
	return m.byMethod[method]
}

// Method registers one method and path.
func (m *Mux) Method(method, pattern string, h http.Handler) {
	p := muxPattern(pattern)
	m.muxFor(method).Handle(p, h)
	if !m.seenPath[p] {
		m.seenPath[p] = true
		m.paths.Handle(p, http.NotFoundHandler())
	}
	m.routes = append(m.routes, method+" "+pattern)
	m.built = nil
}

// Handle registers a path for every method.
func (m *Mux) Handle(pattern string, h http.Handler) {
	p := muxPattern(pattern)
	m.muxFor("*").Handle(p, h)
	if !m.seenPath[p] {
		m.seenPath[p] = true
		m.paths.Handle(p, http.NotFoundHandler())
	}
	m.routes = append(m.routes, "* "+pattern)
	m.built = nil
}

func (m *Mux) Use(mw func(http.Handler) http.Handler) {
	m.mws = append(m.mws, mw)
	m.built = nil
}

func (m *Mux) NotFound(h http.HandlerFunc) {
	m.notFound = h
	m.built = nil
}

func (m *Mux) MethodNotAllowed(h http.HandlerFunc) {
	m.methodNA = h
	m.built = nil
}

func (m *Mux) matched(mux *http.ServeMux, r *http.Request) (http.Handler, bool) {
	if mux == nil {
		return nil, false
	}
	_, pattern := mux.Handler(r)
	if pattern == "" {
		return nil, false
	}
	return mux, true
}

func (m *Mux) dispatch(w http.ResponseWriter, r *http.Request) {
	if h, ok := m.matched(m.byMethod[r.Method], r); ok {
		h.ServeHTTP(w, r)
		return
	}
	if r.Method == http.MethodHead {
		if h, ok := m.matched(m.byMethod[http.MethodGet], r); ok {
			h.ServeHTTP(w, r)
			return
		}
	}
	if h, ok := m.matched(m.byMethod["*"], r); ok {
		h.ServeHTTP(w, r)
		return
	}
	if _, ok := m.matched(m.paths, r); ok {
		if m.methodNA != nil {
			m.methodNA(w, r)
			return
		}
	}
	if m.notFound != nil {
		m.notFound(w, r)
		return
	}
	http.NotFound(w, r)
}

func (m *Mux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if m.built == nil {
		var h http.Handler = http.HandlerFunc(m.dispatch)
		for i := len(m.mws) - 1; i >= 0; i-- {
			h = m.mws[i](h)
		}
		m.built = h
	}
	m.built.ServeHTTP(w, r)
}

// Walk calls fn once for each registered route, as "METHOD /path".
func (m *Mux) Walk(fn func(method, route string) error) error {
	for _, rt := range m.routes {
		method, route, _ := strings.Cut(rt, " ")
		if err := fn(method, route); err != nil {
			return err
		}
	}
	return nil
}
