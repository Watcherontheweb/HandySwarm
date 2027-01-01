package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/store"
)

// G2-63 session probe tests. G3-55m retired the users mirror feed, so the probe no longer catches anything up: it
// answers from the GUI database alone. Synthetic ids only.

// probeLog collects the server log lines one test's Options.Logf receives.
type probeLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *probeLog) text(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, format, args...)
}

func (l *probeLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// probeClock is the fixed clock every probe test injects: no test reads the wall clock.
func probeClock() time.Time { return time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC) }

// probeServer builds a Server over a fresh store with the given log sink.
func probeServer(t *testing.T, logs *probeLog) (*Server, store.Store) {
	t.Helper()
	st := store.NewMemory(probeClock)
	s := New(Options{
		Store: st,
		Now:   probeClock,
		Logf:  logs.text,
	})
	t.Cleanup(s.Close)
	return s, st
}

// probeOwnerHash is a synthetic owner password hash. The credentials table refuses any hash that does not start
// with $argon2id$, so the owner the test inserts has to carry a real one.
func probeOwnerHash(t *testing.T) string {
	t.Helper()
	h, err := auth.Hash("a synthetic owner password", auth.Default)
	if err != nil {
		t.Fatalf("hashing the synthetic owner password: %v", err)
	}
	return h
}

// insertProbeOwner puts one human user into st, as the node-side identity path would.
func insertProbeOwner(t *testing.T, st store.Store) {
	t.Helper()
	hash := probeOwnerHash(t)
	err := st.Update(func(db *store.DB) error {
		db.Bootstrap("owner", "Owner One", hash, "Household") // the account and its workspace
		return nil
	})
	if err != nil {
		t.Fatalf("inserting the owner: %v", err)
	}
	var humans int
	_ = st.View(func(db *store.DB) error { humans = db.HumanCount(); return nil })
	if humans != 1 {
		t.Fatalf("the store holds %d humans after the insert, want 1", humans)
	}
}

// TestG3Mirror_SessionProbeDoesNotCatchUpThroughAFeed: a store that already has an owner is answered without
// bootstrap and without a single log line; nothing is looked up through a feed any more.
func TestG3Mirror_SessionProbeDoesNotCatchUpThroughAFeed(t *testing.T) {
	logs := &probeLog{}
	s, st := probeServer(t, logs)
	insertProbeOwner(t, st)
	if needs := probeNeeds(t, s); needs {
		t.Fatal("needs_bootstrap is true although the store has an owner")
	}
	if logs.String() != "" {
		t.Fatalf("unexpected logs: %s", logs.String())
	}
}

// TestG3Mirror_SessionProbeStillOffersBootstrapOnAnEmptyStore: the first-run answer is unchanged.
func TestG3Mirror_SessionProbeStillOffersBootstrapOnAnEmptyStore(t *testing.T) {
	logs := &probeLog{}
	s, _ := probeServer(t, logs)
	if needs := probeNeeds(t, s); !needs {
		t.Fatal("needs_bootstrap is false on an empty store")
	}
	if logs.String() != "" {
		t.Fatalf("unexpected logs: %s", logs.String())
	}
}

// probeNeeds calls GET /api/auth/session probe and returns its needs_bootstrap answer.
func probeNeeds(t *testing.T, s *Server) bool {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
	s.sessionProbe(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("probe answered %d, want 200", w.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("probe body %q: %v", w.Body.String(), err)
	}
	needs, ok := out["needs_bootstrap"].(bool)
	if !ok {
		t.Fatalf("probe body %q has no needs_bootstrap", w.Body.String())
	}
	return needs
}
