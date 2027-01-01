package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/api"
)

// TestG5_14_RegisterStandingRefusesNoAPI checks the wiring refuses to mount
// when there is no node API to mount on.
func TestG5_14_RegisterStandingRefusesNoAPI(t *testing.T) {
	if err := registerStanding(nil); err == nil {
		t.Fatalf("registerStanding(nil) should refuse")
	}
	if err := registerStanding(&nodeProc{}); err == nil {
		t.Fatalf("registerStanding with no API should refuse")
	}
}

// TestG5_14_StandingRoutesDispatch checks the route dispatcher sends each
// standing path to the standing handler and refuses an unknown path. With no
// server wired the standing handler answers 503, which is the refusal the node
// gives when the routes are not mounted.
func TestG5_14_StandingRoutesDispatch(t *testing.T) {
	h := standingRoutes(nil)
	if h == nil {
		t.Fatalf("standingRoutes returned nil")
	}
	for _, p := range []string{api.StandingListPath, api.StandingRevokePath, api.StandingDecidePath} {
		if p == "" {
			t.Fatalf("empty standing path")
		}
		r := httptest.NewRequest(http.MethodPost, p, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s status = %d, want 503", p, w.Code)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/tool/standing/other", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown standing path status = %d, want 404", w.Code)
	}
}

// TestG5_14_StandingEnabledConstant checks the constant G5-05 and G5-07 read is
// true while this slice's exit tests are present.
func TestG5_14_StandingEnabledConstant(t *testing.T) {
	if !api.StandingEnabled {
		t.Fatalf("api.StandingEnabled must be true")
	}
}

// G5-14b: the standing family mounts beside every other tool family the
// running node mounts, so serve.go can call registerStanding.
func TestG514b_StandingMountsBesideToolFamilies(t *testing.T) {
	dir := t.TempDir()
	s, err := api.New(api.Config{StateDir: dir, Socket: filepath.Join(dir, "api.sock")})
	if err != nil {
		t.Fatalf("api server: %v", err)
	}
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, p := range []string{toolCheckPrefix, agentToolPrefix, api.ToolGrantPreparePath, api.ToolGrantDecidePath, api.StandingListPath, api.StandingRevokePath, api.StandingDecidePath} {
		if err := api.Mount(s, p, h); err != nil {
			t.Fatalf("mount %s: %v", p, err)
		}
	}
}
