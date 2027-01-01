package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"skeinworks/shim/internal/server"
	"skeinworks/shim/internal/store"
)

func TestModelLinesWaitForIdleAndMockRestart(t *testing.T) {
	s, j := testLocalServers(t)
	s.find = func() string { return "" }
	var busy atomic.Bool
	busy.Store(true)
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slots" {
			_, _ = w.Write([]byte("[{\"is_processing\":" + strconv.FormatBool(busy.Load()) + "}]"))
			return
		}
		_, _ = w.Write([]byte("{\"total_slots\":1,\"default_generation_settings\":{\"n_ctx\":32768}}"))
	}))
	defer fake.Close()
	u, _ := url.Parse(fake.URL)
	port, _ := strconv.Atoi(u.Port())
	settings := defaultLocalModelSettings()
	settings.Context = 32768
	p := localModelProfile{ID: localModelID(j.ID), DownloadID: j.ID, Name: "Test", Engine: "llama.cpp", Port: port, Settings: settings}
	if err := s.store(p); err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "app.db"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := server.New(server.Options{Store: db})
	defer srv.Close()
	var running atomic.Bool
	running.Store(true)
	var restarts atomic.Int32
	n := &modelLinesNode{
		p: &nodeProc{models: s.f.m}, srv: srv,
		pending: map[string]*pendingModelLines{}, errors: map[string]string{},
		mockRunning: &running,
	}
	n.mockRestart = func(_ context.Context, old, next localModelProfile) error {
		restarts.Add(1)
		if old.Settings.Context != next.Settings.Context {
			t.Error("total context changed")
		}
		return s.store(next)
	}
	id := "managed:" + p.ID
	change := server.ModelLinesChange{ID: id, Action: "split", Lines: 2, Confirm: true}
	if err := n.split(id, change); err != nil {
		t.Fatal(err)
	}
	if restarts.Load() != 0 {
		t.Fatal("restarted a busy single-line server")
	}
	if err := n.split(id, change); err == nil {
		t.Fatal("accepted a second pending change")
	}
	if err := n.split(id, server.ModelLinesChange{Action: "cancel"}); err != nil {
		t.Fatal(err)
	}
	if err := n.split(id, change); err != nil {
		t.Fatal(err)
	}
	busy.Store(false)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		n.mu.Lock()
		pending := n.pending[p.ID] != nil
		n.mu.Unlock()
		if !pending {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	got, _ := s.get(p.ID)
	if restarts.Load() != 1 || got.Settings.Parallel != 2 {
		t.Fatalf("restarts=%d parallel=%d", restarts.Load(), got.Settings.Parallel)
	}

	// A stopped server only saves the new setting.
	running.Store(false)
	if err := n.split(id, server.ModelLinesChange{ID: id, Action: "split", Lines: 4, Confirm: true, Revision: got.Revision}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.get(p.ID)
	if restarts.Load() != 1 || got.Settings.Parallel != 4 {
		t.Fatalf("stopped server: restarts=%d parallel=%d", restarts.Load(), got.Settings.Parallel)
	}
	if err := n.split(id, server.ModelLinesChange{ID: id, Action: "split", Lines: 3, Confirm: true, Revision: 0}); err == nil {
		t.Fatal("accepted a stale revision")
	}
}
