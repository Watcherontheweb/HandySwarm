package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"skeinworks/shim/internal/node/api"
)

const headlessPrefsFile = "headless-mode.json"

type headlessState struct {
	RunHeadless bool `json:"run_headless"`
}

type headlessStore struct {
	path string
	mu   sync.Mutex
}

func newHeadlessStore(stateDir string) *headlessStore {
	return &headlessStore{path: filepath.Join(stateDir, "gui", headlessPrefsFile)}
}

func (s *headlessStore) Get() headlessState {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.path)
	if err != nil {
		return headlessState{}
	}
	var st headlessState
	if err := json.Unmarshal(b, &st); err != nil {
		return headlessState{}
	}
	return st
}

func (s *headlessStore) Set(runHeadless bool) (headlessState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := headlessState{RunHeadless: runHeadless}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return st, err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return st, err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return st, err
	}
	return st, os.Rename(tmp, s.path)
}

func registerHeadless(p *nodeProc, stateDir string) {
	if p == nil || p.api == nil {
		return
	}
	st := newHeadlessStore(stateDir)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(st.Get())
		case http.MethodPut, http.MethodPost:
			var in headlessState
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
			if err := dec.Decode(&in); err != nil && !errors.Is(err, io.EOF) {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "malformed_json"})
				return
			}
			updated, err := st.Set(in.RunHeadless)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "headless_unwritable"})
				return
			}
			_ = json.NewEncoder(w).Encode(updated)
		default:
			w.Header().Set("Allow", "GET, PUT")
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	_ = api.Mount(p.api, "/v1/node/headless", handler)
	_ = api.Mount(p.api, "/v1/desktop/headless", handler)
}
