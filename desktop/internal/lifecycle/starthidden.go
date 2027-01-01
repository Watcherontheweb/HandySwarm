package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// StartHiddenPath is served only by the native desktop shell. A plain browser
// talks to the node, which does not serve it.
const StartHiddenPath = "/__skein_desktop/start-hidden"

// StartHiddenSettings reads and writes the desktop shell's saved startup choice.
type StartHiddenSettings struct {
	mu     sync.Mutex
	path   string
	ctrl   *Controller
	get    func(context.Context) (NodeSettings, error)
	enable func(context.Context, bool) error
	// backgroundSaved is set after this setting turns background mode on, so
	// periodic syncs do not fall back to the config read at launch.
	backgroundSaved bool
}

type startHiddenAnswer struct {
	Desktop     bool `json:"desktop"`
	StartHidden bool `json:"start_hidden"`
	Background  bool `json:"background_mode"`
}

func NewStartHiddenSettings(path string, ctrl *Controller, node *NodeClient) *StartHiddenSettings {
	s := &StartHiddenSettings{path: path, ctrl: ctrl}
	if node != nil {
		s.get = node.GetSettings
		s.enable = func(ctx context.Context, on bool) error {
			_, err := node.PutSettings(ctx, &on, nil)
			return err
		}
	}
	return s
}

// Sync applies a periodic settings sync with the current saved background mode.
func (s *StartHiddenSettings) Sync(ctx context.Context, cfg Config, node *NodeClient) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.backgroundSaved {
		on := true
		cfg.BackgroundMode = &on
	}
	e, err := SyncSettings(ctx, cfg, node)
	if err != nil {
		return err
	}
	s.ctrl.SetPolicy(e.Policy)
	return nil
}

func startHiddenError(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

// SaveStartHidden changes only start_hidden (and background_mode when enabling
// it), preserving every other value in the settings file.
func SaveStartHidden(path string, hidden, enableBackground bool) error {
	if _, err := LoadConfig(path); err != nil {
		return err
	}
	doc := map[string]json.RawMessage{}
	mode := os.FileMode(0o600)
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &doc); err != nil {
			return err
		}
		if st, err := os.Stat(path); err == nil {
			mode = st.Mode().Perm()
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return err
	}
	if doc == nil {
		doc = map[string]json.RawMessage{}
	}
	doc["start_hidden"], _ = json.Marshal(hidden)
	if enableBackground {
		doc["background_mode"] = json.RawMessage("true")
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".desktop-settings-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(append(out, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (s *StartHiddenSettings) answer(w http.ResponseWriter, c Config) {
	_ = json.NewEncoder(w).Encode(startHiddenAnswer{Desktop: true, StartHidden: c.StartHidden, Background: s.ctrl.TrayVisible()})
}

func (s *StartHiddenSettings) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != StartHiddenPath {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			startHiddenError(w, http.StatusForbidden, "cross_site")
			return
		}
		switch r.Method {
		case http.MethodGet:
			s.mu.Lock()
			defer s.mu.Unlock()
			c, err := LoadConfig(s.path)
			if err != nil {
				startHiddenError(w, http.StatusInternalServerError, "settings_unreadable")
				return
			}
			s.answer(w, c)
		case http.MethodPost, http.MethodPut:
			if r.Header.Get(desktopHeader) != "1" {
				startHiddenError(w, http.StatusForbidden, "missing_desktop_header")
				return
			}
			var in struct {
				StartHidden *bool `json:"start_hidden"`
			}
			dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&in); err != nil || in.StartHidden == nil {
				startHiddenError(w, http.StatusBadRequest, "malformed_json")
				return
			}
			if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
				startHiddenError(w, http.StatusBadRequest, "malformed_json")
				return
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			c, err := LoadConfig(s.path)
			if err != nil {
				startHiddenError(w, http.StatusInternalServerError, "settings_unreadable")
				return
			}
			hidden := *in.StartHidden
			enableBackground := false
			clearNodeOverride := false
			ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
			defer cancel()
			if hidden {
				var ns *NodeSettings
				if s.get != nil {
					n, getErr := s.get(ctx)
					if getErr != nil {
						startHiddenError(w, http.StatusServiceUnavailable, "node_unavailable")
						return
					}
					ns = &n
				}
				eff := ResolveSettings(c, ns)
				if ns != nil && ns.BackgroundMode == "off" {
					startHiddenError(w, http.StatusConflict, "background_disabled")
					return
				}
				if !eff.Policy.Background {
					enableBackground = true
				}
				if ns != nil && ns.CloseToTray != nil && !*ns.CloseToTray && ns.BackgroundMode != "on" {
					clearNodeOverride = true
					enableBackground = true
				}
			}
			if clearNodeOverride {
				if err := s.enable(ctx, true); err != nil {
					startHiddenError(w, http.StatusInternalServerError, "settings_unwritable")
					return
				}
			}
			if err := SaveStartHidden(s.path, hidden, enableBackground); err != nil {
				if clearNodeOverride {
					_ = s.enable(ctx, false)
				}
				startHiddenError(w, http.StatusInternalServerError, "settings_unwritable")
				return
			}
			if enableBackground {
				s.backgroundSaved = true
				p := s.ctrl.Policy()
				p.Background = true
				s.ctrl.SetPolicy(p)
			}
			c.StartHidden = hidden
			s.answer(w, c)
		default:
			w.Header().Set("Allow", "GET, POST, PUT")
			startHiddenError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		}
	})
}
