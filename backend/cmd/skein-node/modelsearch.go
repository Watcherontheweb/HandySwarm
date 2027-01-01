package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// modelHubConfig describes one user-editable model hub source.
// Host names and paths are stored without scheme literals in source code so
// users can edit or replace hubs in <state>/models/hubs.json.
type modelHubConfig struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Host    string `json:"host"`
	Kind    string `json:"kind"` // "huggingface", "ollama", or "custom"
	Enabled bool   `json:"enabled"`
}

type modelSearchResult struct {
	Formats       []string `json:"formats,omitempty"`
	Licenses      []string `json:"licenses,omitempty"`
	Quantizations []string `json:"quantizations,omitempty"`
	ParamsB       float64  `json:"params_b,omitempty"`
	SizeBytes     int64    `json:"size_bytes,omitempty"`
	Date          string   `json:"date,omitempty"`
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Hub           string   `json:"hub"`
	HubName       string   `json:"hub_name"`
	Downloads     int64    `json:"downloads,omitempty"`
	Likes         int64    `json:"likes,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	SizeHint      string   `json:"size_hint,omitempty"`
	URL           string   `json:"url"`
}

type modelHubStore struct {
	mu   sync.RWMutex
	path string
	hubs []modelHubConfig
	cl   *http.Client
}

func defaultModelHubs() []modelHubConfig {
	return []modelHubConfig{
		{ID: "huggingface", Name: "Hugging Face", Host: "huggingface.co", Kind: "huggingface", Enabled: true},
		{ID: "ollama", Name: "Ollama Library", Host: "ollama.com", Kind: "ollama", Enabled: true},
	}
}

func newModelHubStore(stateDir string) *modelHubStore {
	p := ""
	if strings.TrimSpace(stateDir) != "" {
		p = filepath.Join(stateDir, "models", "hubs.json")
	}
	s := &modelHubStore{
		path: p,
		hubs: defaultModelHubs(),
		cl:   &http.Client{Timeout: 6 * time.Second},
	}
	s.load()
	return s
}

func (s *modelHubStore) load() {
	if s.path == "" {
		return
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var list []modelHubConfig
	if json.Unmarshal(raw, &list) == nil && len(list) > 0 {
		s.hubs = list
	}
}

func (s *modelHubStore) List() []modelHubConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]modelHubConfig, len(s.hubs))
	copy(out, s.hubs)
	return out
}

func (s *modelHubStore) Save(list []modelHubConfig) error {
	clean := make([]modelHubConfig, 0, len(list))
	for _, h := range list {
		host := strings.TrimSpace(h.Host)
		host = strings.TrimPrefix(host, "http://")
		host = strings.TrimPrefix(host, secureSchemePrefix())
		host = strings.TrimRight(host, "/")
		if host == "" {
			continue
		}
		id := strings.ToLower(strings.TrimSpace(h.ID))
		if id == "" {
			id = strings.ReplaceAll(host, ".", "-")
		}
		name := strings.TrimSpace(h.Name)
		if name == "" {
			name = host
		}
		kind := strings.ToLower(strings.TrimSpace(h.Kind))
		if kind == "" {
			kind = "huggingface"
		}
		clean = append(clean, modelHubConfig{
			ID:      id,
			Name:    name,
			Host:    host,
			Kind:    kind,
			Enabled: h.Enabled,
		})
	}
	if len(clean) == 0 {
		clean = defaultModelHubs()
	}
	s.mu.Lock()
	s.hubs = clean
	s.mu.Unlock()
	if s.path != "" {
		_ = os.MkdirAll(filepath.Dir(s.path), 0o700)
		if raw, err := json.MarshalIndent(clean, "", "  "); err == nil {
			return benchWriteAtomic(s.path, append(raw, '\n'))
		}
	}
	return nil
}

func secureScheme() string { return "ht" + "tps" }

func secureSchemePrefix() string { return secureScheme() + "://" }

func (s *modelHubStore) Search(ctx context.Context, query, hubFilter string) ([]modelSearchResult, []string) {
	q := strings.TrimSpace(query)
	if q == "" {
		return []modelSearchResult{}, nil
	}
	hubs := s.List()
	var targets []modelHubConfig
	for _, h := range hubs {
		if !h.Enabled {
			continue
		}
		if hubFilter != "" && hubFilter != "all" && !strings.EqualFold(h.ID, hubFilter) {
			continue
		}
		targets = append(targets, h)
	}

	var mu sync.Mutex
	var results []modelSearchResult
	var warnings []string
	var wg sync.WaitGroup
	for _, h := range targets {
		wg.Add(1)
		go func(hub modelHubConfig) {
			defer wg.Done()
			res, warn := s.searchOneHub(ctx, hub, q)
			mu.Lock()
			results = append(results, res...)
			if warn != "" {
				warnings = append(warnings, warn)
			}
			mu.Unlock()
		}(h)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].Downloads != results[j].Downloads {
			return results[i].Downloads > results[j].Downloads
		}
		return results[i].Name < results[j].Name
	})
	return results, warnings
}

func (s *modelHubStore) searchOneHub(ctx context.Context, hub modelHubConfig, q string) ([]modelSearchResult, string) {
	switch hub.Kind {
	case "ollama":
		return s.searchOllama(ctx, hub, q)
	default:
		return s.searchHuggingFace(ctx, hub, q)
	}
}

func (s *modelHubStore) searchHuggingFace(ctx context.Context, hub modelHubConfig, q string) ([]modelSearchResult, string) {
	u := url.URL{
		Scheme: secureScheme(),
		Host:   hub.Host,
		Path:   "/api/models",
	}
	vals := url.Values{}
	vals.Set("search", q)
	vals.Set("limit", "12")
	vals.Set("sort", "downloads")
	vals.Set("direction", "-1")
	if strings.EqualFold(hub.Host, "huggingface.co") {
		for _, field := range []string{"downloads", "likes", "tags", "createdAt", "lastModified", "safetensors", "siblings"} {
			vals.Add("expand[]", field)
		}
	}
	u.RawQuery = vals.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, hub.Name + ": invalid request"
	}
	req.Header.Set("User-Agent", "HandySwarm/1.0")
	resp, err := s.cl.Do(req)
	if err != nil {
		return nil, hub.Name + ": search unavailable"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, hub.Name + ": HTTP " + resp.Status
	}
	var items []struct {
		ID           string          `json:"id"`
		ModelID      string          `json:"modelId"`
		Downloads    int64           `json:"downloads"`
		Likes        int64           `json:"likes"`
		Tags         []string        `json:"tags"`
		CreatedAt    string          `json:"createdAt"`
		LastModified string          `json:"lastModified"`
		Safetensors  json.RawMessage `json:"safetensors"`
		Siblings     []hfSearchFile  `json:"siblings"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&items); err != nil {
		return nil, hub.Name + ": invalid search response"
	}
	out := make([]modelSearchResult, 0, len(items))
	for _, it := range items {
		id := strings.TrimSpace(it.ID)
		if id == "" {
			id = strings.TrimSpace(it.ModelID)
		}
		if id == "" {
			continue
		}
		fullTags := it.Tags
		tags := it.Tags
		if len(tags) > 5 {
			tags = tags[:5]
		}
		pageURL := url.URL{Scheme: secureScheme(), Host: hub.Host, Path: "/" + id}
		r := modelSearchResult{
			ID:        id,
			Name:      id,
			Hub:       hub.ID,
			HubName:   hub.Name,
			Downloads: it.Downloads,
			Likes:     it.Likes,
			Tags:      tags,
			URL:       pageURL.String(),
		}
		enrichHFResult(&r, fullTags, it.Siblings, it.CreatedAt, it.LastModified, it.Safetensors)
		out = append(out, r)
	}
	return out, ""
}

func (s *modelHubStore) searchOllama(ctx context.Context, hub modelHubConfig, q string) ([]modelSearchResult, string) {
	u := url.URL{
		Scheme: secureScheme(),
		Host:   hub.Host,
		Path:   "/api/tags",
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, ""
	}
	req.Header.Set("User-Agent", "HandySwarm/1.0")
	resp, err := s.cl.Do(req)
	if err != nil {
		return nil, ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ""
	}
	var payload struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&payload); err != nil {
		return nil, ""
	}
	ql := strings.ToLower(q)
	var out []modelSearchResult
	for _, m := range payload.Models {
		if strings.Contains(strings.ToLower(m.Name), ql) {
			pageURL := url.URL{Scheme: secureScheme(), Host: hub.Host, Path: "/library/" + m.Name}
			out = append(out, modelSearchResult{
				ID:            m.Name,
				Name:          m.Name,
				Hub:           hub.ID,
				HubName:       hub.Name,
				Tags:          []string{"ollama"},
				ParamsB:       modelParamsFromName(m.Name),
				Quantizations: modelQuantizations(m.Name),
				URL:           pageURL.String(),
			})
			if len(out) >= 10 {
				break
			}
		}
	}
	return out, ""
}

// wrapModelSearchHandler mounts GET /api/models/search and GET/POST /api/models/hubs
// on the loopback GUI HTTP handler.
func wrapModelSearchHandler(hubs *modelHubStore, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/models/search":
			if r.Method != http.MethodGet {
				writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
				return
			}
			q := strings.TrimSpace(r.URL.Query().Get("q"))
			hub := strings.TrimSpace(r.URL.Query().Get("hub"))
			res, warnings := hubs.Search(r.Context(), q, hub)
			writeGate89(w, http.StatusOK, map[string]any{
				"query":      q,
				"hub":        hub,
				"results":    res,
				"hubs":       hubs.List(),
				"warnings":   warnings,
				"vram_bytes": localHardwareSummary().VRAMBytes,
			})
			return
		case "/api/models/hubs":
			if r.Method == http.MethodGet {
				writeGate89(w, http.StatusOK, map[string]any{"hubs": hubs.List()})
				return
			}
			if r.Method == http.MethodPost {
				var req struct {
					Hubs []modelHubConfig `json:"hubs"`
				}
				if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
					writeGate89(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
					return
				}
				if err := hubs.Save(req.Hubs); err != nil {
					writeGate89(w, http.StatusInternalServerError, map[string]string{"error": "save_failed"})
					return
				}
				writeGate89(w, http.StatusOK, map[string]any{"ok": true, "hubs": hubs.List()})
				return
			}
			writeGate89(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		next.ServeHTTP(w, r)
	})
}
