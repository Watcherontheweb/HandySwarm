package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"skeinworks/shim/pkg/bugreport"
	"strconv"
	"strings"
	"time"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/workers"
)

const (
	modelScanPath  = modelPrefix + "/scan"
	modelUsePath   = modelPrefix + "/scan/use"
	modelTestPath  = modelPrefix + "/scan/test"
	modelCheckPath = modelPrefix + "/scan/check"
)

// Common local model-server ports, in addition to the engine catalog defaults.
var commonModelPorts = []int{8080, 8000, 8001, 5000, 5001, 7860, 1337, 11434, 11435, 1234, 8010, 8011, 8012, 8013, 8081, 8090, 8888}

type foundModelServer struct {
	Name           string   `json:"name"`
	Endpoint       string   `json:"endpoint"`
	Prefix         string   `json:"api_path_prefix"`
	Models         []string `json:"models"`
	EngineID       string   `json:"engine_id,omitempty"`
	Selected       bool     `json:"selected,omitempty"`
	Port           int      `json:"port,omitempty"`
	Process        string   `json:"process,omitempty"`
	NeedsKey       bool     `json:"needs_key,omitempty"`
	HasStartupKey  bool     `json:"has_startup_key,omitempty"`
	StartupKeyFile string   `json:"startup_key_file,omitempty"`
	Unverified     bool     `json:"unverified,omitempty"`
}

func isLocalModelEndpoint(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "http" || u.User != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func parseManualModelAddress(raw string) (base, prefix string, err error) {
	bad := errors.New("Enter an address on this computer or your local network, for example http://127.0.0.1:8080.")
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", bad
	}
	if n, e := strconv.Atoi(s); e == nil {
		if n < 1 || n > 65535 {
			return "", "", bad
		}
		s = "127.0.0.1:" + s
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, e := url.Parse(s)
	if e != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", bad
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		if u.Port() != "" {
			u.Host = net.JoinHostPort("127.0.0.1", u.Port())
		} else {
			u.Host = "127.0.0.1"
		}
	}
	path := strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/models")
	u.Path = strings.TrimSuffix(path, "/v1")
	base = strings.TrimRight(u.String(), "/")
	if engines.ValidateLoopbackEndpoint(base) != nil || net.ParseIP(u.Hostname()) == nil {
		return "", "", bad
	}
	return base, "/v1", nil
}

func modelScanClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil, DisableKeepAlives: true,
			DialContext: (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// probeOpenAIModels accepts only a JSON model list, ignoring unrelated local web apps.
func probeOpenAIModels(ctx context.Context, base, prefix, key string, timeout time.Duration) (models, owners []string, ok bool) {
	if base == "" || engines.ValidateLoopbackEndpoint(base) != nil {
		return nil, nil, false
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, strings.TrimRight(base, "/")+prefix+"/models", nil)
	if err != nil {
		return nil, nil, false
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := modelScanClient(timeout).Do(req)
	if err != nil {
		return nil, nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, false
	}
	var body struct {
		Data *[]struct {
			ID      string `json:"id"`
			OwnedBy string `json:"owned_by"`
		} `json:"data"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&body) != nil || body.Data == nil {
		return nil, nil, false
	}
	models = []string{}
	for _, m := range *body.Data {
		if m.ID != "" {
			models = append(models, m.ID)
		}
		if m.OwnedBy != "" {
			owners = append(owners, strings.ToLower(m.OwnedBy))
		}
	}
	return models, owners, true
}

func detectedModelServerName(ctx context.Context, owners []string, base, fallback string) string {
	for _, o := range owners {
		switch {
		case strings.Contains(o, "llamacpp"), strings.Contains(o, "llama.cpp"):
			return "llama.cpp"
		case o == "vllm":
			return "vLLM"
		case strings.Contains(o, "lmstudio"), strings.Contains(o, "lm studio"):
			return "LM Studio"
		case strings.Contains(o, "kobold"):
			return "KoboldCpp"
		case strings.Contains(o, "sglang"):
			return "SGLang"
		}
	}
	u, _ := url.Parse(base)
	port := ""
	if u != nil {
		port = u.Port()
	}
	if port == "11434" || port == "11435" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/version", nil)
		if err == nil {
			if resp, err := modelScanClient(400 * time.Millisecond).Do(req); err == nil {
				defer resp.Body.Close()
				var v struct {
					Version string `json:"version"`
				}
				if resp.StatusCode == 200 && json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&v) == nil && v.Version != "" {
					return "Ollama"
				}
			}
		}
	}
	if fallback != "" {
		if fallback == "llama.cpp (llama-server)" {
			return "llama.cpp"
		}
		return fallback
	}
	switch port {
	case "1234":
		return "LM Studio"
	case "5001":
		return "KoboldCpp"
	case "1337":
		return "Jan"
	}
	return "OpenAI-compatible server"
}

func modelServerKey(base, prefix string) string {
	if prefix == "" {
		prefix = "/v1"
	}
	return workers.CanonicalEndpoint(workers.EngineEndpoint{Endpoint: base}) + "|" + prefix
}

func (m *modelWiring) engineForModelServer(base, prefix string) (engineStatus, bool) {
	_, list := m.engineStatuses()
	key := modelServerKey(base, prefix)
	var found engineStatus
	ok := false
	for _, e := range list {
		if m.enginePaid(e.ID) {
			continue
		}
		if modelServerKey(e.Endpoint, m.enginePrefix(e.ID)) == key {
			if e.Selected {
				return e, true
			}
			if !ok {
				found, ok = e, true
			}
		}
	}
	return found, ok
}

func (m *modelWiring) serveModelScan(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case modelScanPath, modelUsePath, modelTestPath, modelCheckPath:
	default:
		return false
	}
	raw, ok := m.engineAdminPost(w, r)
	if !ok {
		return true
	}
	failWith := func(status int, msg string) bool {
		bugreport.Problem("model server", "scan or connection check returned %d: %s", status, msg)
		writeBenchJSON(w, status, map[string]string{"error": msg})
		return true
	}
	if uid, via := guiBridgeUser(r); via {
		principal, _ := guiBridgePrincipal(r)
		if !m.flow().adult(principal, uid, true) {
			return failWith(http.StatusForbidden, "Only an adult owner or co-owner can download or manage models. Ask an adult for help.")
		}
	}
	var req struct {
		Address       string `json:"address,omitempty"`
		Engine        string `json:"engine,omitempty"`
		APIKey        string `json:"api_key,omitempty"`
		UseStartupKey bool   `json:"use_startup_key,omitempty"`
	}
	if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &req) != nil {
		return failWith(http.StatusBadRequest, "Malformed JSON body")
	}
	if r.URL.Path == modelScanPath {
		servers, warning := m.scanLocalModelsReport(r.Context(), commonModelPorts)
		writeBenchJSON(w, http.StatusOK, map[string]any{"servers": servers, "warning": warning})
		return true
	}

	if r.URL.Path == modelCheckPath || r.URL.Path == modelUsePath {
		base, prefix, err := parseManualModelAddress(req.Address)
		if err != nil {
			return failWith(http.StatusBadRequest, err.Error())
		}
		e, has := m.engineForModelServer(base, prefix)
		key := ""
		if has {
			key = m.engineAPIKey(e.ID)
		}
		supplied := strings.TrimSpace(req.APIKey)
		if req.UseStartupKey {
			supplied = startupKeyForAddress(r.Context(), base)
			if supplied == "" {
				return failWith(http.StatusConflict, "The key this server was started with is no longer available. Scan again or enter the key.")
			}
		}
		if supplied != "" {
			key = supplied
		}
		models, owners, ok := probeOpenAIModels(r.Context(), base, prefix, key, 2*time.Second)
		if !ok {
			client := modelScanClient(1500 * time.Millisecond)
			status, _, _ := scanGet(r.Context(), client, base+prefix+"/models", key)
			client.CloseIdleConnections()
			if scanNeedsKey(status) {
				if supplied != "" {
					return failWith(http.StatusBadRequest, "This model server did not accept that key. Check the key and try again.")
				}
				listeners, _ := listModelListeners(r.Context())
				f := foundModelServer{Name: "OpenAI-compatible server", Endpoint: base, Prefix: prefix, Models: []string{}, NeedsKey: true}
				u, _ := url.Parse(base)
				f.Port, _ = strconv.Atoi(u.Port())
				for _, l := range listeners {
					if l.Port == f.Port && l.PID != os.Getpid() {
						if n := listenerEngine(l); n != "" {
							f.Name = n
						}
						f.setStartupKey(l)
						break
					}
				}
				if r.URL.Path == modelCheckPath {
					writeBenchJSON(w, http.StatusOK, map[string]any{"servers": []foundModelServer{f}})
					return true
				}
				return failWith(http.StatusBadRequest, "Found a model server that needs a key. Enter the key and try again.")
			}
			return failWith(http.StatusBadRequest, "No compatible model server answered at this address.")
		}
		fallback := ""
		if has {
			fallback = e.Name
		}
		f := foundModelServer{Name: detectedModelServerName(r.Context(), owners, base, fallback), Endpoint: base, Prefix: prefix, Models: models}
		if u, err := url.Parse(base); err == nil {
			f.Port, _ = strconv.Atoi(u.Port())
		}
		if listeners, err := listModelListeners(r.Context()); err == nil {
			for _, l := range listeners {
				if l.Port == f.Port {
					if n := listenerEngine(l); n != "" {
						f.Name = n
						break
					}
				}
			}
		}
		if r.URL.Path == modelCheckPath {
			writeBenchJSON(w, http.StatusOK, map[string]any{"servers": []foundModelServer{f}})
			return true
		}
		if len(models) == 0 {
			return failWith(http.StatusConflict, "This server is running but has no models. Add a model to it or choose another server.")
		}
		if m.engineStore == nil {
			return failWith(http.StatusServiceUnavailable, "Model engines are not available here.")
		}
		id := e.ID
		if !has {
			sum := sha256.Sum256([]byte(modelServerKey(base, prefix)))
			id = "found-" + hex.EncodeToString(sum[:6])
			if existing, exists := m.engineStore.Find(id); exists && modelServerKey(existing.DefaultEndpoint, existing.APIPathPrefix) != modelServerKey(base, prefix) {
				return failWith(http.StatusConflict, "Another engine already uses this model server's identifier.")
			}
			saved, err := m.engineStore.PutCustom(engines.CustomEngine{ID: id, Name: f.Name, Endpoint: base, APIPathPrefix: prefix, Notes: "Found by scanning for existing model servers."})
			if err != nil {
				return failWith(http.StatusBadRequest, err.Error())
			}
			id = saved.ID
		}
		patch := engines.Patch{Selected: &id}
		if supplied != "" {
			patch.APIKeys = map[string]string{id: supplied}
		}
		if _, err := m.engineStore.Update(patch); err != nil {
			return failWith(http.StatusBadRequest, err.Error())
		}
		f.EngineID, f.Selected = id, true
		writeBenchJSON(w, http.StatusOK, f)
		return true
	}

	// Send a short test message to the chosen managed server or the selected engine.
	id, base, okEngine := m.resolveEngine(strings.TrimSpace(req.Engine))
	if !okEngine || base == "" {
		return failWith(http.StatusConflict, "No model server is selected.")
	}
	if m.enginePaid(id) {
		return failWith(http.StatusConflict, "The selected model server uses paid credits. Choose a local server to test it here.")
	}
	prefix, key := m.enginePrefix(id), m.engineAPIKey(id)
	models, _, ok := probeOpenAIModels(r.Context(), base, prefix, key, 3*time.Second)
	if !ok || len(models) == 0 {
		return failWith(http.StatusConflict, "The model server did not return any models. Wait for it to start and try again.")
	}
	payload, _ := json.Marshal(map[string]any{
		"model": models[0], "stream": false, "max_tokens": 128,
		"messages": []map[string]string{{"role": "user", "content": "Reply with a short greeting."}},
	})
	hreq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, strings.TrimRight(base, "/")+prefix+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return failWith(http.StatusBadRequest, err.Error())
	}
	hreq.Header.Set("Content-Type", "application/json")
	if key != "" {
		hreq.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := modelScanClient(90 * time.Second).Do(hreq)
	if err != nil {
		return failWith(http.StatusBadGateway, "The model server did not answer the test message. Try again.")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return failWith(http.StatusBadGateway, fmt.Sprintf("The model server answered the test message with HTTP %d.", resp.StatusCode))
	}
	var reply struct {
		Choices []struct {
			Message struct {
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
				Reasoning        string `json:"reasoning"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&reply) != nil || len(reply.Choices) == 0 {
		return failWith(http.StatusBadGateway, "The model server did not answer the test message. Try again.")
	}
	msg := reply.Choices[0].Message
	text := strings.TrimSpace(msg.Content)
	if text == "" && (msg.ReasoningContent != "" || msg.Reasoning != "") {
		text = "…"
	}
	if text == "" {
		return failWith(http.StatusBadGateway, "The model server did not answer the test message. Try again.")
	}
	if m.engineStore != nil && req.Engine != "" {
		if _, err := m.engineStore.Update(engines.Patch{Selected: &id}); err != nil {
			return failWith(http.StatusConflict, err.Error())
		}
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{"ok": true, "model": models[0], "reply": text, "engine": id})
	return true
}
