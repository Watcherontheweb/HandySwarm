package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"skeinworks/shim/pkg/bugreport"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/engines"
)

type scanCandidate struct {
	base, prefix, fallback, key string
	listener                    listeningModelPort
}

func scanGet(ctx context.Context, c *http.Client, address, key string) (int, []byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 900*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, address, nil)
	if err != nil {
		return 0, nil, err
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, body, nil
}

func scanNeedsKey(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

func probeScanCandidate(ctx context.Context, client *http.Client, c scanCandidate) *foundModelServer {
	known := listenerEngine(c.listener)
	f := &foundModelServer{
		Name: known, Endpoint: c.base, Prefix: c.prefix, Models: []string{},
		Process: scanBaseName(c.listener.Process),
	}
	if f.Name == "" {
		f.Name = c.fallback
	}
	if f.Name == "" {
		f.Name = "OpenAI-compatible server"
	}
	status, body, err := scanGet(ctx, client, c.base+c.prefix+"/models", c.key)
	if err != nil {
		if known != "" {
			f.Unverified = true
			return f
		}
		return nil
	}
	if status == http.StatusOK {
		var list struct {
			Data *[]struct {
				ID      string `json:"id"`
				OwnedBy string `json:"owned_by"`
			} `json:"data"`
		}
		if json.Unmarshal(body, &list) == nil && list.Data != nil {
			var owners []string
			for _, m := range *list.Data {
				if m.ID != "" {
					f.Models = append(f.Models, m.ID)
				}
				if m.OwnedBy != "" {
					owners = append(owners, strings.ToLower(m.OwnedBy))
				}
			}
			if known == "" {
				f.Name = detectedModelServerName(ctx, owners, c.base, c.fallback)
			}
			return f
		}
	}
	if scanNeedsKey(status) {
		f.NeedsKey = true
		f.setStartupKey(c.listener)
		return f
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed || status == http.StatusBadRequest || status == http.StatusOK || known != "" || status == http.StatusServiceUnavailable {
		_, props, perr := scanGet(ctx, client, c.base+"/props", c.key)
		if perr == nil {
			var p map[string]json.RawMessage
			if json.Unmarshal(props, &p) == nil {
				if _, a := p["default_generation_settings"]; a {
					f.Name = "llama-server"
					f.Unverified = true
					return f
				}
			}
		}
		hstatus, health, herr := scanGet(ctx, client, c.base+"/health", c.key)
		if herr == nil && known == "" {
			var h map[string]any
			if json.Unmarshal(health, &h) == nil {
				// llama-server reports this while a model is still loading.
				if e, ok := h["error"].(map[string]any); ok && hstatus == http.StatusServiceUnavailable && e["message"] == "Loading model" {
					f.Name = "llama-server"
					f.Unverified = true
					return f
				}
			}
		}
	}
	if known != "" {
		f.Unverified = true
		return f
	}
	return nil
}

func scanEndpointKey(base, prefix string) string {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return modelServerKey(base, prefix)
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" {
		h = "127.0.0.1"
	}
	p := u.Port()
	if p == "" {
		p = "80"
	}
	if prefix == "" {
		prefix = "/v1"
	}
	return net.JoinHostPort(h, p) + strings.TrimRight(u.Path, "/") + "|" + prefix
}

func (m *modelWiring) scanLocalModels(ctx context.Context, extraPorts []int) []foundModelServer {
	out, _ := m.scanLocalModelsReport(ctx, extraPorts)
	return out
}

func (m *modelWiring) scanLocalModelsReport(ctx context.Context, extraPorts []int) ([]foundModelServer, string) {
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	listeners, discoveryErr := listModelListeners(cctx)
	warning := ""
	if discoveryErr != nil {
		warning = "Could not list all running programs on this computer. Only common model-server addresses were checked."
	}

	byPort := map[int]listeningModelPort{}
	for _, l := range listeners {
		old, exists := byPort[l.Port]
		if !exists ||
			(listenerEngine(old) == "" && listenerEngine(l) != "") ||
			(listenerEngine(old) == listenerEngine(l) && old.Host == "::1" && l.Host == "127.0.0.1") {
			byPort[l.Port] = l
		}
	}

	seen := map[string]bool{}
	self := os.Getpid()
	var list []scanCandidate
	portNumber := func(base string) int {
		u, err := url.Parse(base)
		if err != nil {
			return 0
		}
		if u.Port() == "" {
			return 80
		}
		p, _ := strconv.Atoi(u.Port())
		return p
	}
	add := func(base, prefix, fallback, key string, listener listeningModelPort) {
		base = strings.TrimRight(strings.TrimSpace(base), "/")
		if prefix == "" {
			prefix = "/v1"
		}
		if base == "" || engines.ValidateLoopbackEndpoint(base) != nil {
			return
		}
		if listener.Host == "" {
			if l, ok := byPort[portNumber(base)]; ok {
				listener = l
			}
		}
		if listener.PID == self && !isLocalTestScan {
			return
		}
		k := scanEndpointKey(base, prefix)
		if !seen[k] {
			seen[k] = true
			list = append(list, scanCandidate{base: base, prefix: prefix, fallback: fallback, key: key, listener: listener})
		}
	}

	// Saved servers, including protected ones that do not answer without a key.
	_, statuses := m.engineStatuses()
	for _, e := range statuses {
		if m.enginePaid(e.ID) || !isLocalModelEndpoint(e.Endpoint) {
			continue
		}
		prefix := e.APIPathPrefix
		if prefix == "" {
			prefix = m.enginePrefix(e.ID)
		}
		if exists := e; exists.Endpoint != "" {
			k := scanEndpointKey(e.Endpoint, prefix)
			if seen[k] {
				continue
			}
			selected, ok := m.engineForModelServer(e.Endpoint, prefix)
			if ok {
				e = selected
			}
			add(e.Endpoint, prefix, "", m.engineAPIKey(e.ID), byPort[portNumber(e.Endpoint)])
		}
	}
	s := m.flow().servers()
	s.mu.Lock()
	profiles := s.copiesLocked()
	s.mu.Unlock()
	for _, p := range profiles {
		if s.active(p.ID) {
			add(p.endpoint(), "/v1", p.Name, "", byPort[portNumber(p.endpoint())])
		}
	}

	addListeners := func(knownOnly bool) {
		for _, l := range listeners {
			if (listenerEngine(l) != "") != knownOnly {
				continue
			}
			// Dual-stack servers listen on both IPv4 and IPv6.
			skip := false
			for _, old := range list {
				if portNumber(old.base) != l.Port {
					continue
				}
				u, _ := url.Parse(old.base)
				if u == nil {
					continue
				}
				h := u.Hostname()
				oldLoop := h == "localhost" || (net.ParseIP(h) != nil && net.ParseIP(h).IsLoopback())
				newIP := net.ParseIP(l.Host)
				if oldLoop && newIP != nil && newIP.IsLoopback() &&
					(old.listener.PID == 0 || l.PID == 0 || old.listener.PID == l.PID) {
					skip = true
					break
				}
			}
			if !skip {
				add(listenerBase(l), "/v1", "", "", l)
			}
		}
	}
	addListeners(true)
	addListeners(false)

	// Keep the previous common-port checks as a fallback, and support explicit test ports.
	for _, port := range extraPorts {
		l, live := byPort[port]
		if discoveryErr == nil && !live && isCommonScanList(extraPorts) {
			continue
		}
		if live && l.Host == "::1" {
			duplicate := false
			for _, old := range list {
				if portNumber(old.base) == port {
					duplicate = true
					break
				}
			}
			if duplicate {
				continue
			}
		}
		add("http://127.0.0.1:"+strconv.Itoa(port), "/v1", "", "", l)
	}
	sort.SliceStable(list, func(i, j int) bool {
		return listenerEngine(list[i].listener) != "" && listenerEngine(list[j].listener) == ""
	})

	client := modelScanClient(1200 * time.Millisecond)
	defer client.CloseIdleConnections()
	results := make([]*foundModelServer, len(list))
	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := 16
	if len(list) < workers {
		workers = len(list)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if cctx.Err() == nil {
					results[i] = probeScanCandidate(cctx, client, list[i])
				}
			}
		}()
	}
send:
	for i := range list {
		select {
		case jobs <- i:
		case <-cctx.Done():
			break send
		}
	}
	close(jobs)
	wg.Wait()

	out := []foundModelServer{}
	for i, r := range results {
		c := list[i]
		if r == nil && cctx.Err() != nil && listenerEngine(c.listener) != "" {
			r = &foundModelServer{Name: listenerEngine(c.listener), Endpoint: c.base, Prefix: c.prefix, Models: []string{}, Process: scanBaseName(c.listener.Process), Unverified: true}
		}
		if r == nil {
			continue
		}
		if e, has := m.engineForModelServer(c.base, c.prefix); has {
			r.EngineID, r.Selected = e.ID, e.Selected
		}
		r.Port = portNumber(c.base)
		out = append(out, *r)
	}
	if cctx.Err() != nil {
		warning = "The scan stopped before checking every address. Scan again or enter the server address manually."
	}
	rank := func(f foundModelServer) int {
		if !f.NeedsKey && !f.Unverified {
			return 0
		}
		if f.Name != "OpenAI-compatible server" || f.HasStartupKey || f.EngineID != "" {
			return 1
		}
		return 2
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rank(out[i]) != rank(out[j]) {
			return rank(out[i]) < rank(out[j])
		}
		return out[i].Port < out[j].Port
	})
	if bugreport.RecordingEnabled() {
		var found []string
		for _, f := range out {
			found = append(found, fmt.Sprintf("%s: %d models, needs key=%t", f.Name, len(f.Models), f.NeedsKey))
		}
		bugreport.Debug("scan", "checked %d addresses; found %d model servers [%s]; warning=%s", len(list), len(out), strings.Join(found, "; "), warning)
	}
	return out, warning
}

var isLocalTestScan = false

func isCommonScanList(ports []int) bool {
	return len(ports) > 0 && len(ports) == len(commonModelPorts) && &ports[0] == &commonModelPorts[0]
}

func startupKeyForAddress(ctx context.Context, base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	port, _ := strconv.Atoi(u.Port())
	listeners, err := listModelListeners(ctx)
	if err != nil {
		return ""
	}
	h := u.Hostname()
	for _, l := range listeners {
		if l.Port != port || l.PID == os.Getpid() {
			continue
		}
		if l.Host == h || ((h == "localhost" || net.ParseIP(h) != nil && net.ParseIP(h).IsLoopback()) && net.ParseIP(l.Host) != nil && net.ParseIP(l.Host).IsLoopback()) {
			if k := startupKeyFromListener(l).key; k != "" {
				return k
			}
		}
	}
	return ""
}
