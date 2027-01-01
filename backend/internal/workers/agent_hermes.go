package workers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/engines"
)

// DefaultHermesAddress is where Hermes serves its OpenAI-compatible API when
// the user turns that platform on (API_SERVER_ENABLED in Hermes).
const DefaultHermesAddress = "http://127.0.0.1:8642"

type hermesLink struct {
	Address string `json:"address,omitempty"`
	APIKey  string `json:"api_key,omitempty"`
}

// HermesHTTP answers a bot's chats through a running Hermes agent. HandySwarm
// does not start Hermes: the user runs Hermes (with its API server turned on)
// and tells HandySwarm where it is. Hermes keeps its own memory per chat.
type HermesHTTP struct {
	path string

	mu      sync.Mutex
	link    hermesLink
	running map[string]context.CancelFunc
	timeout time.Duration
}

// NewHermesHTTP loads the saved address (if any) from path. An empty path keeps
// settings in memory only.
func NewHermesHTTP(path string) *HermesHTTP {
	h := &HermesHTTP{path: path, running: map[string]context.CancelFunc{}, timeout: 20 * time.Minute}
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			var all map[string]hermesLink
			if json.Unmarshal(b, &all) == nil {
				h.link = all[AgentHermes]
			}
		}
	}
	return h
}

func (h *HermesHTTP) Name() string { return "hermes" }

func (h *HermesHTTP) address() (string, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := strings.TrimRight(strings.TrimSpace(h.link.Address), "/")
	if a == "" {
		a = DefaultHermesAddress
	}
	return a, h.link.APIKey
}

// SetAddress saves where Hermes listens. Only loopback or private-network
// addresses are accepted. An empty apiKey keeps the saved key; an empty
// address restores the default.
func (h *HermesHTTP) SetAddress(address, apiKey string) error {
	address = strings.TrimRight(strings.TrimSpace(address), "/")
	if address != "" {
		if !strings.HasPrefix(address, "http://") && !strings.HasPrefix(address, "https://") {
			return errors.New("the address must start with http://")
		}
		address = strings.TrimSuffix(address, "/v1")
		if err := engines.ValidateLoopbackEndpoint(address); err != nil {
			return errors.New("Hermes must be on this computer or your home network")
		}
	}
	h.mu.Lock()
	h.link.Address = address
	if k := strings.TrimSpace(apiKey); k != "" {
		h.link.APIKey = k
	}
	snapshot := h.link
	h.mu.Unlock()
	return h.save(snapshot)
}

func (h *HermesHTTP) save(l hermesLink) error {
	if h.path == "" {
		return nil
	}
	all := map[string]hermesLink{}
	if b, err := os.ReadFile(h.path); err == nil {
		_ = json.Unmarshal(b, &all)
	}
	all[AgentHermes] = l
	raw, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(h.path), 0o700); err != nil {
		return err
	}
	tmp := h.path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, 10), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, h.path)
}

var agentHTTPClient = &http.Client{Transport: &http.Transport{Proxy: nil}}

func hermesGet(ctx context.Context, base, key, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return nil, err
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	return agentHTTPClient.Do(req)
}

// Status asks Hermes for its model list, which proves it is up and the key works.
func (h *HermesHTTP) Status(ctx context.Context) AgentStatus {
	addr, key := h.address()
	st := AgentStatus{Address: addr, Configurable: true}
	if err := engines.ValidateLoopbackEndpoint(addr); err != nil {
		st.Detail = "The saved Hermes address isn't on this computer or your home network."
		return st
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resp, err := hermesGet(cctx, addr, key, "/v1/models")
	if err != nil {
		st.Detail = "Can't reach Hermes at " + addr + ". Start Hermes with its API server turned on (API_SERVER_ENABLED, plus a key of 16+ characters), or change the address."
		return st
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusOK:
		st.Connected, st.Detail = true, "Hermes answered at "+addr+"."
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		st.Detail = "Hermes is running at " + addr + " but rejected the key. Enter the key from its API_SERVER_KEY setting."
	default:
		st.Detail = fmt.Sprintf("Hermes at %s answered with an unexpected status (%d).", addr, resp.StatusCode)
	}
	return st
}

func (h *HermesHTTP) Health(ctx context.Context) Health {
	st := h.Status(ctx)
	h.mu.Lock()
	n := len(h.running)
	h.mu.Unlock()
	return Health{Adapter: h.Name(), OK: st.Connected, Workers: 1, Queue: n, Detail: st.Detail}
}

func (h *HermesHTTP) Cancel(_ context.Context, jobID string) error {
	h.mu.Lock()
	c := h.running[jobID]
	h.mu.Unlock()
	if c == nil {
		return fmt.Errorf("job %s is not running", jobID)
	}
	c()
	return nil
}

// hermesSessionID gives every bot-and-chat pair its own Hermes conversation.
func hermesSessionID(botID, channelID string) string {
	sum := sha256.Sum256([]byte(botID + "|" + channelID))
	return "handyswarm-" + hex.EncodeToString(sum[:10])
}

func ownerContext(req JobRequest) string {
	var b strings.Builder
	if d := strings.TrimSpace(req.Directives); d != "" {
		b.WriteString("Directives from the owner:\n")
		b.WriteString(d)
	}
	if sf := strings.TrimSpace(req.SoulFile); sf != "" {
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString("Personality:\n")
		b.WriteString(sf)
	}
	return b.String()
}

func (h *HermesHTTP) Dispatch(ctx context.Context, req JobRequest) (<-chan Event, error) {
	jobCtx, cancel := context.WithTimeout(ctx, h.timeout)
	h.mu.Lock()
	if _, dup := h.running[req.JobID]; dup {
		h.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("job %s is already running", req.JobID)
	}
	h.running[req.JobID] = cancel
	h.mu.Unlock()
	out := make(chan Event, 16)
	go func() {
		defer close(out)
		defer func() {
			h.mu.Lock()
			delete(h.running, req.JobID)
			h.mu.Unlock()
			cancel()
		}()
		send := func(e Event) bool {
			select {
			case out <- e:
				return true
			case <-ctx.Done():
				return false
			}
		}
		fail := func(msg string) {
			send(Event{Type: EvChunk, Text: msg, Phase: "error"})
			send(Event{Type: EvFailed, Phase: "failed", Error: msg})
		}
		addr, key := h.address()
		if err := engines.ValidateLoopbackEndpoint(addr); err != nil {
			send(Event{Type: EvStarted, Worker: "hermes", Phase: "error"})
			fail("The saved Hermes address isn't on this computer or your home network, so I won't send anything to it.")
			return
		}
		if !send(Event{Type: EvStarted, Worker: "hermes", Model: "hermes", Phase: "thinking", Progress: 0.1}) {
			return
		}
		msgs := []chatCompletionMsg{}
		if oc := ownerContext(req); oc != "" {
			msgs = append(msgs, chatCompletionMsg{Role: "system", Content: oc})
		}
		msgs = append(msgs, chatCompletionMsg{Role: "user", Content: req.Prompt})
		body, _ := json.Marshal(chatCompletionReq{Model: "hermes-agent", Messages: msgs, Stream: true})
		hreq, err := http.NewRequestWithContext(jobCtx, http.MethodPost, addr+"/v1/chat/completions", bytes.NewReader(body))
		if err != nil {
			fail("Could not prepare the request to Hermes.")
			return
		}
		hreq.Header.Set("Content-Type", "application/json")
		hreq.Header.Set("Accept", "text/event-stream, application/json")
		hreq.Header.Set("X-Hermes-Session-Id", hermesSessionID(req.AgentID, req.ChannelID))
		if key != "" {
			hreq.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := agentHTTPClient.Do(hreq)
		if err != nil {
			if jobCtx.Err() != nil && ctx.Err() == nil {
				send(Event{Type: EvCanceled, Phase: "canceled"})
				return
			}
			fail("I couldn't reach Hermes at " + addr + ". Make sure Hermes is running with its API server turned on, then try again.")
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			fail("Hermes rejected the key. Open this bot's settings and enter the key from Hermes' API_SERVER_KEY setting.")
			return
		}
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			fail(fmt.Sprintf("Hermes couldn't answer that (status %d). %s", resp.StatusCode, strings.TrimSpace(shortenErr(raw))))
			return
		}
		var n int
		var wrote bool
		streamErr := engines.ReadChatStream(jobCtx, resp, func(tok string) error {
			if tok == "" {
				return nil
			}
			wrote = true
			n++
			if !send(Event{Type: EvChunk, Text: tok, Model: "hermes", Phase: "writing", Progress: 0.6, TokensOut: n}) {
				return context.Canceled
			}
			return nil
		})
		if streamErr != nil {
			if jobCtx.Err() != nil && ctx.Err() == nil {
				send(Event{Type: EvCanceled, Phase: "canceled"})
				return
			}
			if !wrote {
				send(Event{Type: EvChunk, Text: "Lost the connection to Hermes while it was answering.", Phase: "error"})
			}
			send(Event{Type: EvFailed, Phase: "failed", Error: streamErr.Error()})
			return
		}
		if !wrote {
			fail("Hermes returned an empty reply. Try sending your message again.")
			return
		}
		send(Event{Type: EvDone, Phase: "done", Model: "hermes", Progress: 1, TokensIn: len(strings.Fields(req.Prompt)) * 2, TokensOut: n})
	}()
	return out, nil
}

// shortenErr pulls the message out of an OpenAI-style error body, or trims raw text.
func shortenErr(raw []byte) string {
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil && e.Error.Message != "" {
		return Shorten(e.Error.Message, 200)
	}
	return Shorten(string(raw), 200)
}
