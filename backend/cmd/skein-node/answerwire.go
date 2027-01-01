package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/dock"
	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/server"
	"skeinworks/shim/internal/workers"
)

var customAnswerBusy sync.Map

func answerKey(kind, a, b string) string {
	if b == "" {
		return kind + ":" + url.PathEscape(a)
	}
	return kind + ":" + url.PathEscape(a) + "/" + url.PathEscape(b)
}

func answerHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func customAnswerText(a dock.CustomAgent, body []byte) []byte {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return body
	}
	m["stream"] = false
	if strings.TrimSpace(a.Instructions) != "" {
		if msgs, ok := m["messages"].([]any); ok && len(msgs) > 0 {
			if first, ok := msgs[0].(map[string]any); ok && first["role"] == "system" {
				c, _ := first["content"].(string)
				first["content"] = c + "\n\n" + a.Instructions
			}
		}
	}
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

func parseCustomAnswer(raw []byte) (string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return "", errors.New("custom agent returned no reply")
	}
	if text := intakeReplyText(raw); strings.TrimSpace(text) != "" {
		return text, nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) == nil {
		for _, k := range []string{"reply", "response", "content", "text", "output"} {
			if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
				return s, nil
			}
		}
		return "", errors.New("custom agent returned no reply")
	}
	return string(raw), nil
}

func customAnswerOption(p *nodeProc, store *dock.CustomAgentStore, a dock.CustomAgent) server.AnswerOption {
	key := a.ID
	_, busy := customAnswerBusy.Load(key)
	o := server.AnswerOption{ID: answerKey("custom", a.ID, ""), Group: "api", Label: a.Name, Busy: busy, AdminOnly: true, AdultOnly: true}
	if a.Mode == dock.CustomAgentModeCLI {
		if _, err := exec.LookPath(a.Command); err != nil {
			o.Unavailable = true
		}
	}
	o.Execution = &workers.AnswerExecution{Label: a.Name, Model: a.Name, Call: func(ctx context.Context, body []byte) (*http.Response, error) {
		current, ok := store.Get(key)
		if !ok {
			return nil, errors.New("custom agent was removed")
		}
		customAnswerBusy.Store(key, true)
		defer customAnswerBusy.Delete(key)
		cctx, cancel := context.WithTimeout(ctx, engines.ChatTimeout)
		defer cancel()
		payload := customAnswerText(current, body)
		var raw []byte
		switch current.Mode {
		case dock.CustomAgentModeHTTP:
			base, err := dock.ValidateLoopbackHTTPURL(current.Endpoint)
			if err != nil {
				return nil, err
			}
			target := base + "/"
			if prefix := strings.TrimRight(current.APIPathPrefix, "/"); prefix != "" {
				target = base + prefix + "/chat/completions"
			}
			req, err := http.NewRequestWithContext(cctx, http.MethodPost, target, bytes.NewReader(payload))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := answerHTTPClient(engines.ChatTimeout).Do(req)
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			raw, err = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			if err != nil {
				return nil, err
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return nil, fmt.Errorf("custom agent answered HTTP %d", resp.StatusCode)
			}
		case dock.CustomAgentModeCLI:
			if _, err := dock.ValidateCustomAgentConfig(dock.CustomAgentConfig{Name: current.Name, Mode: current.Mode, Command: current.Command, Args: current.Args, WorkDir: current.WorkDir}); err != nil {
				return nil, err
			}
			cmd := exec.CommandContext(cctx, current.Command, current.Args...)
			cmd.Dir = current.WorkDir
			cmd.Stdin = bytes.NewReader(payload)
			var stdout limitedAnswerBuffer
			cmd.Stdout = &stdout
			cmd.WaitDelay = 2 * time.Second
			if err := cmd.Run(); err != nil {
				return nil, fmt.Errorf("custom agent stopped: %w", err)
			}
			raw = stdout.buf.Bytes()
		default:
			return nil, errors.New("unknown custom agent connection")
		}
		text, err := parseCustomAnswer(raw)
		if err != nil {
			return nil, err
		}
		return workers.TextAnswerResponse(text), nil
	}}
	return o
}

type limitedAnswerBuffer struct{ buf bytes.Buffer }

func (b *limitedAnswerBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if room := (4 << 20) - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
		} else {
			b.buf.Write(p)
		}
	}
	return n, nil
}

func answerOptionsFor(p *nodeProc) func(context.Context) []server.AnswerOption {
	return func(ctx context.Context) []server.AnswerOption {
		var mu sync.Mutex
		var wg sync.WaitGroup
		var local, paired, apis []server.AnswerOption

		addLocal := func(id, name string, ep workers.EngineEndpoint, busy bool) {
			mu.Lock()
			local = append(local, server.AnswerOption{ID: id, Group: "local", Label: name, Busy: busy,
				Execution: &workers.AnswerExecution{Label: name, Endpoint: ep, Model: name}})
			mu.Unlock()
		}
		if p.models != nil {
			m := p.models
			managed := map[string]bool{}
			if srv := m.flow().servers(); srv != nil {
				for _, v := range srv.view() {
					managed[v.ID] = true
					v := v
					wg.Add(1)
					go func() {
						defer wg.Done()
						name := v.Name
						if name == "" {
							name = v.ID
						}
						model := v.Model
						ep := workers.EngineEndpoint{ID: v.ID, Endpoint: v.Endpoint, Prefix: "/v1"}
						busy := false
						if v.Status == "running" {
							busy = engines.ProbeSlotsBusy(ctx, v.Endpoint)
						}
						mu.Lock()
						local = append(local, server.AnswerOption{ID: answerKey("local", v.ID, model), Group: "local", Label: name, Busy: busy, Unavailable: v.Status != "running",
							Execution: &workers.AnswerExecution{Label: name, Endpoint: ep, Model: model}})
						mu.Unlock()
					}()
				}
			}
			_, list := m.engineStatuses()
			for _, e := range list {
				if managed[e.ID] || e.Endpoint == "" {
					continue
				}
				e := e
				isAPI := e.Custom || e.ID == engines.IDOpenRouter || m.enginePaid(e.ID) || engines.ExternalEndpoint(e.Endpoint)
				ep := workers.EngineEndpoint{ID: e.ID, Endpoint: e.Endpoint, Prefix: m.enginePrefix(e.ID), APIKey: m.engineAPIKey(e.ID), Paid: m.enginePaid(e.ID)}
				if isAPI {
					if e.ID == engines.IDCustom && e.Override == "" {
						continue
					}
					if e.ID == engines.IDOpenRouter && ep.APIKey == "" {
						continue
					}
					apis = append(apis, server.AnswerOption{ID: answerKey("api", e.ID, ""), Group: "api", Label: e.Name, Paid: ep.Paid,
						AdultOnly: engines.ExternalEndpoint(e.Endpoint),
						Execution: &workers.AnswerExecution{Label: e.Name, Endpoint: ep}})
					continue
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					models, err := engines.ListModelsPrefixWithKey(ctx, ep.Endpoint, ep.Prefix, ep.APIKey, 1200*time.Millisecond)
					if err != nil {
						return
					}
					busy := engines.ProbeSlotsBusy(ctx, ep.Endpoint)
					for i, name := range models {
						if i >= 30 {
							break
						}
						addLocal(answerKey("local", e.ID, name), name, ep, busy)
					}
				}()
			}
		}
		if p.lanPeer != nil {
			for _, peer := range p.lanPeer.PairedPeers() {
				peer := peer
				wg.Add(1)
				go func() {
					defer wg.Done()
					pctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
					st, err := p.lanPeer.ProbePeer(pctx, peer)
					cancel()
					machine := peer.DisplayName
					if machine == "" {
						machine = peer.NodeID
					}
					if err != nil {
						return
					}
					for _, name := range st.Model.Models {
						name := name
						label := name + " (" + machine + ")"
						ex := &workers.AnswerExecution{Label: label, Model: name, Call: func(ctx context.Context, body []byte) (*http.Response, error) {
							if p.lanPeer == nil {
								return nil, errors.New("paired computer not reachable")
							}
							for _, current := range p.lanPeer.PairedPeers() {
								if current.NodeID != peer.NodeID {
									continue
								}
								u := "http://" + strings.TrimPrefix(strings.TrimRight(current.Addr, "/"), "http://") + "/lan/v1/chat"
								req, err := p.lanPeer.newSignedRequest(ctx, http.MethodPost, u, bytes.NewReader(body))
								if err != nil {
									return nil, err
								}
								req.Header.Set("Content-Type", "application/json")
								req.Header.Set("Accept", "text/event-stream, application/json")
								resp, err := (&http.Client{Timeout: engines.ChatTimeout}).Do(req)
								if err != nil {
									return nil, err
								}
								if resp.StatusCode != http.StatusOK {
									resp.Body.Close()
									return nil, fmt.Errorf("paired computer answered HTTP %d", resp.StatusCode)
								}
								return resp, nil
							}
							return nil, errors.New("paired computer not reachable")
						}}
						mu.Lock()
						paired = append(paired, server.AnswerOption{ID: answerKey("peer", peer.NodeID, name), Group: "paired", Label: label, Busy: st.EngineBusy, Execution: ex})
						mu.Unlock()
					}
				}()
			}
		}
		wg.Wait()
		if p.dock != nil && p.dock.customAgents != nil {
			for _, a := range p.dock.customAgents.List() {
				apis = append(apis, customAnswerOption(p, p.dock.customAgents, a))
			}
		}
		sortAnswers(local)
		sortAnswers(paired)
		out := append([]server.AnswerOption{}, local...)
		out = append(out, paired...)
		return append(out, apis...)
	}
}

func sortAnswers(list []server.AnswerOption) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Label == list[j].Label {
			return list[i].ID < list[j].ID
		}
		return list[i].Label < list[j].Label
	})
}
