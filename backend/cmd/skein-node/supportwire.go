package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/server"
	"skeinworks/shim/pkg/bugreport"
)

func wireSupportInventory(p *nodeProc) {
	server.SetSupportInventory(func(ctx context.Context) []server.SupportMachine {
		var tasks []func() server.SupportMachine
		if p.models != nil {
			_, statuses := p.models.engineStatuses()
			seen := map[string]bool{}
			for _, e := range statuses {
				e := e
				ep := strings.TrimSpace(e.Endpoint)
				// Only include configured engines, not every engine in the catalog.
				if ep == "" || !(e.Selected || e.Override != "" || e.Custom) || seen[ep] {
					continue
				}
				seen[ep] = true
				if len(tasks) >= 12 {
					break
				}
				key := p.models.engineAPIKey(e.ID)
				if key == "" && p.models.engineStore != nil {
					for _, c := range p.models.engineStore.Get().CustomEngines {
						if c.ID == e.ID {
							key = c.APIKey
						}
					}
				}
				prefix := p.models.enginePrefix(e.ID)
				external := p.models.enginePaid(e.ID) || engines.ExternalEndpoint(ep)
				tasks = append(tasks, func() server.SupportMachine {
					kind := "Configured engine " + e.ID
					if e.Selected {
						kind += " (selected)"
					}
					if external {
						return server.SupportMachine{Kind: kind, Status: "external or paid provider; not checked"}
					}
					models, err := engines.ListModelsPrefixWithKey(ctx, ep, prefix, key, 1200*time.Millisecond)
					if err != nil {
						return server.SupportMachine{Kind: kind, Status: "unavailable", Detail: err.Error()}
					}
					if len(models) > 10 {
						models = models[:10]
					}
					return server.SupportMachine{Kind: kind, Status: "healthy", Model: strings.Join(models, ", ")}
				})
			}
			if flow := p.models.flow(); flow != nil {
				if servers := flow.servers(); servers != nil {
					for i, v := range servers.view() {
						if i >= 12 {
							break
						}
						v := v
						tasks = append(tasks, func() server.SupportMachine {
							detail := v.Error
							if logs := bugreport.ExtractWarnings("engine", v.Log); len(logs) > 0 {
								if len(logs) > 8 {
									logs = logs[len(logs)-8:]
								}
								detail += "\n" + strings.Join(logs, "\n")
							}
							return server.SupportMachine{Kind: "Managed local model", Model: v.Model, Status: v.Status, Detail: strings.TrimSpace(detail)}
						})
					}
				}
			}
		}
		if p.lanPeer != nil {
			for i, peer := range p.lanPeer.PairedPeers() {
				if i >= 12 {
					break
				}
				peer, i := peer, i
				tasks = append(tasks, func() server.SupportMachine {
					out := server.SupportMachine{Kind: fmt.Sprintf("Paired computer %d", i+1)}
					pctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
					defer cancel()
					u := "http://" + strings.TrimPrefix(strings.TrimRight(peer.Addr, "/"), "http://") + "/lan/v1/status"
					req, err := p.lanPeer.newSignedRequest(pctx, http.MethodGet, u, nil)
					if err == nil {
						var resp *http.Response
						resp, err = p.lanPeer.httpClient.Do(req)
						if err == nil {
							defer resp.Body.Close()
							if resp.StatusCode != http.StatusOK {
								err = fmt.Errorf("HTTP %d", resp.StatusCode)
							} else {
								var st lanStatusPayload
								err = json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&st)
								if len(st.Model.Models) > 10 {
									st.Model.Models = st.Model.Models[:10]
								}
								out.Model = strings.Join(st.Model.Models, ", ")
								out.Detail = "connection: " + st.Connection + "; workload: " + st.Workload
							}
						}
					}
					if err != nil {
						out.Status = "unavailable"
						out.Detail = err.Error()
						bugreport.Problem("paired computer", "%s unavailable: %v", out.Kind, err)
					} else {
						out.Status = "connected"
					}
					return out
				})
			}
		}
		results := make([]server.SupportMachine, len(tasks))
		var wg sync.WaitGroup
		for i, task := range tasks {
			wg.Add(1)
			go func(i int, task func() server.SupportMachine) {
				defer wg.Done()
				results[i] = task()
			}(i, task)
		}
		wg.Wait()
		return results
	})
}
