package main

// Intake model sources: the local model servers and paired computers' models
// that prompt intake may use, with their idle state.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/frontman"
	"skeinworks/shim/internal/node/intake"
	"skeinworks/shim/internal/server"
)

func intakeModelsFor(p *nodeProc) func(ctx context.Context) []server.IntakeModel {
	return func(ctx context.Context) []server.IntakeModel {
		var out []server.IntakeModel
		seen := map[string]bool{}
		localName := "this computer"
		if p.models != nil {
			if id, ep, ok := p.models.resolveEngine(""); ok && strings.TrimSpace(ep) != "" && !p.models.enginePaid(id) {
				name := id
				if name == "" {
					name = "local model"
				}
				m := server.IntakeModel{Endpoint: ep, Prefix: p.models.enginePrefix(id), APIKey: p.models.engineAPIKey(id)}
				m.Candidate = intake.Candidate{ID: localName + "|" + name, Machine: localName, Model: name, Local: true,
					Idle: !engines.ProbeSlotsBusy(ctx, ep), ParamsB: intake.ParamsFromName(name)}
				out = append(out, m)
				seen[strings.TrimRight(ep, "/")] = true
			}
			if srv := p.models.flow().servers(); srv != nil {
				for _, v := range srv.view() {
					ep := strings.TrimRight(v.Endpoint, "/")
					if v.Status != "running" || ep == "" || seen[ep] {
						continue
					}
					seen[ep] = true
					name := v.Name
					if name == "" {
						name = v.ID
					}
					m := server.IntakeModel{Endpoint: ep, Prefix: "/v1"}
					m.Candidate = intake.Candidate{ID: localName + "|" + name, Machine: localName, Model: name, Local: true,
						Idle: !engines.ProbeSlotsBusy(ctx, ep), ParamsB: intake.ParamsFromName(name + " " + v.DownloadID)}
					out = append(out, m)
				}
			}
		}
		// Custom model servers added in the app (for example a small, fast
		// model on this computer) count too, so Frontman can use them.
		if p.models != nil && p.models.engineStore != nil {
			for _, ce := range p.models.engineStore.Get().CustomEngines {
				ep := strings.TrimRight(strings.TrimSpace(ce.Endpoint), "/")
				if ep == "" || seen[ep] || ce.Paid || engines.ExternalEndpoint(ep) {
					continue
				}
				prefix := strings.TrimSpace(ce.APIPathPrefix)
				if prefix == "" {
					prefix = "/v1"
				}
				key := p.models.engineAPIKey(ce.ID)
				if key == "" {
					key = ce.APIKey
				}
				models, err := engines.ListModelsPrefixWithKey(ctx, ep, prefix, key, 1500*time.Millisecond)
				if err != nil || len(models) == 0 {
					continue
				}
				seen[ep] = true
				busy := engines.ProbeSlotsBusy(ctx, ep)
				for i, name := range models {
					if i >= 10 {
						break
					}
					m := server.IntakeModel{Endpoint: ep, Prefix: prefix, APIKey: key}
					m.Candidate = intake.Candidate{ID: localName + "|" + name, Machine: localName, Model: name, Local: true,
						Idle: !busy, ParamsB: intake.ParamsFromName(name + " " + ce.Name)}
					out = append(out, m)
				}
			}
		}
		if p.lanPeer != nil {
			for _, peer := range p.lanPeer.PairedPeers() {
				pctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
				st, err := p.lanPeer.ProbePeer(pctx, peer)
				cancel()
				if err != nil || len(st.Model.Models) == 0 {
					continue
				}
				name := st.Model.Models[0]
				machine := peer.DisplayName
				if machine == "" {
					machine = peer.NodeID
				}
				m := server.IntakeModel{Peer: peer.NodeID}
				m.Candidate = intake.Candidate{ID: machine + "|" + name, Machine: machine, Model: name,
					Idle:    !st.EngineBusy,
					ParamsB: intake.ParamsFromName(name), ContextTokens: st.ContextTokens}
				if st.EngineBusy {
					m.Candidate.Idle = false
				} else {
					m.Candidate.Idle = true
				}
				out = append(out, m)
			}
		}
		return out
	}
}

// intakeReplyText reads a chat completion reply, plain JSON or event stream.
func intakeReplyText(raw []byte) string {
	var resp struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(bytes.TrimSpace(raw), &resp) == nil && len(resp.Choices) > 0 {
		return resp.Choices[0].Message.Content
	}
	var sb strings.Builder
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "[DONE]" {
			break
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(data), &chunk) == nil && len(chunk.Choices) > 0 {
			sb.WriteString(chunk.Choices[0].Delta.Content)
			sb.WriteString(chunk.Choices[0].Message.Content)
		}
	}
	return sb.String()
}

func intakeCallPeer(p *nodeProc) func(ctx context.Context, peerID, model string, body []byte) (string, error) {
	return func(ctx context.Context, peerID, model string, body []byte) (string, error) {
		if p.lanPeer == nil {
			return "", io.ErrUnexpectedEOF
		}
		for _, peer := range p.lanPeer.PairedPeers() {
			if peer.NodeID != peerID {
				continue
			}
			url := "http://" + strings.TrimPrefix(strings.TrimRight(peer.Addr, "/"), "http://") + "/lan/v1/chat"
			req, err := p.lanPeer.newSignedRequest(ctx, http.MethodPost, url, bytes.NewReader(body))
			if err != nil {
				return "", err
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := (&http.Client{Timeout: intake.ModelTimeout}).Do(req)
			if err != nil {
				return "", err
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			if resp.StatusCode != http.StatusOK {
				return "", &intakeHTTPError{resp.StatusCode}
			}
			return intakeReplyText(raw), nil
		}
		return "", io.ErrUnexpectedEOF
	}
}

type intakeHTTPError struct{ code int }

func (e *intakeHTTPError) Error() string { return "paired computer answered HTTP " + itoaSmall(e.code) }

func itoaSmall(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func wireIntake(p *nodeProc, srv *server.Server, state string) {
	wireSupportInventory(p)
	server.SetIntakeSources(server.IntakeSources{
		Models:   intakeModelsFor(p),
		CallPeer: intakeCallPeer(p),
		Dir:      filepath.Join(state, "gui", "intake"),
	})
	wireSwarmIntake(p)
	server.SetAnswerSources(answerOptionsFor(p))
	wireRefusalChat(p)
	server.SetFrontmanConfigAccess(
		func() frontman.Config {
			if p.models == nil || p.models.frontmanStore == nil {
				return frontman.DefaultConfig()
			}
			return p.models.frontmanStore.Get()
		},
		func(patch frontman.Patch) error {
			if p.models == nil || p.models.frontmanStore == nil {
				return errors.New("lead model settings unavailable")
			}
			_, err := p.models.frontmanStore.Update(patch)
			return err
		})
}
