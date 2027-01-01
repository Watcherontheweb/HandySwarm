package chatwire

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"skeinworks/shim/internal/botpreset"
	"skeinworks/shim/internal/node/chatloop"
	"skeinworks/shim/internal/node/engines"
)

// EngineModel implements chatloop.Model with the slice S1 engine client.
type EngineModel struct {
	Endpoint    string
	Prefix      string
	APIKey      string
	Temperature *float64
	Sampling    *botpreset.Sampling
}

func (m EngineModel) encode(req engines.ChatToolRequest) ([]byte, error) {
	body, err := engines.EncodeChatToolRequest(req)
	if err != nil {
		return nil, err
	}
	return botpreset.Apply(body, m.Temperature, m.Sampling)
}

func (m EngineModel) Complete(ctx context.Context, req engines.ChatToolRequest) (engines.ChatToolReply, chatloop.ModelInfo, error) {
	body, err := m.encode(req)
	if err != nil {
		return engines.ChatToolReply{}, chatloop.ModelInfo{}, err
	}
	open, err := engines.OpenChatToolStream(ctx, m.Endpoint, m.Prefix, m.APIKey, body)
	if err != nil {
		return engines.ChatToolReply{}, chatloop.ModelInfo{}, err
	}
	defer open.Resp.Body.Close()
	known := []string{}
	for _, t := range req.Tools {
		known = append(known, t.Function.Name)
	}
	reply, err := engines.ReadChatToolStream(ctx, open.Resp, nil, engines.ToolParseOptions{KnownTools: known})
	return reply, chatloop.ModelInfo{ToolsUnsupported: open.ToolsUnsupported}, err
}

// Tool support states reported for a model server.
const (
	ToolSupportYes     = "supported"
	ToolSupportNo      = "unsupported"
	ToolSupportUnknown = "unknown"
)

// DetectToolSupport asks a model server whether it supports tool calling,
// without generating anything. llama-server answers GET /props with
// chat_template_caps.supports_tools. A server without /props is reported as
// unknown; the S1 fallback still turns a tools rejection into plain chat.
func DetectToolSupport(ctx context.Context, endpoint string) string {
	base := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	base = strings.TrimSuffix(base, "/v1")
	if base == "" {
		return ToolSupportUnknown
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, base+"/props", nil)
	if err != nil {
		return ToolSupportUnknown
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ToolSupportUnknown
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ToolSupportUnknown
	}
	var props struct {
		Caps *struct {
			SupportsTools *bool `json:"supports_tools"`
		} `json:"chat_template_caps"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&props); err != nil || props.Caps == nil || props.Caps.SupportsTools == nil {
		return ToolSupportUnknown
	}
	if *props.Caps.SupportsTools {
		return ToolSupportYes
	}
	return ToolSupportNo
}

// NoModelReachableMessage is shown when neither this computer nor a paired
// computer that shares its models can answer.
const NoModelReachableMessage = "No AI model is running on this computer or any paired device right now. Load a model in Model Library or connect a cloud provider to chat."

// PeerModelsNotSharedMessage is shown when a paired computer is connected but
// has not shared its models with this computer. ForwardChatToBestPeer reports
// that case as "no paired peer has a loaded model", because a peer that has
// not turned on See my models for this computer reports no models.
const PeerModelsNotSharedMessage = "A paired computer is connected, but it has not shared its models with this computer. On the other computer's Swarm page, turn on See my models for this computer."

// ModelBusyTimeoutMessage is shown when a local or paired model server timed
// out while its slot was busy serving another request.
const ModelBusyTimeoutMessage = "The model is busy finishing another request and timed out waiting for a free slot. Please try again in a moment."

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded")
}

// peerModelsNotShared reports whether a paired-computer chat failed because
// the paired computer did not offer any model to this computer.
func peerModelsNotShared(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no paired peer has a loaded model")
}

// PeerChat forwards one chat completion request to a paired computer, the
// same way ordinary chat does. It returns the response, the model name and
// the paired computer's name.
type PeerChat func(ctx context.Context, preferredModel string, body []byte) (*http.Response, string, string, error)

// RoutedModel sends a tools chat turn to the local engine when that engine
// has a model loaded, and otherwise to a paired computer through Peer, as
// ordinary chat does. It never uses a fixed address of its own.
type RoutedModel struct {
	Local EngineModel
	Peer  PeerChat
}

func (m RoutedModel) localHasModel(ctx context.Context) bool {
	if strings.TrimSpace(m.Local.Endpoint) == "" {
		return false
	}
	models, err := engines.ListModelsPrefixWithKey(ctx, m.Local.Endpoint, m.Local.Prefix, m.Local.APIKey, 4*time.Second)
	return err == nil && len(models) > 0
}

func (m RoutedModel) Complete(ctx context.Context, req engines.ChatToolRequest) (engines.ChatToolReply, chatloop.ModelInfo, error) {
	localOK := m.localHasModel(ctx)
	if localOK || m.Peer == nil {
		reply, info, err := m.Local.Complete(ctx, req)
		if err == nil || m.Peer == nil || ctx.Err() != nil {
			if err != nil && m.Peer == nil && !localOK {
				return reply, info, errors.New(NoModelReachableMessage)
			}
			return reply, info, err
		}
	}
	body, err := m.Local.encode(req)
	if err != nil {
		return engines.ChatToolReply{}, chatloop.ModelInfo{}, err
	}
	resp, _, _, err := m.Peer(ctx, req.Model, body)
	if err != nil || resp == nil {
		if peerModelsNotShared(err) {
			return engines.ChatToolReply{}, chatloop.ModelInfo{}, errors.New(PeerModelsNotSharedMessage)
		}
		if isTimeoutErr(err) {
			return engines.ChatToolReply{}, chatloop.ModelInfo{}, errors.New(ModelBusyTimeoutMessage)
		}
		return engines.ChatToolReply{}, chatloop.ModelInfo{}, errors.New(NoModelReachableMessage)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return engines.ChatToolReply{}, chatloop.ModelInfo{}, errors.New(NoModelReachableMessage)
	}
	known := []string{}
	for _, t := range req.Tools {
		known = append(known, t.Function.Name)
	}
	reply, err := engines.ReadChatToolStream(ctx, resp, nil, engines.ToolParseOptions{KnownTools: known})
	return reply, chatloop.ModelInfo{}, err
}
