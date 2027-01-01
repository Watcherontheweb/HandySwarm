package engines

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"skeinworks/shim/pkg/bugreport"
	"strings"
	"time"
)

// ProbeTimeout bounds every discovery/health probe so an engine that is not
// running (or a port that silently drops connections) never stalls the node.
const ProbeTimeout = 800 * time.Millisecond

// ChatTimeout bounds one forwarded chat completion.
const ChatTimeout = 120 * time.Second

const maxBody = 4 << 20

// ProbeResult is the outcome of one engine health probe.
type ProbeResult struct {
	Engine    string   `json:"engine"`
	Endpoint  string   `json:"endpoint"`
	Reachable bool     `json:"reachable"`
	Models    []string `json:"models"`
	LatencyMs int64    `json:"latency_ms"`
	Error     string   `json:"error,omitempty"`
	// SharedWith lists other engines configured on the same address. A reply
	// on a shared address (for example llama.cpp and MLX both default to
	// port 8080) does not prove which of them is running.
	SharedWith []string `json:"shared_with,omitempty"`
	Prefix     string   `json:"api_path_prefix,omitempty"`
}

func loopbackClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if strings.EqualFold(host, "localhost") {
				host = "127.0.0.1"
			} else if strings.EqualFold(host, "openrouter.ai") {
				// Optional OpenRouter cloud provider only.
			} else if ip := net.ParseIP(strings.Trim(host, "[]")); ip == nil || (!ip.IsLoopback() && !isPrivateLANIP(ip)) {
				return nil, errors.New("engines: non-loopback/non-LAN dial refused")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("engines: redirects refused")
		},
	}
}

// apiURL joins an engine base endpoint with an OpenAI-compatible path such as
// "/models" or "/chat/completions", tolerating a base that already ends in /v1.
func apiURL(base, path string) string {
	return apiURLPrefix(base, DefaultAPIPathPrefix, path)
}

// apiURLPrefix joins a base endpoint, an API path prefix (default "/v1") and
// a route such as "/models". If the base already ends with the prefix it is
// not repeated.
func apiURLPrefix(base, prefix, path string) string {
	b := strings.TrimRight(strings.TrimSpace(base), "/")
	prefix = normPrefix(prefix)
	if strings.HasSuffix(b, prefix) {
		return b + path
	}
	return b + prefix + path
}

type modelList struct {
	Data []struct {
		ID string `json:"id"`
	} `json:"data"`
}

// ListModels asks the engine at base for GET /v1/models.
func ListModels(ctx context.Context, base string, timeout time.Duration) ([]string, error) {
	return ListModelsPrefix(ctx, base, DefaultAPIPathPrefix, timeout)
}

// ListModelsPrefix is ListModels with a custom API path prefix.
func ListModelsPrefix(ctx context.Context, base, prefix string, timeout time.Duration) ([]string, error) {
	return ListModelsPrefixWithKey(ctx, base, prefix, "", timeout)
}

// ListModelsPrefixWithKey lists models using an optional Bearer API key.
func ListModelsPrefixWithKey(ctx context.Context, base, prefix, apiKey string, timeout time.Duration) (models []string, err error) {
	start := time.Now()
	defer func() {
		if err != nil {
			bugreport.Problem("model server", "listing models failed after %s: %v", time.Since(start).Round(time.Millisecond), err)
		} else {
			bugreport.Debug("model server", "listed %d models in %s", len(models), time.Since(start).Round(time.Millisecond))
		}
	}()
	if IsOpenRouterEndpoint(base) && strings.TrimSpace(apiKey) == "" {
		return nil, errors.New("engines: OpenRouter API key is not set")
	}
	if err := ValidateLoopbackEndpoint(base); err != nil {
		return nil, err
	}
	if strings.TrimSpace(base) == "" {
		return nil, errors.New("engines: empty endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURLPrefix(base, prefix, "/models"), nil)
	if err != nil {
		return nil, err
	}
	if k := strings.TrimSpace(apiKey); k != "" {
		req.Header.Set("Authorization", "Bearer "+k)
	}
	if IsOpenRouterEndpoint(base) {
		applyOpenRouterHeaders(req.Header.Set)
	}
	resp, err := loopbackClient(timeout).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("engines: model list returned status " + resp.Status)
	}
	var ml modelList
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&ml); err != nil {
		return nil, errors.New("engines: model list is not OpenAI-compatible JSON")
	}
	out := []string{}
	for _, m := range ml.Data {
		if id := strings.TrimSpace(m.ID); id != "" {
			out = append(out, id)
		}
	}
	return out, nil
}

// Probe checks one engine. It never returns an error: an engine that is not
// running is reported as Reachable=false with a short reason.
func Probe(ctx context.Context, engineID, base string) ProbeResult {
	return ProbePrefix(ctx, engineID, base, DefaultAPIPathPrefix)
}

// ProbePrefix probes an engine whose OpenAI-compatible routes sit under prefix.
func ProbePrefix(ctx context.Context, engineID, base, prefix string) ProbeResult {
	return ProbePrefixWithKey(ctx, engineID, base, prefix, "")
}

// ProbePrefixWithKey probes an engine with an optional Bearer API key.
func ProbePrefixWithKey(ctx context.Context, engineID, base, prefix, apiKey string) ProbeResult {
	res := ProbeResult{Engine: NormalizeID(engineID), Endpoint: base, Models: []string{}}
	if strings.TrimSpace(base) == "" {
		res.Error = "no address set"
		return res
	}
	pctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	start := time.Now()
	models, err := ListModelsPrefixWithKey(pctx, base, prefix, apiKey, ProbeTimeout)
	res.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = probeReason(err)
		return res
	}
	res.Reachable = true
	res.Models = models
	return res
}

func probeReason(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case strings.Contains(err.Error(), "connection refused"):
		return "not running"
	case strings.Contains(err.Error(), "loopback"), strings.Contains(err.Error(), "endpoint"):
		return "invalid endpoint"
	}
	return "unreachable"
}

// Chat forwards an OpenAI-compatible chat completion body to the engine at
// base and returns the raw JSON reply and status code.
func Chat(ctx context.Context, base string, body []byte) (int, []byte, error) {
	return ChatPrefix(ctx, base, DefaultAPIPathPrefix, body)
}

// ChatPrefix is Chat with a custom API path prefix.
func ChatPrefix(ctx context.Context, base, prefix string, body []byte) (int, []byte, error) {
	return ChatPrefixWithKey(ctx, base, prefix, "", body)
}

// ChatPrefixWithKey is ChatPrefix with an optional Bearer API key.
func ChatPrefixWithKey(ctx context.Context, base, prefix, apiKey string, body []byte) (int, []byte, error) {
	if err := ValidateLoopbackEndpoint(base); err != nil {
		return 0, nil, err
	}
	if IsOpenRouterEndpoint(base) {
		var err error
		body, err = ApplyOpenRouterProvider(body, openRouterRoutingFrom(ctx))
		if err != nil {
			return 0, nil, err
		}
	}
	cctx, cancel := context.WithTimeout(ctx, ChatTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, apiURLPrefix(base, prefix, "/chat/completions"), bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if k := strings.TrimSpace(apiKey); k != "" {
		req.Header.Set("Authorization", "Bearer "+k)
	}
	if IsOpenRouterEndpoint(base) {
		applyOpenRouterHeaders(req.Header.Set)
	}
	resp, err := loopbackClient(ChatTimeout).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, raw, nil
}

// OpenChatStreamPrefix sends an OpenAI-compatible chat completion request
// to a loopback or private LAN engine and returns the open HTTP response.
func OpenChatStreamPrefix(ctx context.Context, base, prefix string, body []byte) (*http.Response, error) {
	return OpenChatStreamPrefixWithKey(ctx, base, prefix, "", body)
}

// OpenChatStreamPrefixWithKey is OpenChatStreamPrefix with an optional Bearer API key.
func OpenChatStreamPrefixWithKey(ctx context.Context, base, prefix, apiKey string, body []byte) (response *http.Response, err error) {
	start := time.Now()
	defer func() {
		if err != nil {
			bugreport.Problem("model server", "request failed after %s: %v", time.Since(start).Round(time.Millisecond), err)
		} else {
			bugreport.Debug("model server", "request accepted in %s", time.Since(start).Round(time.Millisecond))
		}
	}()
	if err := ValidateLoopbackEndpoint(base); err != nil {
		return nil, err
	}
	if IsOpenRouterEndpoint(base) {
		var err error
		body, err = ApplyOpenRouterProvider(body, openRouterRoutingFrom(ctx))
		if err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURLPrefix(base, prefix, "/chat/completions"), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream, application/json")
	if k := strings.TrimSpace(apiKey); k != "" {
		req.Header.Set("Authorization", "Bearer "+k)
	}
	if IsOpenRouterEndpoint(base) {
		applyOpenRouterHeaders(req.Header.Set)
	}
	resp, err := loopbackClient(ChatTimeout).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, errors.New("engines: completion returned status " + resp.Status)
	}
	return resp, nil
}

type streamCompletionChunk struct {
	Choices []struct {
		Delta struct {
			Content string `json:"content"`
		} `json:"delta"`
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		Text string `json:"text"`
	} `json:"choices"`
}

// ReadChatStream reads token deltas from an OpenAI-compatible SSE response
// ("text/event-stream") and calls onToken incrementally as chunks arrive.
// If the server replies with a standard JSON body instead of SSE, it falls
// back gracefully to parsing the single JSON completion.
func ReadChatStream(ctx context.Context, resp *http.Response, onToken func(string) error) (streamErr error) {
	start := time.Now()
	defer func() {
		if streamErr != nil {
			bugreport.Problem("model server", "response stream failed: %v", streamErr)
		} else {
			bugreport.Debug("model server", "response stream finished in %s", time.Since(start).Round(time.Millisecond))
		}
	}()
	if resp == nil || resp.Body == nil {
		return errors.New("engines: empty response")
	}
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if strings.Contains(ct, "text/event-stream") {
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for sc.Scan() {
			if err := ctx.Err(); err != nil {
				return err
			}
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, ":") {
				continue
			}
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if payload == "" {
				continue
			}
			if payload == "[DONE]" {
				return nil
			}
			var chunk streamCompletionChunk
			if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
				return errors.New("engines: invalid SSE completion chunk")
			}
			if len(chunk.Choices) == 0 {
				continue
			}
			tok := chunk.Choices[0].Delta.Content
			if tok == "" {
				tok = chunk.Choices[0].Message.Content
			}
			if tok == "" {
				tok = chunk.Choices[0].Text
			}
			if tok != "" {
				if err := onToken(tok); err != nil {
					return err
				}
			}
		}
		if err := sc.Err(); err != nil {
			return err
		}
		return nil
	}
	// Graceful JSON fallback for servers that ignore stream:true.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	var parsed streamCompletionChunk
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Choices) == 0 {
		return errors.New("engines: invalid completion response")
	}
	text := parsed.Choices[0].Message.Content
	if text == "" {
		text = parsed.Choices[0].Text
	}
	if text != "" {
		return onToken(text)
	}
	return nil
}
