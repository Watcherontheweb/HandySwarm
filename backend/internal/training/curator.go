package training

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// CurationAudit records the result of an overflow eviction pass when stored
// training data exceeds the user's configured storage_cap_gb.
type CurationAudit struct {
	TimestampMs  int64  `json:"timestamp_ms"`
	Mode         string `json:"mode"`
	CuratorUsed  string `json:"curator_used"`
	KeptCount    int    `json:"kept_count"`
	EvictedCount int    `json:"evicted_count"`
	BytesBefore  int64  `json:"bytes_before"`
	BytesAfter   int64  `json:"bytes_after"`
	CapBytes     int64  `json:"cap_bytes"`
}

// Curator scores training examples in [0.0, 1.0] for usefulness when overflow
// mode is "rank_by_usefulness". Higher scores are kept; lowest scores are evicted.
type Curator interface {
	Name() string
	ScoreExamples(ctx context.Context, records []TaskRecord) (scores []float64, source string, err error)
}

// RecordByteSize estimates the on-disk byte footprint of one captured task.
func RecordByteSize(r TaskRecord) int64 {
	if r.ByteSize > 0 {
		return r.ByteSize
	}
	n := int64(len(r.Prompt) + len(r.Response) + len(r.Model) + len(r.Bot) + len(r.Category) + len(r.ID) + 128)
	if n < 128 {
		n = 128
	}
	return n
}

// HeuristicCurator provides deterministic usefulness scoring based on verified
// outcome, length/substantiveness, vocabulary diversity, recency, and non-duplication.
type HeuristicCurator struct{}

func (HeuristicCurator) Name() string { return "heuristic_fallback" }

func (HeuristicCurator) ScoreExamples(_ context.Context, records []TaskRecord) ([]float64, string, error) {
	scores := make([]float64, len(records))
	if len(records) == 0 {
		return scores, "heuristic_fallback", nil
	}
	var minTs, maxTs int64 = math.MaxInt64, 0
	for _, r := range records {
		if r.CreatedAtMs < minTs {
			minTs = r.CreatedAtMs
		}
		if r.CreatedAtMs > maxTs {
			maxTs = r.CreatedAtMs
		}
	}
	seen := map[string]int{}
	for i, r := range records {
		var s float64
		if r.VerifiedSuccess {
			s += 0.25
		}
		if r.OptedIn {
			s += 0.05
		}
		totalLen := len(strings.TrimSpace(r.Prompt)) + len(strings.TrimSpace(r.Response))
		switch {
		case totalLen >= 160 && totalLen <= 4000:
			s += 0.30
		case totalLen >= 60:
			s += 0.18
		case totalLen >= 20:
			s += 0.08
		}
		words := strings.Fields(strings.ToLower(r.Prompt + " " + r.Response))
		if len(words) > 0 {
			uniq := map[string]struct{}{}
			for _, w := range words {
				uniq[w] = struct{}{}
			}
			ratio := float64(len(uniq)) / float64(len(words))
			s += 0.20 * math.Min(1.0, ratio)
		}
		if maxTs > minTs {
			s += 0.10 * float64(r.CreatedAtMs-minTs) / float64(maxTs-minTs)
		} else {
			s += 0.05
		}
		key := strings.ToLower(strings.TrimSpace(r.Prompt)) + "\x00" + strings.ToLower(strings.TrimSpace(r.Response))
		seen[key]++
		if seen[key] == 1 {
			s += 0.10
		} else {
			s -= 0.25
		}
		if s < 0 {
			s = 0
		}
		if s > 1 {
			s = 1
		}
		scores[i] = math.Round(s*1000) / 1000
	}
	return scores, "heuristic_fallback", nil
}

// LocalModelResolver returns the strongest currently online local model ID and
// its loopback HTTP OpenAI-compatible base endpoint (e.g. "http://127.0.0.1:8080/v1").
type LocalModelResolver func() (modelID string, endpoint string, ok bool)

// LoopbackLLMCurator asks the strongest available local model over loopback HTTP
// to score training examples for usefulness, falling back cleanly to
// HeuristicCurator whenever no local model is running or the call fails.
type LoopbackLLMCurator struct {
	Resolve  LocalModelResolver
	Client   *http.Client
	Fallback HeuristicCurator
}

func (c *LoopbackLLMCurator) Name() string { return "local_llm_curator" }

func (c *LoopbackLLMCurator) ScoreExamples(ctx context.Context, records []TaskRecord) ([]float64, string, error) {
	if len(records) == 0 {
		return nil, "heuristic_fallback", nil
	}
	if c == nil || c.Resolve == nil {
		return c.Fallback.ScoreExamples(ctx, records)
	}
	modelID, rawEndpoint, ok := c.Resolve()
	if !ok || strings.TrimSpace(modelID) == "" || strings.TrimSpace(rawEndpoint) == "" {
		return c.Fallback.ScoreExamples(ctx, records)
	}
	endpoint, err := validateLoopbackEndpoint(rawEndpoint)
	if err != nil {
		return c.Fallback.ScoreExamples(ctx, records)
	}

	scores, err := c.scoreViaLoopback(ctx, modelID, endpoint, records)
	if err != nil || len(scores) != len(records) {
		return c.Fallback.ScoreExamples(ctx, records)
	}
	return scores, "local_model:" + modelID, nil
}

func (c *LoopbackLLMCurator) scoreViaLoopback(ctx context.Context, modelID, endpoint string, records []TaskRecord) ([]float64, error) {
	var prompt strings.Builder
	prompt.WriteString("Rate each local training example's usefulness for fine-tuning from 0.0 (low value/duplicate/trivial) to 1.0 (high value/clear/instructive). Reply ONLY with a JSON array of numbers matching the item count.\n")
	for i, r := range records {
		p := truncateSnippet(r.Prompt, 180)
		a := truncateSnippet(r.Response, 180)
		fmt.Fprintf(&prompt, "[%d] cat=%s verified=%t prompt=%q response=%q\n", i, r.Category, r.VerifiedSuccess, p, a)
	}

	bodyObj := map[string]any{
		"model": modelID,
		"messages": []map[string]string{
			{"role": "system", "content": "You are a strict training-data curator. Return only a JSON array of floats between 0.0 and 1.0."},
			{"role": "user", "content": prompt.String()},
		},
		"temperature": 0.0,
		"max_tokens":  256,
	}
	rawBody, err := json.Marshal(bodyObj)
	if err != nil {
		return nil, err
	}

	callCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	client := c.Client
	if client == nil {
		client = newLoopbackHTTPClient()
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("curator_http_%d", resp.StatusCode)
	}
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil || len(parsed.Choices) == 0 {
		return nil, errors.New("curator_bad_response")
	}
	content := strings.TrimSpace(parsed.Choices[0].Message.Content)
	start := strings.Index(content, "[")
	end := strings.LastIndex(content, "]")
	if start < 0 || end <= start {
		return nil, errors.New("curator_no_json_array")
	}
	var out []float64
	if err := json.Unmarshal([]byte(content[start:end+1]), &out); err != nil {
		return nil, err
	}
	if len(out) != len(records) {
		return nil, errors.New("curator_score_count_mismatch")
	}
	for i, v := range out {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			out[i] = 0.5
		} else if v < 0 {
			out[i] = 0
		} else if v > 1 {
			out[i] = 1
		} else {
			out[i] = math.Round(v*1000) / 1000
		}
	}
	return out, nil
}

func truncateSnippet(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func isLoopbackHost(h string) bool {
	h = strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]"))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func validateLoopbackEndpoint(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", errors.New("bad_endpoint")
	}
	if u.Scheme != "http" || u.User != nil || u.Fragment != "" {
		return "", errors.New("endpoint_not_loopback")
	}
	if !isLoopbackHost(u.Hostname()) {
		return "", errors.New("endpoint_not_loopback")
	}
	ep := strings.TrimRight(u.String(), "/")
	if !strings.HasSuffix(ep, "/chat/completions") {
		if strings.HasSuffix(ep, "/v1") {
			ep += "/chat/completions"
		} else {
			ep += "/v1/chat/completions"
		}
	}
	return ep, nil
}

func newLoopbackHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if host == "localhost" {
				host = "127.0.0.1"
			} else if !isLoopbackHost(host) {
				return nil, errors.New("curator: non-loopback dial refused")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
		},
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("curator: redirects refused")
		},
	}
}
