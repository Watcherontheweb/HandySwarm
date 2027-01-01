// Package dock: an OpenAI-compatible model endpoint for docked agents.
//
// The handler authenticates each docked agent with its own bearer token, then
// routes the request through an injected Router (the G8 planner/placement
// path) with the agent id attached so policy.MachineAllowed and the cloud
// rules apply there. The handler never picks a model and never calls cloud
// directly. Streaming is not in this slice.
package dock

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

const (
	// PathChatCompletions is the OpenAI-compatible completion path.
	PathChatCompletions = "/v1/chat/completions"
	// PathModels is the OpenAI-compatible model list path.
	PathModels = "/v1/models"

	// TokenBytes is the size of a random agent bearer token.
	TokenBytes = 32

	// MaxBodyBytes caps a request body at 4 MiB.
	MaxBodyBytes = 4 << 20

	// ObjectChatCompletion is the OpenAI object kind for a completion.
	ObjectChatCompletion = "chat.completion"
	// ObjectModelList is the OpenAI object kind for a model list.
	ObjectModelList = "list"
	// ObjectModel is the OpenAI object kind for one model.
	ObjectModel = "model"
)

// Refusal is the fixed body sent for a missing, malformed or unknown bearer
// token. It carries no detail: it never says whether the agent exists.
const Refusal = `{"error":{"message":"unauthorized","type":"authentication_error"}}`

const (
	errNotFoundBody = `{"error":{"message":"not found","type":"invalid_request_error"}}`
	errMethodBody   = `{"error":{"message":"method not allowed","type":"invalid_request_error"}}`
	errBadJSONBody  = `{"error":{"message":"the request body is not valid","type":"invalid_request_error"}}`
	errStreamBody   = `{"error":{"message":"streaming is not available","type":"invalid_request_error"}}`
	errTooLargeBody = `{"error":{"message":"the request body is too large","type":"invalid_request_error"}}`
	errPolicyBody   = `{"error":{"message":"refused by policy","type":"invalid_request_error"}}`
	errSlotBusyBody = `{"error":{"message":"model slot busy","type":"rate_limit_error"}}`
	errRouterBody   = `{"error":{"message":"the request was not completed","type":"server_error"}}`
	bearerPrefix    = "Bearer "
	authorization   = "Authorization"
)

// tokenCompare is the seam through which bearer token digests are compared.
// The default is crypto/subtle.ConstantTimeCompare so a wrong token costs the
// same time as a right one. Tests swap in a recording wrapper.
var tokenCompare = subtle.ConstantTimeCompare

// PolicyRefusal marks a Router error that came from a policy rule
// (policy.MachineAllowed or a cloud rule). The handler answers 403 and never
// echoes the rule text.
type PolicyRefusal struct {
	// Rule names the rule that refused. It is never written to a response.
	Rule string
}

func (e *PolicyRefusal) Error() string { return "dock: a policy rule refused the request" }

// ChatMessage is one OpenAI-style message.
type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// CompletionRequest is the wire body of /v1/chat/completions.
type CompletionRequest struct {
	Model       string        `json:"model"`
	Messages    []ChatMessage `json:"messages"`
	Stream      bool          `json:"stream,omitempty"`
	Temperature *float64      `json:"temperature,omitempty"`
	MaxTokens   int           `json:"max_tokens,omitempty"`

	// Agent is attached by the handler from the bearer token. It is never
	// read from the request body, so a client cannot name another agent.
	Agent string `json:"-"`
}

// Choice is one completion choice.
type Choice struct {
	Index        int         `json:"index"`
	Message      ChatMessage `json:"message"`
	FinishReason string      `json:"finish_reason"`
}

// Usage counts the tokens of a completion.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// CompletionResponse is the wire body of a completed request.
type CompletionResponse struct {
	ID      string   `json:"id"`
	Object  string   `json:"object"`
	Model   string   `json:"model"`
	Choices []Choice `json:"choices"`
	Usage   Usage    `json:"usage"`
}

// ModelInfo is one entry of the model list.
type ModelInfo struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	OwnedBy string `json:"owned_by"`
}

// ModelList is the wire body of /v1/models.
type ModelList struct {
	Object string      `json:"object"`
	Data   []ModelInfo `json:"data"`
}

// Router is the G8 planner/placement path. Every call carries the agent id so
// the router can apply policy.MachineAllowed and the cloud rules. The handler
// never picks a model and never calls cloud itself.
type Router interface {
	Route(ctx context.Context, req CompletionRequest) (CompletionResponse, error)
	Models(ctx context.Context, agent string) ([]ModelInfo, error)
}

// TokenStore holds the hashed bearer tokens of docked agents. A plaintext
// token is returned once at issue time, never stored, logged or echoed.
type TokenStore struct {
	mu       sync.RWMutex
	byDigest map[[sha256.Size]byte]string
}

// NewTokenStore returns an empty store.
func NewTokenStore() *TokenStore {
	return &TokenStore{byDigest: map[[sha256.Size]byte]string{}}
}

// Issue makes a random 32-byte bearer token for an agent and stores only its
// digest. The plaintext is returned once and must not be kept by the caller
// beyond handing it to the agent.
func (s *TokenStore) Issue(agent string) (string, error) {
	return s.issue(agent, rand.Reader)
}

// IssueWith is Issue with an injected random source, so tests are
// deterministic and never read the system random pool.
func (s *TokenStore) IssueWith(agent string, rnd io.Reader) (string, error) {
	return s.issue(agent, rnd)
}

func (s *TokenStore) issue(agent string, rnd io.Reader) (string, error) {
	if agent == "" {
		return "", errors.New("dock: an agent token needs an agent id")
	}
	if rnd == nil {
		return "", errors.New("dock: an agent token needs a random source")
	}
	tok := make([]byte, TokenBytes)
	if _, err := io.ReadFull(rnd, tok); err != nil {
		return "", fmt.Errorf("dock: the agent token could not be made: %w", err)
	}
	s.mu.Lock()
	s.byDigest[tokenDigest(tok)] = agent
	s.mu.Unlock()
	return encodeToken(tok), nil
}

// Revoke removes every bearer token digest belonging to agent.
func (s *TokenStore) Revoke(agent string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := false
	for digest, a := range s.byDigest {
		if a == agent {
			delete(s.byDigest, digest)
			removed = true
		}
	}
	return removed
}

// Agents lists the agent ids that hold a token. It never lists a token.
func (s *TokenStore) Agents() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.byDigest))
	for _, a := range s.byDigest {
		out = append(out, a)
	}
	return out
}

// agent resolves a presented bearer token to its agent id. The plaintext is
// digested first and every stored digest is compared with it in constant time,
// so neither the plaintext nor the match position leaks.
func (s *TokenStore) agent(token string) (string, bool) {
	// Tokens are issued as lower-case hex of TokenBytes raw bytes and the
	// store digests the raw bytes, so decode before digesting. Anything that
	// is not a well-formed token cannot match.
	// A malformed token is still digested and compared, so it costs the same
	// as a wrong one, but it never resolves.
	raw, err := hex.DecodeString(token)
	wellFormed := err == nil && len(raw) == TokenBytes && encodeToken(raw) == token
	if !wellFormed {
		raw = []byte(token)
	}
	want := tokenDigest(raw)
	s.mu.RLock()
	defer s.mu.RUnlock()
	var found string
	var ok bool
	for digest, agentID := range s.byDigest {
		if tokenCompare(digest[:], want[:]) == 1 {
			found = agentID
			ok = true
		}
	}
	if !wellFormed {
		return "", false
	}
	return found, ok
}

func tokenDigest(tok []byte) [sha256.Size]byte { return sha256.Sum256(tok) }

// encodeToken renders a raw token as lower-case hex, so every byte value maps
// to a valid character and the rendered token is exactly TokenBytes*2 long.
func encodeToken(tok []byte) string { return hex.EncodeToString(tok) }

// ModelEndpointConfig configures the OpenAI-compatible handler.
type ModelEndpointConfig struct {
	// Router is the G8 planner/placement path. Required.
	Router Router
	// Tokens holds the hashed bearer tokens of docked agents. Required.
	Tokens *TokenStore
	// MaxBody caps a request body in bytes. Zero or less means MaxBodyBytes.
	MaxBody int64
	// Log receives one line per request. It never receives a token.
	Log func(line string)
}

// NewModelEndpoint builds the handler for /v1/chat/completions and
// /v1/models.
func NewModelEndpoint(cfg ModelEndpointConfig) (http.Handler, error) {
	if cfg.Router == nil {
		return nil, errors.New("dock: the model endpoint needs a router")
	}
	if cfg.Tokens == nil {
		return nil, errors.New("dock: the model endpoint needs a token store")
	}
	maxBody := cfg.MaxBody
	if maxBody <= 0 {
		maxBody = MaxBodyBytes
	}
	return &modelEndpoint{router: cfg.Router, tokens: cfg.Tokens, maxBody: maxBody, log: cfg.Log}, nil
}

type modelEndpoint struct {
	router  Router
	tokens  *TokenStore
	maxBody int64
	log     func(string)
}

func (h *modelEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case PathChatCompletions, PathModels:
	default:
		h.note("not found")
		writeJSON(w, http.StatusNotFound, errNotFoundBody)
		return
	}

	presented, ok := bearerToken(r)
	if !ok {
		h.note("refused: no bearer token")
		writeJSON(w, http.StatusUnauthorized, Refusal)
		return
	}
	agent, ok := h.tokens.agent(presented)
	if !ok {
		h.note("refused: unknown bearer token")
		writeJSON(w, http.StatusUnauthorized, Refusal)
		return
	}

	switch r.URL.Path {
	case PathModels:
		h.serveModels(w, r, agent)
	case PathChatCompletions:
		h.serveCompletion(w, r, agent)
	}
}

func (h *modelEndpoint) serveModels(w http.ResponseWriter, r *http.Request, agent string) {
	if r.Method != http.MethodGet {
		h.note("refused: method on the model list")
		writeJSON(w, http.StatusMethodNotAllowed, errMethodBody)
		return
	}
	models, err := h.router.Models(r.Context(), agent)
	if err != nil {
		h.note("refused: the model list was not completed")
		writeJSON(w, http.StatusBadGateway, errRouterBody)
		return
	}
	h.note("completed: the model list")
	writeJSON(w, http.StatusOK, mustJSON(ModelList{Object: ObjectModelList, Data: models}))
}

func (h *modelEndpoint) serveCompletion(w http.ResponseWriter, r *http.Request, agent string) {
	if r.Method != http.MethodPost {
		h.note("refused: method on completions")
		writeJSON(w, http.StatusMethodNotAllowed, errMethodBody)
		return
	}
	if r.ContentLength > h.maxBody {
		h.note("refused: the body is too large")
		writeJSON(w, http.StatusRequestEntityTooLarge, errTooLargeBody)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, h.maxBody+1))
	if err != nil {
		h.note("refused: the body could not be read")
		writeJSON(w, http.StatusBadRequest, errBadJSONBody)
		return
	}
	if int64(len(body)) > h.maxBody {
		h.note("refused: the body is too large")
		writeJSON(w, http.StatusRequestEntityTooLarge, errTooLargeBody)
		return
	}
	var req CompletionRequest
	if err := json.Unmarshal(body, &req); err != nil {
		h.note("refused: the body is not valid")
		writeJSON(w, http.StatusBadRequest, errBadJSONBody)
		return
	}
	if req.Stream {
		h.note("refused: streaming is not available")
		writeJSON(w, http.StatusBadRequest, errStreamBody)
		return
	}
	// The agent id comes from the token, never from the body.
	req.Agent = agent

	resp, err := h.router.Route(r.Context(), req)
	if err != nil {
		var refusal *PolicyRefusal
		if errors.As(err, &refusal) {
			h.note("refused: a policy rule")
			writeJSON(w, http.StatusForbidden, errPolicyBody)
			return
		}
		var busy *SlotBusyError
		if errors.As(err, &busy) {
			h.note("refused: model slot busy")
			writeJSON(w, http.StatusTooManyRequests, errSlotBusyBody)
			return
		}
		h.note("refused: the router did not complete the request")
		writeJSON(w, http.StatusBadGateway, errRouterBody)
		return
	}
	h.note("completed: a completion")
	writeJSON(w, http.StatusOK, mustJSON(resp))
}

func (h *modelEndpoint) note(line string) {
	if h.log == nil {
		return
	}
	h.log("dock: model endpoint " + line)
}

// bearerToken reads the Authorization header. The scheme is matched exactly:
// anything else, including a differently cased scheme, is refused without
// detail.
func bearerToken(r *http.Request) (string, bool) {
	hdr := r.Header.Get(authorization)
	if len(hdr) <= len(bearerPrefix) || !strings.HasPrefix(hdr, bearerPrefix) {
		return "", false
	}
	tok := hdr[len(bearerPrefix):]
	if tok == "" {
		return "", false
	}
	return tok, true
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func mustJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return errRouterBody
	}
	return string(raw)
}
