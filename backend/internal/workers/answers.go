package workers

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
)

// AnswerExecution sends one job to an explicitly chosen model, paired computer or agent.
type AnswerExecution struct {
	HouseholdRouting bool
	// NoAppActions keeps web bots on their normal message-only path.
	NoAppActions bool
	Label        string
	Endpoint     EngineEndpoint
	Model        string
	// Call, when set, replaces the HTTP call to Endpoint.
	Call func(ctx context.Context, body []byte) (*http.Response, error)
}

// TaskKind exposes the classifier used by the household Task Routing page.
func TaskKind(prompt string) string { return taskKind(prompt) }

// TextAnswerResponse wraps a complete text reply as a chat completion.
func TextAnswerResponse(text string) *http.Response {
	b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": text}}}})
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(b))}
}

// FailedAnswer returns a stream that ends the job with a plain error.
func FailedAnswer(msg string) <-chan Event { return refuse(msg) }
