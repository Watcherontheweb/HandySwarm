package intake

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"
)

// TestLiveIntakeOnTriage runs only when INTAKE_LIVE_URL is set.
func TestLiveIntakeOnTriage(t *testing.T) {
	url := os.Getenv("INTAKE_LIVE_URL")
	if url == "" {
		t.Skip("live check not requested")
	}
	model := func(ctx context.Context, system, user string) (string, error) {
		body, _ := json.Marshal(map[string]any{"model": "triage", "messages": []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": user}}, "temperature": 0.1, "max_tokens": 700, "response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "intake", "strict": true, "schema": ResponseSchema}}})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+"/v1/chat/completions", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var out struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
			return string(raw), nil
		}
		fmt.Printf("RAW: %s\n", out.Choices[0].Message.Content)
		return out.Choices[0].Message.Content, nil
	}
	for _, p := range []string{"Write a report about drip irrigation for my garden.", "Build a small web page that shows the weather forecast for my town, with a 5 day view, and make it look clean on a phone.", "Make me a presentation about the business."} {
		start := time.Now()
		d := Run(context.Background(), model, p, nil)
		b, _ := json.MarshalIndent(d, "", "  ")
		t.Logf("prompt=%q wall=%v\n%s", p, time.Since(start).Round(time.Millisecond), b)
		if d.Result != nil && !d.Result.Clear && len(d.Result.Questions) > 0 {
			ans := DefaultAnswers(d.Result.Questions)
			d2 := Run(context.Background(), model, p, ans)
			b, _ := json.MarshalIndent(d2, "", "  ")
			t.Logf("after defaults %v:\n%s", ans, b)
		}
	}
}
