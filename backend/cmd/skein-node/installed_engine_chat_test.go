package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInstalledEngineAnswersInSandbox(t *testing.T) {
	engine, model, helper := os.Getenv("HS_TEST_LLAMA_SERVER"), os.Getenv("HS_TEST_MODEL"), os.Getenv("HS_TEST_BRIDGE")
	if engine == "" || model == "" || helper == "" {
		t.Skip("real engine not configured")
	}
	s, j := testLocalServers(t)
	st, err := os.Stat(model)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(s.f.final(j))
	if err := os.Rename(s.f.final(j), filepath.Join(dir, "unused.gguf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(model, s.f.final(j)); err != nil {
		t.Fatal(err)
	}
	j.Size = st.Size()
	j.SHA256 = os.Getenv("HS_TEST_MODEL_SHA256")
	j.Name = "qwen2.5-1.5b-instruct-q4_k_m.gguf"
	s.find = func() string { return engine }
	s.sandbox = testModelSandbox{base: runnerModelSandbox{m: s.f.m}, helper: helper}
	settings := defaultLocalModelSettings()
	settings.Device = "cpu"
	p, err := s.save(localModelSetup{DownloadID: j.ID, Name: "Test model", Engine: "llama.cpp", Port: 43845, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if err := s.launch(ctx, p); err != nil {
		t.Fatal(err)
	}
	defer s.stop(p.ID)
	body, _ := json.Marshal(map[string]any{
		"model": p.ID, "stream": false, "temperature": 0, "max_tokens": 24,
		"messages": []map[string]string{{"role": "user", "content": "Reply with the single word ready."}},
	})
	resp, err := http.Post(p.endpoint()+"/v1/chat/completions", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d %s", resp.StatusCode, raw)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 || strings.TrimSpace(out.Choices[0].Message.Content) == "" {
		t.Fatalf("no reply: %s", raw)
	}
	t.Logf("reply: %s", strings.TrimSpace(out.Choices[0].Message.Content))
}
