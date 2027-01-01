package server

import (
	"testing"

	"skeinworks/shim/internal/workers"
)

func TestAgentFollowUpGate(t *testing.T) {
	settings := []workers.ChatMessage{
		{Role: "user", Content: "What model servers are running?"},
		{Role: "assistant", Content: "Model servers found on this computer:\n- first at 127.0.0.1:1\n- second at 127.0.0.1:2"},
	}
	chat := []workers.ChatMessage{
		{Role: "user", Content: "Tell me a joke"},
		{Role: "assistant", Content: "Why did the chicken cross the road?"},
	}
	cases := []struct {
		prompt  string
		history []workers.ChatMessage
		want    bool
	}{
		{"the second one", settings, true},
		{"yes do that", settings, true},
		{"yes", chat, false},
		{"the second one", nil, false},
		{"yes I think the weather is nice today and I want to go outside", settings, false},
		{"tell me more", settings, false},
	}
	for _, c := range cases {
		if got := looksLikeAppFollowUp(c.prompt, c.history); got != c.want {
			t.Errorf("%q: got %v want %v", c.prompt, got, c.want)
		}
	}
	if h := agentHistoryText(settings); h == "" || h[:7] != "Person:" {
		t.Errorf("history text: %q", h)
	}
}
