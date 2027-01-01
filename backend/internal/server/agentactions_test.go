package server

import "testing"

func TestParseAgentActionHandlesReasoningAndLooseJSON(t *testing.T) {
	cases := []struct {
		name   string
		native []nativeToolCall
		text   string
		action string
		key    string
		want   string
	}{
		{"plain", nil, `{"action":"create_workspace","args":{"name":"Garage","type":"blank"}}`, "create_workspace", "name", "Garage"},
		{"thinking", nil, `<think>The user wants start hidden.
{"action":"none"}</think>
{"action":"set_start_hidden","args":{"enabled":true}}`, "set_start_hidden", "", ""},
		{"think prefix", nil, `reasoning here</think>{"action": "list_bots", "args": {}}`, "list_bots", "", ""},
		{"fenced trailing comma", nil, "Sure:\n```json\n{" + `"action": "set_intake_mode", "args": {"mode": "off",},}` + "}\n```", "set_intake_mode", "mode", "off"},
		{"tool tag", nil, `<tool_call>{"name": "rename_room", "arguments": {"room": "general", "new_name": "chat"}}</tool_call>`, "rename_room", "new_name", "chat"},
		{"flat", nil, `{"action":"create_room","workspace":"Home","name":"Tools"}`, "create_room", "name", "Tools"},
		{"native", []nativeToolCall{{Name: "handyswarm_action", Arguments: `{"action":"list_permissions","args":{}}`}}, "", "list_permissions", "", ""},
		{"native direct", []nativeToolCall{{Name: "set_image_quality", Arguments: `{"quality":"best"}`}}, "", "set_image_quality", "quality", "best"},
	}
	for _, c := range cases {
		got, ok := parseAgentAction(c.native, c.text)
		if !ok || got.Action != c.action {
			t.Errorf("%s: got %+v ok=%v, want %s", c.name, got, ok, c.action)
			continue
		}
		if c.key != "" && argString(got.Args, c.key) != c.want {
			t.Errorf("%s: arg %s = %q, want %q", c.name, c.key, argString(got.Args, c.key), c.want)
		}
	}
	if _, ok := parseAgentAction(nil, "Hello! How can I help?"); ok {
		t.Errorf("plain prose should not parse as an action")
	}
	if b, ok := argBool(map[string]any{"enabled": "on"}, "enabled"); !ok || !b {
		t.Errorf("string bool not read")
	}
}

func TestLooksLikeAppRequest(t *testing.T) {
	for _, s := range []string{"create a workspace called Garage, type Blank", "turn on start hidden", "make the Answer with default X", "where is the permissions page?"} {
		if !looksLikeAppRequest(s) {
			t.Errorf("%q should look like an app request", s)
		}
	}
	if looksLikeAppRequest("Tell me a joke about penguins") {
		t.Errorf("ordinary chat should not look like an app request")
	}
}

func TestWhereIsExplainsScreens(t *testing.T) {
	if got := whereIs("start hidden"); !containsText(got, "General Settings") {
		t.Errorf("where is start hidden: %q", got)
	}
	if got := whereIs("permissions"); !containsText(got, "Permissions") {
		t.Errorf("where is permissions: %q", got)
	}
}

func containsText(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
