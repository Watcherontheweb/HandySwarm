package server

// Agent actions: a person can ask a chat model to read or change HandySwarm
// settings for them. The model only proposes an action; changes wait for the
// person's click on a confirm card, and every change goes through the same
// handlers the screens use, as the person who asked.

import (
	"encoding/json"
	"regexp"
	"strings"
)

// agentActionCall is one action the model asked for.
type agentActionCall struct {
	Action string         `json:"action"`
	Args   map[string]any `json:"args"`
}

var (
	thinkBlockRe = regexp.MustCompile(`(?is)<think>.*?</think>|<thinking>.*?</thinking>|<\|channel\|>analysis.*?<\|channel\|>final`)
	thinkOpenRe  = regexp.MustCompile(`(?is)^.*</think>`)
	toolTagRe    = regexp.MustCompile(`(?is)<tool_call>\s*(.*?)\s*</tool_call>`)
	fenceRe      = regexp.MustCompile(`(?s)\x60\x60\x60(?:json|tool_call)?\s*(.*?)\x60\x60\x60`)
)

// stripThinking removes reasoning text that reasoning models put in the reply.
func stripThinking(s string) string {
	s = thinkBlockRe.ReplaceAllString(s, "")
	if strings.Contains(strings.ToLower(s), "</think>") {
		s = thinkOpenRe.ReplaceAllString(s, "")
	}
	return strings.TrimSpace(s)
}

// jsonObjects returns every balanced top-level {...} span in s, ignoring braces inside strings.
func jsonObjects(s string) []string {
	var out []string
	depth, start := 0, -1
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			if depth > 0 {
				inStr = true
			}
		case '{':
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && start >= 0 {
					out = append(out, s[start:i+1])
				}
			}
		}
	}
	return out
}

var trailingCommaRe = regexp.MustCompile(`,\s*([}\]])`)

// looseJSON fixes small mistakes local models make: trailing commas and smart quotes.
func looseJSON(s string) string {
	s = strings.NewReplacer("\u201c", "\"", "\u201d", "\"", "\u2018", "'", "\u2019", "'").Replace(s)
	return trailingCommaRe.ReplaceAllString(s, "$1")
}

func decodeActionObject(obj string) (agentActionCall, bool) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(obj), &raw); err != nil {
		if err := json.Unmarshal([]byte(looseJSON(obj)), &raw); err != nil {
			return agentActionCall{}, false
		}
	}
	// OpenAI-style {"name": ..., "arguments": {...}} or {"function": {...}}.
	if fn, ok := raw["function"].(map[string]any); ok {
		raw = fn
	}
	name, _ := raw["action"].(string)
	if name == "" {
		name, _ = raw["name"].(string)
	}
	if name == "" {
		name, _ = raw["tool"].(string)
	}
	if name == "" {
		return agentActionCall{}, false
	}
	args := map[string]any{}
	for _, k := range []string{"args", "arguments", "parameters", "params"} {
		switch v := raw[k].(type) {
		case map[string]any:
			args = v
		case string:
			var m map[string]any
			if json.Unmarshal([]byte(looseJSON(v)), &m) == nil {
				args = m
			}
		}
	}
	// Flat form: {"action":"rename_room","room":"general","new_name":"chat"}
	for k, v := range raw {
		switch k {
		case "action", "args", "arguments", "parameters", "params", "function", "id":
		default:
			if _, exists := args[k]; !exists && k != "name" || k == "name" && name != "handyswarm_action" && raw["action"] != nil {
				if _, exists := args[k]; !exists {
					args[k] = v
				}
			}
		}
	}
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "handyswarm_action" {
		if a, _ := args["action"].(string); a != "" {
			name = strings.ToLower(strings.TrimSpace(a))
		}
	}
	return agentActionCall{Action: name, Args: args}, true
}

// parseAgentAction reads the model's reply (native tool calls first, then text).
// ok is false when no action could be read.
func parseAgentAction(native []nativeToolCall, text string) (agentActionCall, bool) {
	for _, tc := range native {
		obj, _ := json.Marshal(map[string]any{"name": tc.Name, "arguments": tc.Arguments})
		if c, ok := decodeActionObject(string(obj)); ok {
			return c, true
		}
	}
	clean := stripThinking(text)
	var candidates []string
	for _, m := range toolTagRe.FindAllStringSubmatch(clean, -1) {
		candidates = append(candidates, m[1])
	}
	for _, m := range fenceRe.FindAllStringSubmatch(clean, -1) {
		candidates = append(candidates, m[1])
	}
	candidates = append(candidates, clean)
	for _, c := range candidates {
		for _, obj := range jsonObjects(c) {
			if call, ok := decodeActionObject(obj); ok {
				return call, true
			}
		}
	}
	return agentActionCall{}, false
}

type nativeToolCall struct {
	Name      string
	Arguments string
}

func argString(args map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := args[k].(type) {
		case string:
			if s := strings.TrimSpace(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func argBool(args map[string]any, keys ...string) (bool, bool) {
	for _, k := range keys {
		switch v := args[k].(type) {
		case bool:
			return v, true
		case string:
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "true", "on", "yes", "enable", "enabled":
				return true, true
			case "false", "off", "no", "disable", "disabled":
				return false, true
			}
		}
	}
	return false, false
}

const nl = "\n"
