package server

import (
	"regexp"
	"strings"

	"skeinworks/shim/internal/workers"
)

// Follow-ups such as "the second one" or "yes do that" carry no settings word of
// their own. They reach the planner only when they are short and the recent
// conversation was about HandySwarm itself, so ordinary chat is not slowed.
var agentFollowUpRe = regexp.MustCompile(`(?i)^\W*(yes|yeah|yep|yup|ok|okay|sure|please do|go ahead|do it|do that|do so|yes do that|yes please|yes,? do it|sounds good|confirm|the (first|second|third|fourth|fifth|last|other|1st|2nd|3rd|4th|5th)( one)?|that one|this one|number \d+|#\d+|use (the \w+ one|that one|it)|(pick|choose|take) the \w+( one)?)(\W+(please|thanks))?\W*$`)

var agentFollowUpContextRe = regexp.MustCompile(`(?i)(workspaces?|rooms?|channels?|settings?|permissions?|grants?|models?|servers?|bots?|answer with|intake|image quality|start hidden|read.aloud|i'm about to|confirm\?|which one|you can ask me)`)

func looksLikeAppFollowUp(prompt string, history []workers.ChatMessage) bool {
	p := strings.TrimSpace(prompt)
	if p == "" || len(strings.Fields(p)) > 8 || len(history) == 0 {
		return false
	}
	if !agentFollowUpRe.MatchString(p) {
		return false
	}
	start := len(history) - 6
	if start < 0 {
		start = 0
	}
	for _, h := range history[start:] {
		if agentFollowUpContextRe.MatchString(h.Content) || looksLikeAppRequest(h.Content) {
			return true
		}
	}
	return false
}

// agentHistoryText renders the last few turns for the planner, newest last.
func agentHistoryText(history []workers.ChatMessage) string {
	start := len(history) - 8
	if start < 0 {
		start = 0
	}
	var b strings.Builder
	for _, h := range history[start:] {
		text := strings.Join(strings.Fields(h.Content), " ")
		if text == "" {
			continue
		}
		if len(text) > 700 {
			text = text[:700] + "…"
		}
		who := "Person"
		if h.Role == "assistant" {
			who = "Assistant"
		}
		b.WriteString(who + ": " + text + "\n")
	}
	return b.String()
}
