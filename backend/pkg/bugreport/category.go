package bugreport

import (
	"regexp"
	"strings"
)

type categoryRule struct {
	name string
	re   *regexp.Regexp
}

var categoryRules = []categoryRule{
	{"pairing", regexp.MustCompile(`(?i)\b(pair\w*|another (computer|machine|device)|other (computer|machine|device)s?|remote|tailnet|lan|swarm|peer|devices?|computers?|machines?)\b`)},
	{"model-connection", regexp.MustCompile(`(?i)\b(401|403|unauthori[sz]ed|connection refused|can'?t connect|cannot connect|couldn'?t connect|won'?t connect|not connected|no model|model (server|engine)|api[ -]?key|ollama|llama|lm studio|offline|unreachable)\b`)},
	{"install-setup", regexp.MustCompile(`(?i)\b(install\w*|setup|set up|download\w*|updat\w*|first run|initiali[sz]\w*|disk space)\b`)},
	{"crash", regexp.MustCompile(`(?i)\b(crash\w*|clos(ed|es|ing)|quit\w*|panic|exited|shut\w*|killed|restart\w*|freez\w*|frozen|froze|hang\w*|unresponsive)\b`)},
	{"slow", regexp.MustCompile(`(?i)\b(slow\w*|lag\w*|delay\w*|takes? (a )?(long|forever)|performance|waiting|timeout\w*|timed out|stuck)\b`)},
	{"ui", regexp.MustCompile(`(?i)\b(screen|button|window|display\w*|layout|ui|interface|click\w*|scroll\w*|font|theme|menu|blank|overlap\w*|render\w*|mouse|keyboard)\b`)},
	{"chat", regexp.MustCompile(`(?i)\b(chat\w*|repl\w*|answer\w*|response\w*|message\w*|bot|agent|conversation\w*|model)\b`)},
}

// Categorize assigns a consistent category using simple keyword rules.
func Categorize(text string) string {
	text = strings.ReplaceAll(text, "’", "'")
	for _, r := range categoryRules {
		if r.re.MatchString(text) {
			// A model connection problem remains a model problem even if the
			// user also mentions the computer it runs on.
			if r.name == "pairing" && !regexpPairing.MatchString(text) && categoryRules[1].re.MatchString(text) {
				return "model-connection"
			}
			return r.name
		}
	}
	return "other"
}

var regexpPairing = regexp.MustCompile(`(?i)\b(pair\w*|another (computer|machine|device)|other (computer|machine|device)s?|remote|tailnet|peer)\b`)

// ValidCategory reports whether a category can become an issue label.
func ValidCategory(c string) bool {
	switch c {
	case "pairing", "model-connection", "install-setup", "crash", "slow", "ui", "chat", "suggestion", "other":
		return true
	}
	return false
}
