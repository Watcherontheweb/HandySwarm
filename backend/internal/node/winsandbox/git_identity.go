package winsandbox

import "strings"

// DefaultGitEmail is the synthetic commit address used when a repository sets
// no user.email. .invalid is reserved and never resolves.
const DefaultGitEmail = "bot@bots.invalid"

// defaultGitName cleans a bot display name for use as a git commit name.
func defaultGitName(display string) string {
	var b strings.Builder
	for _, r := range display {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' {
			continue
		}
		b.WriteRune(r)
	}
	name := strings.TrimSpace(b.String())
	if name == "" {
		return "Bot"
	}
	if len(name) > 100 {
		name = strings.TrimSpace(name[:100])
	}
	return name
}

// withGitIdentity adds the app-supplied default git identity to a child
// environment, replacing any value a caller tried to pass under those names.
func withGitIdentity(env []string, display string) []string {
	out := env[:0:0]
	for _, kv := range env {
		u := strings.ToUpper(kv)
		if strings.HasPrefix(u, "HS_BOTGIT_NAME=") || strings.HasPrefix(u, "HS_BOTGIT_EMAIL=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "HS_BOTGIT_NAME="+defaultGitName(display), "HS_BOTGIT_EMAIL="+DefaultGitEmail)
}

// BuiltInGitProblemReason explains a built-in git file problem in plain words.
const BuiltInGitProblemReason = "The built-in git could not be prepared in the bot folder, because the file .hs-botgit.exe there is locked, read-only, a folder, a link, or could not be replaced. Nothing was run. Remove or rename that file, or try again in a moment."
