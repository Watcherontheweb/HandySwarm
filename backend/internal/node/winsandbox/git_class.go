package winsandbox

import "strings"

// GitCommandReadOnly reports whether a direct git command is certain to change
// nothing. It is deliberately strict: any -c override, any option or argument
// that is not on the known read-only list, and anything that is not a direct
// git call counts as a write, so it goes through approval.
func GitCommandReadOnly(argv []string) bool {
	if !isGitName(firstOrEmpty(argv)) {
		return false
	}
	i := 1
	for i < len(argv) {
		switch argv[i] {
		case "--no-pager", "-P", "--no-optional-locks":
			i++
			continue
		case "--version":
			return i == len(argv)-1
		case "-C":
			// -C only changes the folder; it must stay inside the workspace,
			// which the built-in git checks itself.
			i += 2
			continue
		}
		break
	}
	if i >= len(argv) {
		return false
	}
	sub := argv[i]
	rest := argv[i+1:]
	safePath := func(p string) bool {
		// paths after -- are fine; anything starting with - is an option
		return true
	}
	_ = safePath
	switch sub {
	case "status":
		return onlyAllowed(rest, []string{"-s", "--short", "-b", "--branch", "--porcelain", "--porcelain=v1", "-u", "--untracked-files", "--untracked-files=all", "--untracked-files=normal", "--untracked-files=no", "--no-renames"}, true)
	case "log":
		for _, r := range rest {
			if isCountFlag(r) {
				continue
			}
			if !onlyAllowed([]string{r}, []string{"--oneline", "--no-decorate", "--decorate", "-n", "--max-count"}, true) {
				return false
			}
		}
		return true
	case "diff":
		return onlyAllowed(rest, []string{"--cached", "--staged", "--no-color", "-p", "--patch", "--no-renames", "--no-ext-diff", "--no-textconv", "--stat"}, true)
	case "show":
		return onlyAllowed(rest, []string{"--no-color", "--no-ext-diff", "--no-textconv"}, true)
	case "rev-parse":
		return onlyAllowed(rest, []string{"--short", "--show-toplevel", "--git-dir", "--abbrev-ref", "--is-inside-work-tree"}, true)
	case "branch":
		// listing only: every argument must be a listing option
		for _, r := range rest {
			switch r {
			case "-l", "--list", "-a", "--all", "-v", "-vv", "--show-current":
			default:
				return false
			}
		}
		return true
	}
	return false
}

func isCountFlag(r string) bool {
	if len(r) < 2 || r[0] != '-' {
		return false
	}
	for _, c := range r[1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// onlyAllowed accepts known options and, when pathsOK, plain arguments that do
// not start with '-' (paths or revisions). "--" ends options. Output-to-file
// options and unknown options are rejected.
func onlyAllowed(args []string, allowed []string, pathsOK bool) bool {
	end := false
	for _, a := range args {
		if !end && a == "--" {
			end = true
			continue
		}
		if !end && strings.HasPrefix(a, "-") && a != "-" {
			ok := false
			for _, x := range allowed {
				if a == x {
					ok = true
				}
			}
			if !ok {
				return false
			}
			continue
		}
		if !pathsOK {
			return false
		}
	}
	return true
}

func firstOrEmpty(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	return argv[0]
}
