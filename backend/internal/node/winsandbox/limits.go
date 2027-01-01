package winsandbox

import (
	"errors"
	"strings"
)

// CommandLimit is one honest limit of commands inside the Windows sandbox:
// a fixed machine-readable code plus a plain-English reason.
type CommandLimit struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

const (
	LimitGitUnavailable         = "git_unavailable"
	LimitCmdDirUnavailable      = "cmd_dir_unavailable"
	LimitPerUserProgramsMissing = "per_user_programs_unavailable"
	LimitPowerShellCommandOnly  = "powershell_command_only"
)

// CommandLimits returns the known limits of Windows sandbox commands, so the
// app and the model can be told what cannot work.
func CommandLimits() []CommandLimit {
	return []CommandLimit{
		{LimitGitUnavailable, "Direct git commands run with the built-in git on Windows. git run through cmd or PowerShell is refused: run a direct git command instead, one git command at a time."},
		{LimitCmdDirUnavailable, "cmd dir and vol cannot list folders on Windows. Use the list_dir tool, or PowerShell Get-ChildItem with -Command."},
		{LimitPerUserProgramsMissing, "Programs installed only for one user, such as a per-user Python, cannot start inside the Windows sandbox. Programs installed for all users under Program Files may work."},
		{LimitPowerShellCommandOnly, "PowerShell runs only with -Command. -File, -EncodedCommand and interactive use are not supported."},
	}
}

const (
	// ReasonCommandUnavailable is returned for a command that cannot work on Windows.
	ReasonCommandUnavailable Reason = "command_unavailable"
	// ReasonUnsupportedPowerShell is returned for PowerShell modes other than -Command.
	ReasonUnsupportedPowerShell Reason = "unsupported_powershell_mode"
)

var (
	ErrCommandUnavailable    = errors.New("winsandbox: this command cannot work inside the Windows sandbox")
	ErrUnsupportedPowerShell = errors.New("winsandbox: this PowerShell mode is not supported inside the Windows sandbox")
)

// Plain reasons for refusals. Fixed text, never includes bot input.
const (
	GitUnavailableReason = "git is not available to commands on Windows, because it checks folders above the bot workspace and the sandbox does not allow that. Nothing was run and no approval is needed."
	// GitShellReason is returned when git is run through cmd or PowerShell.
	GitShellReason = `git cannot run through cmd or PowerShell on Windows. Run a direct git command instead, one git command at a time, for example ["git", "status"]. To commit, run git add first, then git commit -m "message" as a separate command. Nothing was run and no approval is needed.`
	PowerShellEncodedReason     = "-EncodedCommand is not supported for PowerShell on Windows. Use -Command instead."
	PowerShellFileReason        = "-File is not supported for PowerShell on Windows. Use -Command instead."
	PowerShellInteractiveReason = "Interactive PowerShell is not supported on Windows. Use -Command followed by the command."
)

func programBase(prog string) string {
	norm := strings.ReplaceAll(prog, "/", "\\")
	base := norm
	if i := strings.LastIndexByte(norm, '\\'); i >= 0 {
		base = norm[i+1:]
	}
	base = strings.ToLower(strings.TrimRight(base, ". "))
	return strings.TrimSuffix(base, ".exe")
}

func isPowerShellName(prog string) bool {
	b := programBase(prog)
	return b == "powershell" || b == "pwsh"
}

func isGitName(prog string) bool {
	return programBase(prog) == "git"
}

// switchName drops a leading switch marker and lower-cases the name. inline is
// the value in forms like -Command:..., and hasInline says whether ':' was present.
func switchName(a string) (name, inline string, hasInline, ok bool) {
	if a == "" {
		return "", "", false, false
	}
	r := []rune(a)
	switch r[0] {
	case '-', '/', '\u2013', '\u2014', '\u2015':
	default:
		return "", "", false, false
	}
	s := string(r[1:])
	if i := strings.IndexByte(s, ':'); i >= 0 {
		return strings.ToLower(s[:i]), s[i+1:], true, true
	}
	return strings.ToLower(s), "", false, true
}

// psSwitch classifies a PowerShell switch by prefix, as PowerShell itself does.
func psSwitch(a string) (kind, inline string, hasInline, ok bool) {
	name, inline, hasInline, ok := switchName(a)
	if !ok || name == "" {
		return "", "", false, false
	}
	switch {
	case strings.HasPrefix("encodedcommand", name):
		return "encoded", inline, hasInline, true
	case strings.HasPrefix("command", name):
		return "command", inline, hasInline, true
	case strings.HasPrefix("file", name):
		return "file", inline, hasInline, true
	}
	return "other", inline, hasInline, true
}

// commandWords splits shell text into segments at command separators and
// returns the first word of each segment.
func commandWords(a string) []string {
	segs := strings.FieldsFunc(a, func(r rune) bool {
		return r == '&' || r == '|' || r == '(' || r == ';' || r == '\n' || r == '\r'
	})
	var out []string
	for _, s := range segs {
		f := strings.Fields(strings.ReplaceAll(s, `"`, " "))
		if len(f) > 0 {
			out = append(out, strings.TrimLeft(f[0], "&@. "))
		}
	}
	return out
}

func mentionsGitAsCommand(words []string) bool {
	for _, w := range words {
		if isGitName(strings.Trim(w, `"'`)) {
			return true
		}
	}
	return false
}

// CheckCommand refuses, before any approval is requested, commands that cannot
// work inside the Windows sandbox and unsupported PowerShell modes. It returns
// nil when the command may proceed to approval. Use RefusalReason for the
// plain explanation.
func CheckCommand(argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	if isGitName(argv[0]) && !builtinGitAllowed() {
		return refuse(ReasonCommandUnavailable, ErrCommandUnavailable, "git_unavailable")
	}
	switch programBase(argv[0]) {
	case "cmd":
		for _, a := range argv[1:] {
			if mentionsGitAsCommand(shellWords(a)) {
				return refuse(ReasonCommandUnavailable, ErrCommandUnavailable, "git_via_shell")
			}
		}
	}
	if isPowerShellName(argv[0]) {
		plan, err := planPowerShell(argv, "C:\\ws")
		if err != nil {
			return err
		}
		for _, a := range plan.botCommand {
			if mentionsGitAsCommand(shellWords(a)) {
				return refuse(ReasonCommandUnavailable, ErrCommandUnavailable, "git_via_shell")
			}
		}
	}
	return nil
}

// RefusalReason returns the plain reason for a refusal from CheckCommand or
// Run, or "" when err is not one of those refusals.
func RefusalReason(err error) string {
	var re *RefusalError
	if !errors.As(err, &re) {
		return ""
	}
	switch re.Details {
	case "git_unavailable":
		return GitUnavailableReason
	case "git_via_shell":
		return GitShellReason
	case "builtin_git_file_locked", "builtin_git_file_changed", "builtin_git_file_not_regular", "builtin_git_file_link", "builtin_git_file_not_replaceable", "builtin_git_file_unreadable", "builtin_git_file_not_writable":
		return BuiltInGitProblemReason
	case "powershell_encoded":
		return PowerShellEncodedReason
	case "powershell_file":
		return PowerShellFileReason
	case "powershell_interactive", "powershell_command_missing":
		return PowerShellInteractiveReason
	}
	return ""
}

// psQuoteSingle quotes s as a PowerShell single-quoted literal.
func psQuoteSingle(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// PowerShellStartupStep returns the fixed start-up step for a workspace: a
// constant plus the safely quoted workspace path. It never contains bot text.
func PowerShellStartupStep(workspaceDir string) string {
	return "New-PSDrive -Name Bot -PSProvider FileSystem -Root " + psQuoteSingle(workspaceDir) + " -Scope Global | Out-Null; Set-Location -LiteralPath 'Bot:\\'; "
}

type psPlan struct {
	argv       []string
	added      bool
	botCommand []string
}

// planPowerShell rewrites PowerShell argv for -Command only, putting the fixed
// start-up step in front of the bot's command text, which is kept exactly.
func planPowerShell(argv []string, workspaceDir string) (psPlan, error) {
	seenCommand := false
	cmdIdx := -1
	inlineCmd := false
	for i := 1; i < len(argv); i++ {
		kind, _, hasInline, ok := psSwitch(argv[i])
		if !ok {
			if seenCommand && cmdIdx == -1 {
				cmdIdx = i
			}
			continue
		}
		switch kind {
		case "encoded":
			return psPlan{}, refuse(ReasonUnsupportedPowerShell, ErrUnsupportedPowerShell, "powershell_encoded")
		case "file":
			return psPlan{}, refuse(ReasonUnsupportedPowerShell, ErrUnsupportedPowerShell, "powershell_file")
		case "command":
			seenCommand = true
			if hasInline && cmdIdx == -1 {
				cmdIdx = i
				inlineCmd = true
			}
		}
	}
	if !seenCommand {
		return psPlan{}, refuse(ReasonUnsupportedPowerShell, ErrUnsupportedPowerShell, "powershell_interactive")
	}
	if cmdIdx == -1 {
		return psPlan{}, refuse(ReasonUnsupportedPowerShell, ErrUnsupportedPowerShell, "powershell_command_missing")
	}
	out := append([]string(nil), argv...)
	step := PowerShellStartupStep(workspaceDir)
	var bot []string
	if inlineCmd {
		colon := strings.IndexByte(argv[cmdIdx], ':')
		out[cmdIdx] = argv[cmdIdx][:colon+1] + step + argv[cmdIdx][colon+1:]
		bot = append(bot, argv[cmdIdx][colon+1:])
	} else {
		out[cmdIdx] = step + argv[cmdIdx]
		bot = append(bot, argv[cmdIdx])
	}
	bot = append(bot, argv[cmdIdx+1:]...)
	return psPlan{argv: out, added: true, botCommand: bot}, nil
}

// shellWords returns the first word of each command segment, and also the word
// after cmd switches such as /c and after call, so chained forms are caught.
func shellWords(a string) []string {
	segs := strings.FieldsFunc(a, func(r rune) bool {
		return r == '&' || r == '|' || r == '(' || r == ')' || r == ';' || r == ',' || r == '\n' || r == '\r' || r == '{' || r == '}'
	})
	var out []string
	for _, s := range segs {
		f := strings.Fields(s)
		for i, w := range f {
			w = strings.TrimLeft(w, "&@. ")
			if i == 0 {
				out = append(out, w)
				continue
			}
			if strings.ContainsAny(w, `\/`) && isGitName(strings.Trim(w, "'\"")) {
				out = append(out, "git")
			}
			prev := strings.ToLower(strings.TrimLeft(f[i-1], "&@. "))
			if prev == "/c" || prev == "/k" || prev == "call" || prev == "-command" || prev == "-c" || prev == "start" {
				out = append(out, w)
			}
		}
	}
	return out
}
