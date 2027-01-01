package chatwire

import (
	"path"
	"strings"
)

// ListingHint is returned when a bot tries a folder listing command that the
// Windows sandbox currently denies.
const ListingHint = "Folder listing commands (dir, ls, and Get-ChildItem outside PowerShell -Command) are not available to commands on Windows. Use the list_dir tool instead."

// PowerShellStartupNote is added to a PowerShell command result when the
// runner started PowerShell in the bot folder.
const PowerShellStartupNote = "(PowerShell was started in your bot folder, so relative paths are inside it.)"

// PerUserProgramReason is returned when a program installed only for one
// user cannot start inside the Windows sandbox.
const PerUserProgramReason = "program_not_available_in_sandbox: this program is installed only for one user and cannot start inside the Windows sandbox"

func programName(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	n := strings.ToLower(strings.ReplaceAll(argv[0], "\\", "/"))
	n = path.Base(n)
	return strings.TrimSuffix(n, ".exe")
}

func windowsListingCommand(argv []string) string {
	switch programName(argv) {
	case "dir", "ls", "get-childitem", "gci":
		return ListingHint
	}
	if len(argv) < 3 {
		return ""
	}
	switch programName(argv) {
	case "cmd":
		// cmd /c dir and vol still fail with "Access is denied".
		for _, a := range argv[1:] {
			switch strings.ToLower(strings.TrimSpace(a)) {
			case "dir", "ls", "get-childitem", "gci":
				return ListingHint
			}
		}
	case "powershell", "pwsh":
		// PowerShell -Command runs with the Bot drive, so Get-ChildItem
		// lists the bot folder. Only ls is still answered with the hint.
		for _, a := range argv[1:] {
			if strings.ToLower(strings.TrimSpace(a)) == "ls" {
				return ListingHint
			}
		}
	}
	return ""
}

func perUserProgramFailure(argv []string, exit int, stderr string) string {
	if exit == 0 {
		return ""
	}
	name := programName(argv)
	perUser := map[string]bool{"python": true, "python3": true, "py": true, "pip": true, "node": true, "npm": true}
	if !perUser[name] {
		return ""
	}
	s := strings.ToLower(stderr)
	if exit == 9009 || strings.Contains(s, "access is denied") || strings.Contains(s, "not recognized") || strings.Contains(s, "permission denied") || strings.TrimSpace(s) == "" {
		return PerUserProgramReason
	}
	return ""
}
