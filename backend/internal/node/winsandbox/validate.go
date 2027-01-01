package winsandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"unicode/utf16"
)

const (
	probeContainerName = "HandySwarm.Probe"
	botContainerPrefix = "HandySwarm.Bot."
)

// ContainerName returns the deterministic AppContainer profile name for botID.
// Using a stable per-bot name ensures the same profile is reused across runs
// so Windows AppContainer profile entries do not pile up.
func ContainerName(botID string) string {
	sum := sha256.Sum256([]byte(botID))
	return botContainerPrefix + hex.EncodeToString(sum[:12])
}

// QuoteArgs formats argv into a single Win32 command line following the exact
// Microsoft C runtime / CommandLineToArgvW quoting rules.
// It refuses an empty argv or any argument containing a NUL byte.
func QuoteArgs(argv []string) (string, error) {
	if len(argv) == 0 {
		return "", refuse(ReasonEmptyArgv, ErrEmptyArgv, "empty_argv")
	}
	var b strings.Builder
	for i, arg := range argv {
		if strings.IndexByte(arg, 0) >= 0 {
			return "", refuse(ReasonUnsafeArgument, ErrUnsafeArgument, "nul_byte")
		}
		if i > 0 {
			b.WriteByte(' ')
		}
		quoteWinArg(&b, arg)
	}
	return b.String(), nil
}

func quoteWinArg(b *strings.Builder, s string) {
	if len(s) == 0 {
		b.WriteString("\"\"")
		return
	}
	needsQuote := false
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' || s[i] == '"' {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		b.WriteString(s)
		return
	}
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			slashes++
		case '"':
			for j := 0; j < slashes*2; j++ {
				b.WriteByte('\\')
			}
			slashes = 0
			b.WriteString("\\\"")
		default:
			for j := 0; j < slashes; j++ {
				b.WriteByte('\\')
			}
			slashes = 0
			b.WriteByte(s[i])
		}
	}
	for j := 0; j < slashes*2; j++ {
		b.WriteByte('\\')
	}
	b.WriteByte('"')
}

// refusedExtensions are script/shell/shortcut extensions that CreateProcessW
// either implicitly passes through cmd.exe (where argument quoting cannot be
// made safe against %VAR%, ^, &, |, <, >) or that should never be directly
// launched.
var refusedExtensions = map[string]bool{
	".bat": true,
	".cmd": true,
	".vbs": true,
	".vbe": true,
	".js":  true,
	".jse": true,
	".wsf": true,
	".wsh": true,
	".hta": true,
	".scr": true,
	".pif": true,
	".lnk": true,
	".msc": true,
}

// dosDeviceNames are Win32 reserved device names that must be rejected in any
// path component (with or without extensions or trailing dots/spaces).
var dosDeviceNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// IsUnsafeWinPath reports whether raw uses UNC, Win32 device namespaces,
// NTFS alternate data streams, NUL bytes, or DOS reserved device names.
func IsUnsafeWinPath(raw string) bool {
	if raw == "" || strings.IndexByte(raw, 0) >= 0 {
		return true
	}
	if strings.HasPrefix(raw, "\\\\") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "\\??\\") {
		return true
	}
	rest := raw
	if len(raw) >= 2 && isASCIIAlpha(raw[0]) && raw[1] == ':' {
		rest = raw[2:]
	}
	if strings.ContainsRune(rest, ':') {
		return true
	}
	norm := strings.ReplaceAll(rest, "/", "\\")
	for _, seg := range strings.Split(norm, "\\") {
		if seg == "" {
			continue
		}
		if isReservedDeviceSegment(seg) {
			return true
		}
	}
	return false
}

func isReservedDeviceSegment(seg string) bool {
	trimmed := strings.TrimRight(seg, ". ")
	if trimmed == "" {
		return false
	}
	upper := strings.ToUpper(trimmed)
	if dosDeviceNames[upper] {
		return true
	}
	if dot := strings.IndexByte(upper, '.'); dot > 0 {
		if dosDeviceNames[upper[:dot]] {
			return true
		}
	}
	return false
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isWinAbsDrivePath(p string) bool {
	return len(p) >= 3 && isASCIIAlpha(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func hasRefusedExtension(p string) bool {
	norm := strings.ReplaceAll(p, "/", "\\")
	base := norm
	if idx := strings.LastIndexByte(norm, '\\'); idx >= 0 {
		base = norm[idx+1:]
	}
	base = strings.TrimRight(base, ". ")
	dot := strings.LastIndexByte(base, '.')
	if dot < 0 {
		return false
	}
	return refusedExtensions[strings.ToLower(base[dot:])]
}

// ValidateArgv validates the command and arguments before resolution or launch.
func ValidateArgv(argv []string) error {
	if len(argv) == 0 {
		return refuse(ReasonEmptyArgv, ErrEmptyArgv, "empty_argv")
	}
	prog := argv[0]
	if strings.TrimSpace(prog) == "" {
		return refuse(ReasonEmptyArgv, ErrEmptyArgv, "blank_program")
	}
	if IsUnsafeWinPath(prog) {
		return refuse(ReasonUnsafePath, ErrUnsafePath, "unsafe_program_path")
	}
	if hasRefusedExtension(prog) {
		return refuse(ReasonUnsafeExecutable, ErrUnsafeExecutable, "refused_extension")
	}
	for _, a := range argv {
		if strings.IndexByte(a, 0) >= 0 {
			return refuse(ReasonUnsafeArgument, ErrUnsafeArgument, "nul_byte")
		}
	}
	if isCmdExeName(prog) {
		for _, a := range argv[1:] {
			if strings.ContainsAny(a, "\r\n") {
				return refuse(ReasonUnsafeArgument, ErrUnsafeArgument, "cmd_newline")
			}
		}
	}
	return nil
}

func isCmdExeName(prog string) bool {
	norm := strings.ReplaceAll(prog, "/", "\\")
	base := norm
	if idx := strings.LastIndexByte(norm, '\\'); idx >= 0 {
		base = norm[idx+1:]
	}
	base = strings.ToLower(strings.TrimRight(base, ". "))
	return base == "cmd" || base == "cmd.exe"
}

// ValidateWorkspacePath validates that dir is a safe, non-root, non-system,
// non-user-root absolute Windows drive path.
func ValidateWorkspacePath(dir string) error {
	if dir == "" || IsUnsafeWinPath(dir) {
		return refuse(ReasonInvalidWorkspace, ErrInvalidWorkspace, "unsafe_workspace_path")
	}
	if !isWinAbsDrivePath(dir) {
		return refuse(ReasonInvalidWorkspace, ErrInvalidWorkspace, "workspace_not_absolute")
	}
	norm := strings.ReplaceAll(dir, "/", "\\")
	parts := strings.Split(norm, "\\")
	cleanParts := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		if p == ".." || p == "." {
			return refuse(ReasonInvalidWorkspace, ErrInvalidWorkspace, "workspace_dot_segment")
		}
		cleanParts = append(cleanParts, p)
	}
	if len(cleanParts) < 3 {
		return refuse(ReasonInvalidWorkspace, ErrInvalidWorkspace, "workspace_too_shallow")
	}
	top := strings.ToLower(cleanParts[1])
	switch top {
	case "windows", "program files", "program files (x86)", "programdata", "system volume information", "$recycle.bin":
		return refuse(ReasonInvalidWorkspace, ErrInvalidWorkspace, "workspace_in_system_dir")
	case "users":
		if len(cleanParts) < 4 {
			return refuse(ReasonInvalidWorkspace, ErrInvalidWorkspace, "workspace_is_user_root")
		}
	}
	return nil
}

// ValidateRelativeCwd validates a relative Cwd string before resolving it
// inside the workspace root. Empty string or "." means the workspace root.
func ValidateRelativeCwd(cwd string) error {
	if cwd == "" || cwd == "." {
		return nil
	}
	if IsUnsafeWinPath(cwd) {
		return refuse(ReasonUnsafePath, ErrUnsafePath, "unsafe_cwd")
	}
	if strings.HasPrefix(cwd, "\\") || strings.HasPrefix(cwd, "/") || isWinAbsDrivePath(cwd) {
		return refuse(ReasonPathEscape, ErrPathEscape, "cwd_absolute")
	}
	if len(cwd) >= 2 && isASCIIAlpha(cwd[0]) && cwd[1] == ':' {
		return refuse(ReasonPathEscape, ErrPathEscape, "cwd_drive_relative")
	}
	norm := strings.ReplaceAll(cwd, "/", "\\")
	for _, seg := range strings.Split(norm, "\\") {
		if seg == ".." {
			return refuse(ReasonPathEscape, ErrPathEscape, "cwd_parent_traversal")
		}
	}
	return nil
}

// ResolveExecutableWith resolves argv[0] to an absolute Windows path without
// ever searching the current working directory or workspace.
func ResolveExecutableWith(
	prog string,
	safePathDirs []string,
	existsRegularFile func(path string) bool,
) (string, error) {
	if err := ValidateArgv([]string{prog}); err != nil {
		return "", err
	}
	hasSep := strings.ContainsAny(prog, "\\/")
	if hasSep {
		if !isWinAbsDrivePath(prog) {
			return "", refuse(ReasonUnsafePath, ErrUnsafePath, "relative_executable_path")
		}
		norm := strings.ReplaceAll(prog, "/", "\\")
		for _, seg := range strings.Split(norm, "\\") {
			if seg == ".." {
				return "", refuse(ReasonPathEscape, ErrPathEscape, "executable_parent_traversal")
			}
		}
		if hasRefusedExtension(norm) {
			return "", refuse(ReasonUnsafeExecutable, ErrUnsafeExecutable, "refused_extension")
		}
		if !existsRegularFile(norm) {
			return "", refuse(ReasonCommandNotFound, ErrCommandNotFound, "not_found")
		}
		return norm, nil
	}

	candidates := []string{prog}
	lower := strings.ToLower(strings.TrimRight(prog, ". "))
	if !strings.HasSuffix(lower, ".exe") && !strings.HasSuffix(lower, ".com") {
		candidates = []string{prog + ".exe", prog + ".com"}
	}
	for _, dir := range safePathDirs {
		if dir == "" || IsUnsafeWinPath(dir) || !isWinAbsDrivePath(dir) {
			continue
		}
		cleanDir := strings.TrimRight(strings.ReplaceAll(dir, "/", "\\"), "\\")
		for _, name := range candidates {
			full := cleanDir + "\\" + name
			if hasRefusedExtension(full) {
				continue
			}
			if existsRegularFile(full) {
				return full, nil
			}
		}
	}
	return "", refuse(ReasonCommandNotFound, ErrCommandNotFound, "not_in_safe_path")
}

var deniedEnvUpper = map[string]bool{
	"PATH":                      true,
	"PATHEXT":                   true,
	"COMSPEC":                   true,
	"SYSTEMROOT":                true,
	"SYSTEMDRIVE":               true,
	"WINDIR":                    true,
	"HOME":                      true,
	"HOMEDRIVE":                 true,
	"HOMEPATH":                  true,
	"USERPROFILE":               true,
	"TEMP":                      true,
	"TMP":                       true,
	"LOCALAPPDATA":              true,
	"APPDATA":                   true,
	"PROGRAMDATA":               true,
	"LD_PRELOAD":                true,
	"PYTHONPATH":                true,
	"PYTHONSTARTUP":             true,
	"PYTHONHOME":                true,
	"NODE_OPTIONS":              true,
	"PROMPT":                    true,
	"PSMODULEPATH":              true,
	"COR_ENABLE_PROFILING":      true,
	"CORECLR_ENABLE_PROFILING":  true,
	"DOTNET_STARTUP_HOOKS":      true,
}

func isEnvDenied(key string) bool {
	u := strings.ToUpper(key)
	if deniedEnvUpper[u] {
		return true
	}
	return strings.HasPrefix(u, "GIT_")
}

// BuildCleanEnv constructs a minimal, clean environment for the sandboxed
// child process. Host environment variables are never inherited.
func BuildCleanEnv(
	systemRoot string,
	systemDrive string,
	workspaceDir string,
	extraPathDirs []string,
	request map[string]string,
	allow []string,
) ([]string, error) {
	if systemRoot == "" {
		systemRoot = "C:\\Windows"
	}
	if systemDrive == "" {
		if len(systemRoot) >= 2 && systemRoot[1] == ':' {
			systemDrive = systemRoot[:2]
		} else {
			systemDrive = "C:"
		}
	}
	sys32 := strings.TrimRight(systemRoot, "\\") + "\\System32"
	pathEntries := []string{sys32, strings.TrimRight(systemRoot, "\\")}
	for _, d := range extraPathDirs {
		if d != "" && !IsUnsafeWinPath(d) && isWinAbsDrivePath(d) {
			pathEntries = append(pathEntries, strings.ReplaceAll(d, "/", "\\"))
		}
	}

	base := []string{
		"APPDATA=" + workspaceDir,
		"COMSPEC=" + sys32 + "\\cmd.exe",
		"HOME=" + workspaceDir,
		"LOCALAPPDATA=" + workspaceDir,
		"NO_COLOR=1",
		"PATH=" + strings.Join(pathEntries, ";"),
		"PATHEXT=.EXE;.COM",
		"SystemDrive=" + systemDrive,
		"SystemRoot=" + systemRoot,
		"TEMP=" + workspaceDir,
		"TMP=" + workspaceDir,
		"USERPROFILE=" + workspaceDir,
		"WINDIR=" + systemRoot,
	}

	allowed := make(map[string]bool, len(allow))
	for _, k := range allow {
		allowed[strings.ToUpper(k)] = true
	}
	keys := make([]string, 0, len(request))
	for k := range request {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := request[k]
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.IndexByte(v, 0) >= 0 {
			return nil, refuse(ReasonUnsafeArgument, ErrUnsafeArgument, "invalid_env")
		}
		if isEnvDenied(k) || !allowed[strings.ToUpper(k)] {
			continue
		}
		base = append(base, k+"="+v)
	}
	return base, nil
}

// EncodeEnvBlockUTF16 encodes a slice of "KEY=VALUE" entries into a Win32
// CREATE_UNICODE_ENVIRONMENT double-NUL-terminated UTF-16 block.
func EncodeEnvBlockUTF16(env []string) []uint16 {
	var block []uint16
	for _, kv := range env {
		block = append(block, utf16.Encode([]rune(kv))...)
		block = append(block, 0)
	}
	if len(block) == 0 {
		block = append(block, 0)
	}
	block = append(block, 0)
	return block
}
