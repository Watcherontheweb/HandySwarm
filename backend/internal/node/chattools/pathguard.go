package chattools

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxBotIDLen  = 64
	MaxPathBytes = 512
	MaxPathDepth = 16
)

var windowsReservedNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM0": true, "COM1": true, "COM2": true, "COM3": true, "COM4": true,
	"COM5": true, "COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT0": true, "LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true,
	"LPT5": true, "LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
	"CONIN$": true, "CONOUT$": true,
}

var forbiddenVCSNames = map[string]bool{
	".git":        true,
	".gitmodules": true,
	".hg":         true,
	".svn":        true,
}

// ValidateBotID enforces a strict safe identifier for per-bot workspace folders.
func ValidateBotID(botID string) error {
	if botID == "" || len(botID) > MaxBotIDLen {
		return refuse(CodeInvalidBotID, "bot identifier is empty or too long")
	}
	if !utf8.ValidString(botID) {
		return refuse(CodeInvalidBotID, "bot identifier is not valid UTF-8")
	}
	if strings.Contains(botID, "..") {
		return refuse(CodeInvalidBotID, "bot identifier contains traversal sequence")
	}
	for i := 0; i < len(botID); i++ {
		c := botID[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return refuse(CodeInvalidBotID, "bot identifier must start with an ASCII letter or digit")
		}
		if !isAlphaNum && c != '.' && c != '_' && c != '-' {
			return refuse(CodeInvalidBotID, "bot identifier contains forbidden characters")
		}
	}
	if strings.HasSuffix(botID, ".") {
		return refuse(CodeInvalidBotID, "bot identifier cannot end with a dot")
	}
	if isWindowsReservedName(botID) || isShort83Name(botID) {
		return refuse(CodeInvalidBotID, "bot identifier uses a reserved name")
	}
	return nil
}

// ValidateRelPath validates and canonicalizes a workspace-relative path.
// It enforces identical cross-platform rules on Linux, Windows, and macOS:
// no absolute paths, no "..", no backslashes, no UNC/drive/ADS colons, no
// Windows device names, no trailing dots or spaces, no 8.3 short names, no
// VCS metadata segments, and no Unicode control/bidi/homoglyph tricks.
func ValidateRelPath(raw string, allowRoot bool) (string, error) {
	if len(raw) > MaxPathBytes {
		return "", refuse(CodeInvalidPath, "path exceeds maximum length")
	}
	if !utf8.ValidString(raw) {
		return "", refuse(CodeInvalidPath, "path is not valid UTF-8")
	}
	if raw == "" {
		if allowRoot {
			return ".", nil
		}
		return "", refuse(CodeInvalidPath, "path is required")
	}
	if raw == "." {
		if allowRoot {
			return ".", nil
		}
		return "", refuse(CodeInvalidPath, "path must name a file inside the workspace")
	}

	// Scan runes for NUL, control characters, bidi/zero-width/format chars,
	// and Unicode path-separator homoglyphs.
	for _, r := range raw {
		if r == 0 || r < 0x20 || r == 0x7f {
			return "", refuse(CodeInvalidPath, "path contains control characters")
		}
		if isForbiddenUnicode(r) {
			return "", refuse(CodeInvalidPath, "path contains forbidden Unicode characters")
		}
	}

	// Reject UNC paths, extended paths, absolute paths, and backslashes.
	if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "\\\\") {
		return "", refuse(CodePathEscape, "UNC or network paths are forbidden")
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "\\") {
		return "", refuse(CodePathEscape, "absolute paths are forbidden")
	}
	// Reject drive prefixes (C:...) and Windows Alternate Data Streams (file:stream).
	if strings.ContainsRune(raw, ':') {
		if len(raw) >= 2 && isASCIILetter(raw[0]) && raw[1] == ':' {
			return "", refuse(CodePathEscape, "drive-qualified paths are forbidden")
		}
		return "", refuse(CodeInvalidPath, "colons and alternate data streams are forbidden")
	}
	if strings.ContainsRune(raw, '\\') {
		return "", refuse(CodeInvalidPath, "backslashes are not allowed in workspace paths")
	}

	if strings.HasSuffix(raw, "/") {
		return "", refuse(CodeInvalidPath, "path must not end with a slash")
	}

	segs := strings.Split(raw, "/")
	if len(segs) > MaxPathDepth {
		return "", refuse(CodeDepthExceeded, "path exceeds maximum directory depth")
	}

	for _, seg := range segs {
		if err := validateSegment(seg); err != nil {
			return "", err
		}
	}

	return strings.Join(segs, "/"), nil
}

func validateSegment(seg string) error {
	if seg == "" {
		return refuse(CodeInvalidPath, "path contains an empty segment")
	}
	if seg == ".." {
		return refuse(CodePathEscape, "parent directory traversal is forbidden")
	}
	if seg == "." {
		return refuse(CodeInvalidPath, "dot segments are not allowed in paths")
	}
	// Windows silently strips trailing dots and spaces, which can bypass name
	// checks (e.g. ".git.", "CON ", or overwriting "foo" via "foo.").
	if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
		return refuse(CodeInvalidPath, "path segment must not end with a dot or space")
	}
	if isForbiddenVCSName(seg) {
		return refuse(CodeVCSMetadata, "version-control metadata paths are forbidden")
	}
	if isWindowsReservedName(seg) {
		return refuse(CodeInvalidPath, "reserved device names are forbidden")
	}
	if isShort83Name(seg) {
		return refuse(CodeInvalidPath, "8.3 short file names are forbidden")
	}
	return nil
}

func isForbiddenVCSName(seg string) bool {
	lower := strings.ToLower(seg)
	if forbiddenVCSNames[lower] {
		return true
	}
	for name := range forbiddenVCSNames {
		if strings.EqualFold(seg, name) {
			return true
		}
	}
	folded := foldConfusableASCII(seg)
	return forbiddenVCSNames[folded]
}

func foldConfusableASCII(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\u0130', '\u0131': // İ, ı
			b.WriteByte('i')
		case '\u017f': // long s ſ
			b.WriteByte('s')
		case '\u212a': // Kelvin sign K
			b.WriteByte('k')
		default:
			if unicode.Is(unicode.Mn, r) {
				continue
			}
			if r >= 'A' && r <= 'Z' {
				b.WriteByte(byte(r + ('a' - 'A')))
			} else {
				b.WriteRune(unicode.ToLower(r))
			}
		}
	}
	return b.String()
}

func isWindowsReservedName(seg string) bool {
	base := seg
	if idx := strings.IndexByte(base, '.'); idx >= 0 {
		base = base[:idx]
	}
	base = strings.TrimRight(base, " ")
	upper := strings.ToUpper(base)
	if windowsReservedNames[upper] {
		return true
	}
	folded := strings.ToUpper(foldConfusableASCII(base))
	return windowsReservedNames[folded]
}

func isShort83Name(seg string) bool {
	base := seg
	if idx := strings.IndexByte(base, '.'); idx >= 0 {
		base = base[:idx]
	}
	tilde := strings.IndexByte(base, '~')
	if tilde <= 0 || tilde == len(base)-1 {
		return false
	}
	suffix := base[tilde+1:]
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return false
		}
	}
	return true
}

func isForbiddenUnicode(r rune) bool {
	if r == '\u200b' || r == '\u200c' || r == '\u200d' || r == '\u200e' || r == '\u200f' || r == '\ufeff' {
		return true
	}
	if (r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') {
		return true
	}
	switch r {
	case '\uff0f', '\uff3c', '\u2215', '\u2044', '\uff0e', '\uff1a':
		return true
	}
	if r >= 0x80 && r <= 0x9f {
		return true
	}
	return false
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
