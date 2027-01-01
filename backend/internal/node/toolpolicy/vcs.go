// G5-12: neutralised version-control tools. CheckRepo and CheckGitArgv are
// pure: they read through an fs.FS only, never the real file system, never a
// clock, never the environment, and they start no process. Default deny:
// anything this file cannot prove safe is refused.
//
// Rules (plan 6.7):
//
//   - the real git directory is resolved; a .git file pointer must point
//     inside the root, else it is refused;
//   - a symlink anywhere on the path to or inside the git directory is
//     refused;
//   - objects/info/alternates, nested repositories below the root,
//     include/includeIf directives, core.hooksPath, core.fsmonitor,
//     core.sshCommand, any credential helper and any remote URL that is not
//     https:// are refused;
//   - the config is read with a small strict parser for the git config format
//     (sections, subsections, key = value, quoted values, comments) that
//     refuses anything it cannot parse;
//   - argv may not carry -c, --config-env, --exec-path, --upload-pack,
//     --receive-pack, -C or --git-dir/--work-tree.
//
// No error string carries a config value, a URL, a path or any other text
// from the repository (CONTRACT 6, 11): refusals are fixed sentences, and the
// only detail added is a config key name or a line number.
package toolpolicy

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
)

// Refusals of the version-control rules. Every rule has its own sentinel so a
// caller can tell them apart without matching text.
var (
	ErrBadRoot       = errors.New("toolpolicy: the repository root is not a clean relative path")
	ErrNoGitDir      = errors.New("toolpolicy: no version-control directory was found")
	ErrBadGitDirFile = errors.New("toolpolicy: the git directory pointer is malformed")
	ErrGitDirEscape  = errors.New("toolpolicy: the git directory is not inside the root")
	ErrSymlink       = errors.New("toolpolicy: a symlink is on the path to or inside the git directory")
	ErrAlternates    = errors.New("toolpolicy: objects/info/alternates is refused")
	ErrNestedRepo    = errors.New("toolpolicy: a nested repository below the root is refused")
	ErrBadConfig     = errors.New("toolpolicy: the git config could not be parsed strictly")
	ErrConfigInclude = errors.New("toolpolicy: an include directive is refused")
	ErrConfigKey     = errors.New("toolpolicy: a refused config key is set")
	ErrRemoteURL     = errors.New("toolpolicy: a remote URL is not https")
	ErrEmptyArgvVCS  = errors.New("toolpolicy: a git argv needs at least one argument")
	ErrForbiddenArg  = errors.New("toolpolicy: a forbidden git argument")
)

// LstatFS is an optional extension of fs.FS that reports link information for
// one path. fstest.MapFS does not implement it, so the symlink rule is inert
// there; a real file system wrapper does, and the rule then refuses every
// symlink on the path to and inside the git directory.
type LstatFS interface {
	Lstat(name string) (fs.FileInfo, error)
}

// forbiddenGitArgs are the long git options that may never appear in an argv.
var forbiddenGitArgs = map[string]bool{
	"--config-env":   true,
	"--exec-path":    true,
	"--upload-pack":  true,
	"--receive-pack": true,
	"--git-dir":      true,
	"--work-tree":    true,
}

// CheckRepo refuses a repository that the node may not touch. root is a clean
// path relative to fsys; "." or "" is the root of fsys. The check is pure: it
// opens nothing outside fsys and reads no clock.
func CheckRepo(fsys fs.FS, root string) error {
	if fsys == nil {
		return ErrNoGitDir
	}
	base, err := cleanRepoRoot(root)
	if err != nil {
		return err
	}
	if err := checkNoSymlinksOnPath(fsys, base); err != nil {
		return err
	}
	gitdir, err := resolveGitDir(fsys, base)
	if err != nil {
		return err
	}
	if err := checkNoSymlinksOnPath(fsys, gitdir); err != nil {
		return err
	}
	if err := checkNoSymlinksInside(fsys, gitdir); err != nil {
		return err
	}
	if err := checkAlternates(fsys, gitdir); err != nil {
		return err
	}
	if err := checkNestedRepos(fsys, base, gitdir); err != nil {
		return err
	}
	return checkRepoConfig(fsys, gitdir)
}

// CheckGitArgv refuses a git argv that carries an option which can move the
// git directory, inject config, run an external program or reach out of the
// sandbox. It is pure and lexical: it never looks at the file system.
func CheckGitArgv(argv []string) error {
	if len(argv) == 0 {
		return ErrEmptyArgvVCS
	}
	for _, a := range argv {
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("%w: embedded NUL byte", ErrForbiddenArg)
		}
		if a == "--" {
			// Everything after the end-of-options marker is a path.
			return nil
		}
		if strings.HasPrefix(a, "--") {
			name := a
			if i := strings.IndexByte(a, '='); i >= 0 {
				name = a[:i]
			}
			if forbiddenGitArgs[name] {
				return fmt.Errorf("%w: %s", ErrForbiddenArg, name)
			}
			continue
		}
		if len(a) > 1 && a[0] == '-' {
			// A short option cluster. -c and -C inject config or change the
			// directory, so a cluster carrying either letter is refused.
			for i := 1; i < len(a); i++ {
				if a[i] == 'c' || a[i] == 'C' {
					return fmt.Errorf("%w: short option", ErrForbiddenArg)
				}
			}
		}
	}
	return nil
}

// cleanRepoRoot normalises root to a clean relative path inside fsys. A root
// that is absolute, that carries a backslash or that carries a ".." segment is
// refused rather than cleaned: the caller's intent is then unclear and the
// default is deny.
func cleanRepoRoot(root string) (string, error) {
	r := root
	if r == "" {
		return ".", nil
	}
	if strings.ContainsRune(r, '\\') || path.IsAbs(r) {
		return "", ErrBadRoot
	}
	for _, seg := range strings.Split(r, "/") {
		if seg == ".." {
			return "", ErrBadRoot
		}
	}
	clean := path.Clean(r)
	if clean == "." {
		return ".", nil
	}
	if !fs.ValidPath(clean) {
		return "", ErrBadRoot
	}
	return clean, nil
}

// resolveGitDir finds the real git directory of the repository at root. A
// .git directory is used as it is. A .git file is a pointer: its target must
// be a relative path that stays inside root, so an absolute target is
// refused because it cannot be shown to stay inside.
func resolveGitDir(fsys fs.FS, root string) (string, error) {
	p := joinRepoPath(root, ".git")
	info, err := fs.Stat(fsys, p)
	if err != nil {
		return "", ErrNoGitDir
	}
	if info.IsDir() {
		return p, nil
	}
	data, err := fs.ReadFile(fsys, p)
	if err != nil {
		return "", ErrNoGitDir
	}
	target, ok := parseGitDirPointer(string(data))
	if !ok {
		return "", ErrBadGitDirFile
	}
	if path.IsAbs(target) {
		return "", ErrGitDirEscape
	}
	abs := path.Clean(path.Join(path.Dir(p), target))
	rel, ok := relUnderRoot(root, abs)
	if !ok {
		return "", ErrGitDirEscape
	}
	gitdir := joinRepoPath(root, rel)
	if fi, err := fs.Stat(fsys, gitdir); err != nil || !fi.IsDir() {
		return "", ErrNoGitDir
	}
	return gitdir, nil
}

// parseGitDirPointer reads the body of a .git pointer file. It accepts one
// line of the form "gitdir: <relative path>" and refuses anything else.
func parseGitDirPointer(s string) (string, bool) {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	if strings.Contains(s, "\r") {
		return "", false
	}
	s = strings.TrimSuffix(s, "\n")
	if strings.ContainsAny(s, "\n") {
		return "", false
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
		return "", false
	}
	const prefix = "gitdir:"
	if len(trimmed) <= len(prefix) || !strings.EqualFold(trimmed[:len(prefix)], prefix) {
		return "", false
	}
	rest := strings.TrimSpace(trimmed[len(prefix):])
	if rest == "" || strings.ContainsAny(rest, "\"'`|;&$*?[]{}") {
		return "", false
	}
	if strings.ContainsRune(rest, 0) {
		return "", false
	}
	return rest, true
}

// relUnderRoot reports whether p stays at or below root, lexically.
func relUnderRoot(root, p string) (string, bool) {
	if root == "." || root == "" {
		return p, p != "" && p != "." && p != ".." && !strings.HasPrefix(p, "../")
	}
	if p == root {
		return ".", true
	}
	prefix := root + "/"
	if strings.HasPrefix(p, prefix) {
		return p[len(prefix):], true
	}
	return "", false
}

func joinRepoPath(root, name string) string {
	if root == "." || root == "" {
		return name
	}
	return root + "/" + name
}

// checkNoSymlinksOnPath refuses a symlink in any component of p. It is inert
// when fsys does not report link information.
func checkNoSymlinksOnPath(fsys fs.FS, p string) error {
	l, ok := fsys.(LstatFS)
	if !ok {
		return nil
	}
	if p == "" || p == "." {
		return nil
	}
	cur := ""
	for _, seg := range strings.Split(p, "/") {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		fi, err := l.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return ErrSymlink
		}
	}
	return nil
}

// checkNoSymlinksInside refuses a symlink anywhere under dir.
func checkNoSymlinksInside(fsys fs.FS, dir string) error {
	l, ok := fsys.(LstatFS)
	if !ok {
		return nil
	}
	return fs.WalkDir(fsys, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := l.Lstat(p)
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return ErrSymlink
		}
		return nil
	})
}

// checkAlternates refuses a repository whose objects are borrowed from
// another object store.
func checkAlternates(fsys fs.FS, gitdir string) error {
	if _, err := fs.Stat(fsys, joinRepoPath(gitdir, "objects/info/alternates")); err == nil {
		return ErrAlternates
	}
	return nil
}

// checkNestedRepos refuses a second repository below the root.
func checkNestedRepos(fsys fs.FS, root, gitdir string) error {
	pointer := joinRepoPath(root, ".git")
	return fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root || p == pointer {
			return nil
		}
		if p == gitdir || strings.HasPrefix(p, gitdir+"/") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.Name() == ".git" {
			return ErrNestedRepo
		}
		return nil
	})
}

// checkRepoConfig reads and strictly parses the git config of a repository
// and refuses every directive on the list.
func checkRepoConfig(fsys fs.FS, gitdir string) error {
	data, err := fs.ReadFile(fsys, joinRepoPath(gitdir, "config"))
	if err != nil {
		// A repository with no config file carries no directive to refuse.
		return nil
	}
	entries, err := parseGitConfig(string(data))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.section == "include" || e.section == "includeif" {
			return ErrConfigInclude
		}
		if e.section == "core" {
			switch e.key {
			case "hookspath", "fsmonitor", "sshcommand":
				return fmt.Errorf("%w: core.%s", ErrConfigKey, e.key)
			}
		}
		if e.section == "credential" && e.key == "helper" {
			return fmt.Errorf("%w: credential.helper", ErrConfigKey)
		}
		if e.section == "remote" && (e.key == "url" || e.key == "pushurl") {
			if !strings.HasPrefix(strings.ToLower(e.value), "https://") {
				return ErrRemoteURL
			}
		}
		if e.section == "url" && e.key == "insteadof" {
			// A rewrite can turn an https URL into another transport.
			return ErrRemoteURL
		}
	}
	return nil
}

// configEntry is one parsed git config variable.
type configEntry struct {
	section    string
	subsection string
	key        string
	value      string
}

// parseGitConfig is the small strict parser for the git config format:
// sections, subsections, "key = value", "key value", quoted values and
// comments. Leading whitespace on a variable line is indentation, which the
// format allows, so it is trimmed; anything else the parser cannot read is
// refused, including a key before any section, an unterminated quote, an
// unknown escape and a stray carriage return.
func parseGitConfig(data string) ([]configEntry, error) {
	data = strings.ReplaceAll(data, "\r\n", "\n")
	if strings.Contains(data, "\r") {
		return nil, fmt.Errorf("%w: carriage return", ErrBadConfig)
	}
	var out []configEntry
	section, subsection := "", ""
	inSection := false
	lines := strings.Split(data, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if trimmed[0] == '#' || trimmed[0] == ';' {
			continue
		}
		if trimmed[0] == '[' {
			name, sub, ok := parseSectionHeader(trimmed)
			if !ok {
				return nil, fmt.Errorf("%w: line %d", ErrBadConfig, i+1)
			}
			section, subsection = name, sub
			inSection = true
			continue
		}
		if !inSection {
			return nil, fmt.Errorf("%w: line %d: a key before any section", ErrBadConfig, i+1)
		}
		key, value, ok := parseConfigVariable(trimmed)
		if !ok {
			return nil, fmt.Errorf("%w: line %d", ErrBadConfig, i+1)
		}
		out = append(out, configEntry{section: section, subsection: subsection, key: key, value: value})
	}
	return out, nil
}

// parseSectionHeader parses "[section]" or "[section "subsection"]".
func parseSectionHeader(s string) (string, string, bool) {
	if len(s) < 2 || s[0] != '[' || s[len(s)-1] != ']' {
		return "", "", false
	}
	inner := s[1 : len(s)-1]
	q := strings.IndexByte(inner, '"')
	if q < 0 {
		name := strings.TrimRight(inner, " \t")
		if name == "" || strings.TrimLeft(inner, " \t") != name {
			return "", "", false
		}
		if strings.ContainsAny(name, " \t[]\"\\;#=") {
			return "", "", false
		}
		return strings.ToLower(name), "", true
	}
	name := strings.TrimRight(inner[:q], " \t")
	if name == "" || strings.ContainsAny(name, " \t[]\"\\;#=") {
		return "", "", false
	}
	sub, ok := unquoteGit(inner[q:])
	if !ok {
		return "", "", false
	}
	return strings.ToLower(name), sub, true
}

// parseConfigVariable parses one "key = value", "key: value" or "key value"
// line. The key is lowercased; the value keeps its case.
func parseConfigVariable(line string) (string, string, bool) {
	i := 0
	for i < len(line) {
		c := line[i]
		if c == '=' || c == ':' || c == ' ' || c == '\t' {
			break
		}
		i++
	}
	if i == 0 {
		return "", "", false
	}
	key := line[:i]
	if strings.ContainsAny(key, " \t=:[]\"\\;#") {
		return "", "", false
	}
	rest := strings.TrimLeft(line[i:], " \t")
	if strings.HasPrefix(rest, "=") || strings.HasPrefix(rest, ":") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	value, _, ok := splitConfigValue(rest)
	if !ok {
		return "", "", false
	}
	return strings.ToLower(key), value, true
}

// splitConfigValue splits a value into its text and whether it was quoted.
func splitConfigValue(rest string) (string, bool, bool) {
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" {
		return "", false, true
	}
	if rest[0] != '"' {
		return strings.TrimRight(rest, " \t"), false, true
	}
	for i := 1; i < len(rest); i++ {
		if rest[i] == '\\' {
			i++
			continue
		}
		if rest[i] == '"' {
			v, ok := unquoteGit(rest[:i+1])
			if !ok {
				return "", false, false
			}
			if strings.Trim(rest[i+1:], " \t") != "" {
				return "", false, false
			}
			return v, true, true
		}
	}
	return "", false, false
}

// unquoteGit unquotes a git quoted string, refusing unknown escapes and any
// unescaped quote inside the body.
func unquoteGit(s string) (string, bool) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", false
	}
	body := s[1 : len(s)-1]
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c == '\\' {
			if i+1 >= len(body) {
				return "", false
			}
			n := body[i+1]
			switch n {
			case '"', '\\':
				b.WriteByte(n)
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'b':
				b.WriteByte('\b')
			default:
				return "", false
			}
			i++
			continue
		}
		if c == '"' {
			return "", false
		}
		b.WriteByte(c)
	}
	return b.String(), true
}
