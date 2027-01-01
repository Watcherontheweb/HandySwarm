package botgit

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ---------- ignore rules ----------

type ignoreRule struct {
	re      *regexp.Regexp
	negate  bool
	dirOnly bool
}

type ignorer struct {
	rules []ignoreRule
}

func globToRegexp(pat string) string {
	var b strings.Builder
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		switch c {
		case '*':
			if i+1 < len(pat) && pat[i+1] == '*' {
				b.WriteString(".*")
				i++
				if i+1 < len(pat) && pat[i+1] == '/' {
					i++
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '[', ']':
			b.WriteByte(c)
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String()
}

func (ig *ignorer) addFile(p, base string) {
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var r ignoreRule
		if strings.HasPrefix(line, "!") {
			r.negate = true
			line = line[1:]
		}
		if strings.HasSuffix(line, "/") {
			r.dirOnly = true
			line = strings.TrimSuffix(line, "/")
		}
		anchored := strings.Contains(strings.TrimSuffix(line, "/"), "/")
		line = strings.TrimPrefix(line, "/")
		prefix := ""
		if base != "" {
			prefix = regexp.QuoteMeta(base) + "/"
		}
		var expr string
		if anchored {
			expr = "^" + prefix + globToRegexp(line) + "$"
		} else {
			expr = "^" + prefix + "(.*/)?" + globToRegexp(line) + "$"
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			continue
		}
		r.re = re
		ig.rules = append(ig.rules, r)
	}
}

// ignored reports whether slash path p (a file or dir) is ignored.
func (ig *ignorer) ignored(p string, isDir bool) bool {
	res := false
	// check the path and its parent directories
	parts := strings.Split(p, "/")
	for i := 1; i <= len(parts); i++ {
		sub := strings.Join(parts[:i], "/")
		subDir := i < len(parts) || isDir
		for _, r := range ig.rules {
			if r.dirOnly && !subDir {
				continue
			}
			if r.re.MatchString(sub) {
				res = !r.negate
			}
		}
	}
	return res
}

func (r *Repo) loadIgnores() *ignorer {
	ig := &ignorer{}
	ig.addFile(r.gitPath("info", "exclude"), "")
	return ig
}

// ---------- working tree ----------

type workFile struct {
	mode string
	path string // absolute
}

// scanWork lists files under the repository root (slash paths), skipping .git
// and ignored untracked paths. Tracked paths are always included.
func (r *Repo) scanWork(tracked map[string]bool) (map[string]workFile, error) {
	ig := r.loadIgnores()
	out := map[string]workFile{}
	var walk func(dir, rel string) error
	walk = func(dir, rel string) error {
		ig.addFile(filepath.Join(dir, ".gitignore"), rel)
		ents, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range ents {
			name := e.Name()
			if rel == "" && (strings.EqualFold(name, ".git") || strings.EqualFold(name, ".hs-botgit.exe")) {
				continue
			}
			p := name
			if rel != "" {
				p = rel + "/" + name
			}
			full := filepath.Join(dir, name)
			st, err := os.Lstat(full)
			if err != nil {
				continue
			}
			if st.IsDir() {
				if ig.ignored(p, true) && !hasTrackedUnder(tracked, p) {
					continue
				}
				if exists(filepath.Join(full, ".git")) {
					// nested repository: git records it as a gitlink; skip contents
					continue
				}
				if err := walk(full, p); err != nil {
					return err
				}
				continue
			}
			if ig.ignored(p, false) && !tracked[p] {
				continue
			}
			mode := "100644"
			if st.Mode()&os.ModeSymlink != 0 {
				mode = "120000"
			} else if st.Mode()&0o111 != 0 {
				mode = "100755"
			}
			out[p] = workFile{mode, full}
		}
		return nil
	}
	if err := walk(r.Root, ""); err != nil {
		return nil, err
	}
	return out, nil
}

func hasTrackedUnder(tracked map[string]bool, dir string) bool {
	for t := range tracked {
		if strings.HasPrefix(t, dir+"/") {
			return true
		}
	}
	return false
}

func readWork(w workFile) ([]byte, error) {
	if w.mode == "120000" {
		t, err := os.Readlink(w.path)
		return []byte(filepath.ToSlash(t)), err
	}
	return os.ReadFile(w.path)
}

// statMatches compares a file with its index entry cheaply.
func statMatches(e indexEntry, full string) bool {
	st, err := os.Lstat(full)
	if err != nil {
		return false
	}
	if uint32(st.Size()) != e.size && e.size != 0 {
		// size differs; on Windows symlinks report size 0 sometimes, so fall through to content check
	}
	mt := st.ModTime()
	return uint32(mt.Unix()) == e.mtimeS && uint32(mt.Nanosecond()) == e.mtimeN && uint32(st.Size()) == e.size
}

func fillStat(e *indexEntry, full string) {
	st, err := os.Lstat(full)
	if err != nil {
		return
	}
	mt := st.ModTime()
	e.mtimeS = uint32(mt.Unix())
	e.mtimeN = uint32(mt.Nanosecond())
	e.ctimeS = e.mtimeS
	e.ctimeN = e.mtimeN
	e.size = uint32(st.Size())
}

// ---------- path handling ----------

// relPath turns a user path into a slash path relative to the repo root.
// It refuses anything outside the root.
func (r *Repo) relPath(cwd, p string) (string, error) {
	if p == "." {
		p = cwd
	}
	abs := p
	if !filepath.IsAbs(p) {
		abs = filepath.Join(cwd, p)
	}
	abs = filepath.Clean(abs)
	rel, err := filepath.Rel(r.Root, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path '%s' is outside the repository", p)
	}
	rel = filepath.ToSlash(rel)
	if rel == "." {
		return "", nil
	}
	if strings.EqualFold(strings.Split(rel, "/")[0], ".git") {
		return "", fmt.Errorf("path '%s' is inside .git", p)
	}
	// refuse to pass through a symlinked folder
	parts := strings.Split(rel, "/")
	cur := r.Root
	for _, part := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, part)
		if st, err := os.Lstat(cur); err == nil && st.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("path '%s' goes through a link", p)
		}
	}
	return rel, nil
}

func underAny(p string, specs []string) bool {
	if len(specs) == 0 {
		return true
	}
	for _, s := range specs {
		if s == "" || p == s || strings.HasPrefix(p, s+"/") {
			return true
		}
		if ok, _ := path.Match(s, p); ok {
			return true
		}
	}
	return false
}

// ---------- state comparison ----------

type state struct {
	head    oid
	headRef string
	ix      *index
	headT   flatTree
	indexT  flatTree // stage 0
	work    map[string]workFile
	workIDs map[string]treeEntry
}

func (r *Repo) loadState() (*state, error) {
	s := &state{headT: flatTree{}, indexT: flatTree{}, workIDs: map[string]treeEntry{}}
	h, ref, err := r.headCommit()
	if err != nil {
		return nil, err
	}
	s.head, s.headRef = h, ref
	if !h.isZero() {
		c, err := r.readCommit(h)
		if err != nil {
			return nil, err
		}
		if err := r.flatten(c.tree, "", s.headT); err != nil {
			return nil, err
		}
	}
	ix, err := r.readIndex()
	if err != nil {
		return nil, err
	}
	s.ix = ix
	tracked := map[string]bool{}
	for _, e := range ix.entries {
		tracked[e.name] = true
		if e.stage == 0 {
			s.indexT[e.name] = treeEntry{fmt.Sprintf("%06o", e.mode), path.Base(e.name), e.id}
		}
	}
	w, err := r.scanWork(tracked)
	if err != nil {
		return nil, err
	}
	s.work = w
	return s, nil
}

// workEntry returns the worktree content id for p, using the stat cache when possible.
func (r *Repo) workEntry(s *state, p string) (treeEntry, bool, error) {
	if e, ok := s.workIDs[p]; ok {
		return e, true, nil
	}
	w, ok := s.work[p]
	if !ok {
		return treeEntry{}, false, nil
	}
	if i := s.ix.find(p, 0); i >= 0 {
		ie := s.ix.entries[i]
		if statMatches(ie, w.path) && fmt.Sprintf("%06o", ie.mode) == w.mode || (ie.mode == 0o100644 && w.mode == "100644" && statMatches(ie, w.path)) {
			e := treeEntry{w.mode, path.Base(p), ie.id}
			s.workIDs[p] = e
			return e, true, nil
		}
	}
	data, err := readWork(w)
	if err != nil {
		return treeEntry{}, false, err
	}
	e := treeEntry{w.mode, path.Base(p), hashObject("blob", data)}
	s.workIDs[p] = e
	return e, true, nil
}

func sameEntry(a treeEntry, aok bool, b treeEntry, bok bool) bool {
	if aok != bok {
		return false
	}
	if !aok {
		return true
	}
	return a.id == b.id && normMode(a.mode) == normMode(b.mode)
}

func normMode(m string) string {
	if m == "100755" {
		return "100644" // Windows does not track the executable bit the way git does
	}
	return m
}

type changes struct {
	staged   [][2]string // status letter, path
	unstaged [][2]string
	untrack  []string
	conflict []string
}

func (r *Repo) computeChanges(s *state) (*changes, error) {
	ch := &changes{}
	names := map[string]bool{}
	for p := range s.headT {
		names[p] = true
	}
	for p := range s.indexT {
		names[p] = true
	}
	for p := range s.work {
		names[p] = true
	}
	conf := map[string]bool{}
	for _, e := range s.ix.entries {
		if e.stage != 0 {
			conf[e.name] = true
		}
	}
	var all []string
	for p := range names {
		all = append(all, p)
	}
	sort.Strings(all)
	for _, p := range all {
		if conf[p] {
			ch.conflict = append(ch.conflict, p)
			continue
		}
		h, hok := s.headT[p]
		ix, iok := s.indexT[p]
		if !sameEntry(h, hok, ix, iok) {
			letter := "M"
			switch {
			case !hok:
				letter = "A"
			case !iok:
				letter = "D"
			}
			ch.staged = append(ch.staged, [2]string{letter, p})
		}
		w, wok, err := r.workEntry(s, p)
		if err != nil {
			return nil, err
		}
		if iok {
			if !wok {
				ch.unstaged = append(ch.unstaged, [2]string{"D", p})
			} else if !sameEntry(ix, true, w, true) {
				ch.unstaged = append(ch.unstaged, [2]string{"M", p})
			}
		} else if wok && !conf[p] {
			// untracked, unless it is staged for deletion only... it is not in index
			if hok {
				// in HEAD, not in index: staged deletion; if present in worktree it is untracked-like
			}
			ch.untrack = append(ch.untrack, p)
		}
	}
	return ch, nil
}

var _ = time.Now
var _ = io.Discard
var _ = bytes.Equal
var _ = errors.New
