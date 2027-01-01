package botgit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Main runs one git command. args is everything after the program name.
// cwd is the folder the command runs in; root is the bot workspace, which is
// also the only repository root allowed. Returns the exit code.
func Main(args []string, cwd, root string, stdout, stderr io.Writer, getenv func(string) string) int {
	err := run(args, cwd, root, stdout, stderr, getenv)
	if err != nil {
		var ee exitErr
		if errors.As(err, &ee) {
			return ee.code
		}
		fmt.Fprintf(stderr, "fatal: %v\n", err)
		return 128
	}
	return 0
}

type exitErr struct {
	code int
	msg  string
}

func (e exitErr) Error() string { return e.msg }

var configOverrides map[string]string

func run(args []string, cwd, root string, stdout, stderr io.Writer, getenv func(string) string) error {
	configOverrides = nil
	dir := cwd
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		a := args[0]
		switch {
		case a == "-C" && len(args) > 1:
			d := args[1]
			if !filepath.IsAbs(d) {
				d = filepath.Join(dir, d)
			}
			dir = filepath.Clean(d)
			args = args[2:]
			continue
		case a == "--no-pager" || a == "-P" || a == "--no-optional-locks":
			args = args[1:]
			continue
		case a == "-c" && len(args) > 1:
			k, v, _ := strings.Cut(args[1], "=")
			if configOverrides == nil {
				configOverrides = map[string]string{}
			}
			configOverrides[strings.ToLower(strings.TrimSpace(k))] = v
			args = args[2:]
			continue
		case a == "--version":
			fmt.Fprintln(stdout, "git version botgit (HandySwarm built-in, local commands only)")
			return nil
		}
		return fmt.Errorf("option %s is not supported by the built-in git", a)
	}
	if len(args) == 0 {
		return errors.New("no git command given")
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	dirAbs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if rel, err := filepath.Rel(rootAbs, dirAbs); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("the working folder is outside the bot workspace")
	}
	cmd, rest := args[0], args[1:]
	c := &ctx{cwd: dirAbs, root: rootAbs, out: stdout, errw: stderr, getenv: getenv}
	switch cmd {
	case "init":
		return c.init(rest)
	}
	repo, err := openRepo(dirAbs)
	if err != nil {
		return err
	}
	c.r = repo
	switch cmd {
	case "status":
		return c.status(rest)
	case "add":
		return c.add(rest)
	case "rm":
		return c.rm(rest)
	case "commit":
		return c.commit(rest)
	case "log":
		return c.log(rest)
	case "diff":
		return c.diff(rest)
	case "branch":
		return c.branch(rest)
	case "switch", "checkout":
		return c.switchCmd(cmd, rest)
	case "merge":
		return c.merge(rest)
	case "restore":
		return c.restore(rest)
	case "rev-parse":
		return c.revParse(rest)
	case "show":
		return c.show(rest)
	}
	return fmt.Errorf("'%s' is not a git command supported by the built-in git (supported: init, status, add, rm, commit, log, diff, branch, switch, checkout, merge, restore, rev-parse, show)", cmd)
}

type ctx struct {
	r      *Repo
	cwd    string
	root   string
	out    io.Writer
	errw   io.Writer
	getenv func(string) string
}

func (c *ctx) specs(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		rel, err := c.r.relPath(c.cwd, p)
		if err != nil {
			return nil, err
		}
		out = append(out, rel)
	}
	return out, nil
}

// ---------- init ----------

func (c *ctx) init(args []string) error {
	branch := "master"
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-b" || a == "--initial-branch":
			if i+1 >= len(args) {
				return errors.New("option needs a branch name")
			}
			branch = args[i+1]
			i++
		case strings.HasPrefix(a, "--initial-branch="):
			branch = strings.TrimPrefix(a, "--initial-branch=")
		case a == "-q" || a == "--quiet":
		default:
			return fmt.Errorf("init argument '%s' is not supported", a)
		}
	}
	if !validRefName(branch) {
		return fmt.Errorf("'%s' is not a valid branch name", branch)
	}
	gd := filepath.Join(c.root, ".git")
	if st, err := os.Lstat(gd); err == nil && !st.IsDir() {
		return errors.New(".git exists and is not a folder")
	}
	_, statErr := os.Stat(filepath.Join(gd, "HEAD"))
	reinit := statErr == nil
	for _, d := range []string{"objects/pack", "objects/info", "refs/heads", "refs/tags"} {
		if err := os.MkdirAll(filepath.Join(gd, filepath.FromSlash(d)), 0o755); err != nil {
			return err
		}
	}
	if !reinit {
		if err := os.WriteFile(filepath.Join(gd, "HEAD"), []byte("ref: refs/heads/"+branch+"\n"), 0o644); err != nil {
			return err
		}
		cfg := "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n\tlogallrefupdates = true\n"
		if err := os.WriteFile(filepath.Join(gd, "config"), []byte(cfg), 0o644); err != nil {
			return err
		}
		os.WriteFile(filepath.Join(gd, "description"), []byte("Unnamed repository; edit this file 'description' to name the repository.\n"), 0o644)
	}
	word := "Initialized empty"
	if reinit {
		word = "Reinitialized existing"
	}
	fmt.Fprintf(c.out, "%s Git repository in %s\n", word, filepath.ToSlash(gd)+"/")
	return nil
}

// ---------- status ----------

func (c *ctx) status(args []string) error {
	short, porcelain := false, false
	var paths []string
	for _, a := range args {
		switch a {
		case "-s", "--short":
			short = true
		case "--porcelain", "--porcelain=v1":
			porcelain = true
		case "-b", "--branch", "-u", "--untracked-files", "--untracked-files=all", "--untracked-files=normal", "--no-renames":
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("status option %s is not supported", a)
			}
			paths = append(paths, a)
		}
	}
	specs, err := c.specs(paths)
	if err != nil {
		return err
	}
	s, err := c.r.loadState()
	if err != nil {
		return err
	}
	ch, err := c.r.computeChanges(s)
	if err != nil {
		return err
	}
	filt := func(list [][2]string) [][2]string {
		var o [][2]string
		for _, x := range list {
			if underAny(x[1], specs) {
				o = append(o, x)
			}
		}
		return o
	}
	staged, unstaged := filt(ch.staged), filt(ch.unstaged)
	var untr []string
	for _, p := range ch.untrack {
		if underAny(p, specs) {
			untr = append(untr, p)
		}
	}
	branch := strings.TrimPrefix(s.headRef, "refs/heads/")
	if short || porcelain {
		if !porcelain {
			// nothing
		}
		type row struct{ x, y, p string }
		rows := map[string]*row{}
		for _, x := range staged {
			rows[x[1]] = &row{x[0], " ", x[1]}
		}
		for _, x := range unstaged {
			if r, ok := rows[x[1]]; ok {
				r.y = x[0]
			} else {
				rows[x[1]] = &row{" ", x[0], x[1]}
			}
		}
		var keys []string
		for k := range rows {
			keys = append(keys, k)
		}
		for _, p := range untr {
			keys = append(keys, p)
			rows[p] = &row{"?", "?", p}
		}
		for _, p := range ch.conflict {
			keys = append(keys, p)
			rows[p] = &row{"U", "U", p}
		}
		sort.Strings(keys)
		for _, k := range keys {
			r := rows[k]
			fmt.Fprintf(c.out, "%s%s %s\n", r.x, r.y, r.p)
		}
		return nil
	}
	if s.headRef == "" {
		fmt.Fprintf(c.out, "HEAD detached\n")
	} else if s.head.isZero() {
		fmt.Fprintf(c.out, "On branch %s\n\nNo commits yet\n", branch)
	} else {
		fmt.Fprintf(c.out, "On branch %s\n", branch)
	}
	merging := exists(c.r.gitPath("MERGE_HEAD"))
	if merging {
		fmt.Fprintln(c.out, "You have unmerged paths.")
	}
	words := map[string]string{"M": "modified:", "A": "new file:", "D": "deleted:"}
	if len(ch.conflict) > 0 {
		fmt.Fprintln(c.out, "\nUnmerged paths:")
		for _, p := range ch.conflict {
			fmt.Fprintf(c.out, "\tboth modified:   %s\n", p)
		}
	}
	if len(staged) > 0 {
		fmt.Fprintln(c.out, "\nChanges to be committed:")
		for _, x := range staged {
			fmt.Fprintf(c.out, "\t%s   %s\n", words[x[0]], x[1])
		}
	}
	if len(unstaged) > 0 {
		fmt.Fprintln(c.out, "\nChanges not staged for commit:")
		for _, x := range unstaged {
			fmt.Fprintf(c.out, "\t%s   %s\n", words[x[0]], x[1])
		}
	}
	if len(untr) > 0 {
		fmt.Fprintln(c.out, "\nUntracked files:")
		for _, p := range untr {
			fmt.Fprintf(c.out, "\t%s\n", p)
		}
	}
	if len(staged) == 0 && len(unstaged) == 0 && len(untr) == 0 && len(ch.conflict) == 0 {
		fmt.Fprintln(c.out, "nothing to commit, working tree clean")
	} else if len(staged) == 0 && len(ch.conflict) == 0 {
		fmt.Fprintln(c.out, "\nno changes added to commit")
	}
	return nil
}

// ---------- add / rm ----------

func (c *ctx) add(args []string) error {
	all := false
	var paths []string
	dashdash := false
	for _, a := range args {
		if !dashdash && a == "--" {
			dashdash = true
			continue
		}
		if !dashdash && strings.HasPrefix(a, "-") && a != "-" {
			switch a {
			case "-A", "--all", "-u", "--update":
				all = true
			case "-v", "--verbose", "--no-ignore-removal":
			default:
				return fmt.Errorf("add option %s is not supported", a)
			}
			continue
		}
		paths = append(paths, a)
	}
	if len(paths) == 0 && !all {
		return errors.New("nothing specified, nothing added")
	}
	specs, err := c.specs(paths)
	if err != nil {
		return err
	}
	if all && len(paths) == 0 {
		specs = nil
	}
	s, err := c.r.loadState()
	if err != nil {
		return err
	}
	ix := s.ix
	matched := map[string]bool{}
	for p, w := range s.work {
		if !underAny(p, specs) {
			continue
		}
		matched[p] = true
		data, err := readWork(w)
		if err != nil {
			return err
		}
		id, err := c.r.writeObject("blob", data)
		if err != nil {
			return err
		}
		mode := uint32(0o100644)
		switch w.mode {
		case "100755":
			mode = 0o100755
		case "120000":
			mode = 0o120000
		}
		ix.remove(p)
		e := indexEntry{mode: mode, id: id, name: p}
		fillStat(&e, w.path)
		ix.entries = append(ix.entries, e)
	}
	// removals: tracked paths under specs that are gone from the worktree
	for _, e := range append([]indexEntry(nil), ix.entries...) {
		if !underAny(e.name, specs) {
			continue
		}
		if _, ok := s.work[e.name]; ok {
			continue
		}
		if _, err := os.Lstat(filepath.Join(c.r.Root, filepath.FromSlash(e.name))); err == nil {
			continue // exists but ignored
		}
		ix.remove(e.name)
		matched[e.name] = true
	}
	for _, sp := range specs {
		if sp == "" {
			continue
		}
		hit := false
		for p := range matched {
			if p == sp || strings.HasPrefix(p, sp+"/") {
				hit = true
			}
		}
		if !hit {
			if ix.find(sp, 0) < 0 {
				return fmt.Errorf("pathspec '%s' did not match any files", sp)
			}
		}
	}
	return c.r.writeIndex(ix)
}

func (c *ctx) rm(args []string) error {
	cached := false
	var paths []string
	for _, a := range args {
		switch a {
		case "--cached":
			cached = true
		case "-r", "-f", "--force", "-q", "--quiet":
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("rm option %s is not supported", a)
			}
			paths = append(paths, a)
		}
	}
	if len(paths) == 0 {
		return errors.New("no pathspec given")
	}
	specs, err := c.specs(paths)
	if err != nil {
		return err
	}
	ix, err := c.r.readIndex()
	if err != nil {
		return err
	}
	for _, e := range append([]indexEntry(nil), ix.entries...) {
		if !underAny(e.name, specs) {
			continue
		}
		ix.remove(e.name)
		if !cached {
			os.Remove(filepath.Join(c.r.Root, filepath.FromSlash(e.name)))
		}
		fmt.Fprintf(c.out, "rm '%s'\n", e.name)
	}
	return c.r.writeIndex(ix)
}

// ---------- identity ----------

func (r *Repo) configValue(section, key string) string {
	b, err := os.ReadFile(r.gitPath("config"))
	if err != nil {
		return ""
	}
	sec := ""
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			sec = strings.ToLower(strings.Trim(strings.Fields(strings.Trim(line, "[]"))[0], "\""))
			if f := strings.Fields(line); len(f) > 1 {
				sec = strings.ToLower(strings.TrimPrefix(f[0], "["))
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && sec == section && strings.EqualFold(strings.TrimSpace(k), key) {
			return strings.Trim(strings.TrimSpace(v), "\"")
		}
	}
	return ""
}

func (c *ctx) ident() (string, error) {
	name := configOverrides["user.name"]
	email := configOverrides["user.email"]
	if name == "" {
		name = c.r.configValue("user", "name")
	}
	if email == "" {
		email = c.r.configValue("user", "email")
	}
	// The app supplies a default identity for this bot.
	if v := c.getenv("HS_BOTGIT_NAME"); v != "" && name == "" {
		name = v
	}
	if v := c.getenv("HS_BOTGIT_EMAIL"); v != "" && email == "" {
		email = v
	}
	if v := c.getenv("GIT_AUTHOR_NAME"); v != "" && name == "" {
		name = v
	}
	if v := c.getenv("GIT_COMMITTER_NAME"); v != "" && name == "" {
		name = v
	}
	if v := c.getenv("GIT_AUTHOR_EMAIL"); v != "" && email == "" {
		email = v
	}
	if v := c.getenv("GIT_COMMITTER_EMAIL"); v != "" && email == "" {
		email = v
	}
	if name == "" || email == "" {
		return "", errors.New("no user name and email are set for this repository")
	}
	now := time.Now()
	_, off := now.Zone()
	sign := "+"
	if off < 0 {
		sign = "-"
		off = -off
	}
	return fmt.Sprintf("%s <%s> %d %s%02d%02d", name, email, now.Unix(), sign, off/3600, (off%3600)/60), nil
}

// ---------- commit ----------

func (c *ctx) commit(args []string) error {
	var msgs []string
	all := false
	amend := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-m" || a == "--message":
			if i+1 >= len(args) {
				return errors.New("-m needs a message")
			}
			msgs = append(msgs, args[i+1])
			i++
		case strings.HasPrefix(a, "-m") && len(a) > 2 && !strings.HasPrefix(a, "--"):
			msgs = append(msgs, a[2:])
		case strings.HasPrefix(a, "--message="):
			msgs = append(msgs, strings.TrimPrefix(a, "--message="))
		case a == "-a" || a == "--all":
			all = true
		case a == "-am":
			all = true
			if i+1 >= len(args) {
				return errors.New("-m needs a message")
			}
			msgs = append(msgs, args[i+1])
			i++
		case a == "--amend":
			amend = true
		case a == "-q" || a == "--quiet" || a == "--no-verify" || a == "--allow-empty":
		default:
			return fmt.Errorf("commit argument '%s' is not supported (use -m \"message\")", a)
		}
	}
	s, err := c.r.loadState()
	if err != nil {
		return err
	}
	if s.ix.hasConflict() {
		return errors.New("committing is not possible because you have unmerged files; fix conflicts and run git add")
	}
	if all {
		if err := c.add([]string{"-A"}); err != nil {
			return err
		}
		if s, err = c.r.loadState(); err != nil {
			return err
		}
	}
	parents := []oid{}
	var prevMsg string
	if !s.head.isZero() {
		hc, err := c.r.readCommit(s.head)
		if err != nil {
			return err
		}
		if amend {
			parents = hc.parents
			prevMsg = hc.message
		} else {
			parents = append(parents, s.head)
		}
	}
	if mb, err := os.ReadFile(c.r.gitPath("MERGE_HEAD")); err == nil {
		id, err := parseOID(string(mb))
		if err != nil {
			return err
		}
		parents = append(parents, id)
	}
	if len(msgs) == 0 {
		if amend && prevMsg != "" {
			msgs = []string{strings.TrimRight(prevMsg, "\n")}
		} else {
			return errors.New("a commit message is required (use -m)")
		}
	}
	msg := strings.Join(msgs, "\n\n") + "\n"
	tree, err := c.r.writeFlatTree(s.indexT)
	if err != nil {
		return err
	}
	if len(parents) == 1 && !amend {
		pc, err := c.r.readCommit(parents[0])
		if err == nil && pc.tree == tree {
			fmt.Fprintln(c.out, "nothing to commit, working tree clean or no changes added")
			return exitErr{1, ""}
		}
	}
	if len(parents) == 0 && len(s.indexT) == 0 {
		return errors.New("nothing to commit")
	}
	ident, err := c.ident()
	if err != nil {
		return err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "tree %s\n", tree)
	for _, p := range parents {
		fmt.Fprintf(&b, "parent %s\n", p)
	}
	fmt.Fprintf(&b, "author %s\ncommitter %s\n\n%s", ident, ident, msg)
	id, err := c.r.writeObject("commit", b.Bytes())
	if err != nil {
		return err
	}
	ref := s.headRef
	if ref == "" {
		return errors.New("cannot commit on a detached HEAD")
	}
	if err := c.r.updateRef(ref, id); err != nil {
		return err
	}
	os.Remove(c.r.gitPath("MERGE_HEAD"))
	os.Remove(c.r.gitPath("MERGE_MSG"))
	branch := strings.TrimPrefix(ref, "refs/heads/")
	root := ""
	if len(parents) == 0 {
		root = " (root-commit)"
	}
	n := 0
	for range s.indexT {
		n++
	}
	fmt.Fprintf(c.out, "[%s%s %s] %s\n %d files in the index\n", branch, root, id.short(), strings.SplitN(msg, "\n", 2)[0], n)
	c.r.appendLog(ref, s.head, id, ident, "commit: "+strings.SplitN(msg, "\n", 2)[0])
	return nil
}

func (r *Repo) appendLog(ref string, old, new oid, ident, msg string) {
	p := r.gitPath("logs", filepath.FromSlash(ref))
	os.MkdirAll(filepath.Dir(p), 0o755)
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s %s\t%s\n", old, new, ident, msg)
	if ref != "HEAD" {
		hp := r.gitPath("logs", "HEAD")
		if hf, err := os.OpenFile(hp, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			fmt.Fprintf(hf, "%s %s %s\t%s\n", old, new, ident, msg)
			hf.Close()
		}
	}
}

var _ = path.Base
