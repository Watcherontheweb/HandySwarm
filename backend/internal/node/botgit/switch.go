package botgit

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func (r *Repo) treeOf(id oid) (flatTree, error) {
	t := flatTree{}
	if id.isZero() {
		return t, nil
	}
	c, err := r.readCommit(id)
	if err != nil {
		return t, err
	}
	err = r.flatten(c.tree, "", t)
	return t, err
}

func (r *Repo) writeWorkFile(p string, e treeEntry) error {
	full := filepath.Join(r.Root, filepath.FromSlash(p))
	// refuse to write through a linked folder
	parts := strings.Split(p, "/")
	cur := r.Root
	for _, part := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if err == nil && st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write through link %s", part)
		}
		if err != nil {
			if err := os.Mkdir(cur, 0o755); err != nil && !os.IsExist(err) {
				return err
			}
		}
	}
	obj, err := r.readObject(e.id)
	if err != nil {
		return err
	}
	if st, err := os.Lstat(full); err == nil && st.IsDir() {
		return fmt.Errorf("cannot write %s: a folder is in the way", p)
	}
	os.Remove(full)
	if e.mode == "120000" {
		if err := os.Symlink(string(obj.data), full); err != nil {
			return os.WriteFile(full, obj.data, 0o644)
		}
		return nil
	}
	mode := os.FileMode(0o644)
	if e.mode == "100755" {
		mode = 0o755
	}
	return os.WriteFile(full, obj.data, mode)
}

func (r *Repo) removeWorkFile(p string) {
	full := filepath.Join(r.Root, filepath.FromSlash(p))
	os.Remove(full)
	// remove empty parent folders
	dir := filepath.Dir(full)
	for dir != r.Root && strings.HasPrefix(dir, r.Root) {
		if err := os.Remove(dir); err != nil {
			break
		}
		dir = filepath.Dir(dir)
	}
}

func indexFromTree(t flatTree, old *index) *index {
	ix := &index{}
	for p, e := range t {
		var mode uint32
		fmt.Sscanf(e.mode, "%o", &mode)
		ne := indexEntry{mode: mode, id: e.id, name: p}
		if old != nil {
			if i := old.find(p, 0); i >= 0 && old.entries[i].id == e.id {
				ne = old.entries[i]
				ix.entries = append(ix.entries, ne)
				continue
			}
		}
		ix.entries = append(ix.entries, ne)
	}
	ix.sortEntries()
	return ix
}

// checkout switches the worktree and index from current index tree to target.
// It refuses if local changes would be overwritten.
func (c *ctx) checkout(target flatTree, force bool) error {
	s, err := c.r.loadState()
	if err != nil {
		return err
	}
	cur := s.indexT
	names := map[string]bool{}
	for p := range cur {
		names[p] = true
	}
	for p := range target {
		names[p] = true
	}
	var all []string
	for p := range names {
		all = append(all, p)
	}
	sort.Strings(all)
	if !force {
		var blocked []string
		for _, p := range all {
			a, aok := cur[p]
			b, bok := target[p]
			if sameEntry(a, aok, b, bok) {
				continue
			}
			w, wok, _ := c.r.workEntry(s, p)
			// local modification or untracked file in the way
			if wok {
				if !aok || !sameEntry(w, true, a, true) {
					if !bok || !sameEntry(w, true, b, true) {
						blocked = append(blocked, p)
					}
				}
			} else if aok {
				blocked = append(blocked, p)
			}
		}
		if len(blocked) > 0 {
			return fmt.Errorf("your local changes to the following files would be overwritten:\n\t%s\nPlease commit your changes or stash them before you switch branches", strings.Join(blocked, "\n\t"))
		}
	}
	for _, p := range all {
		a, aok := cur[p]
		b, bok := target[p]
		if !force && sameEntry(a, aok, b, bok) {
			continue
		}
		if bok {
			if err := c.r.writeWorkFile(p, b); err != nil {
				return err
			}
		} else if aok {
			c.r.removeWorkFile(p)
		}
	}
	ix := indexFromTree(target, s.ix)
	for i := range ix.entries {
		fillStat(&ix.entries[i], filepath.Join(c.r.Root, filepath.FromSlash(ix.entries[i].name)))
	}
	return c.r.writeIndex(ix)
}

// ---------- switch / checkout ----------

func (c *ctx) switchCmd(cmd string, args []string) error {
	create := ""
	force := false
	detach := false
	var pos []string
	var restorePaths []string
	dashdash := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if dashdash {
			restorePaths = append(restorePaths, a)
			continue
		}
		switch {
		case a == "--":
			dashdash = true
		case a == "-c" || a == "-b":
			if i+1 >= len(args) {
				return errors.New("branch name required")
			}
			create = args[i+1]
			i++
		case a == "-C" || a == "-B":
			if i+1 >= len(args) {
				return errors.New("branch name required")
			}
			create = args[i+1]
			force = true
			i++
		case a == "-f" || a == "--force" || a == "--discard-changes":
			force = true
		case a == "--detach":
			detach = true
		case a == "-q" || a == "--quiet":
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("%s option %s is not supported", cmd, a)
			}
			pos = append(pos, a)
		}
	}
	if cmd == "checkout" && dashdash {
		// git checkout -- paths : restore from index
		return c.restore(append([]string{"--worktree", "--"}, restorePaths...))
	}
	if cmd == "checkout" && len(pos) > 1 {
		return c.restore(append([]string{"--worktree", "--"}, pos[1:]...))
	}
	if create != "" {
		if err := c.branch([]string{create}); err != nil && !force {
			return err
		}
		if force {
			id, err := c.r.resolveRev("HEAD")
			if err != nil {
				return err
			}
			if len(pos) == 1 {
				if id, err = c.r.resolveRev(pos[0]); err != nil {
					return err
				}
			}
			if err := c.r.updateRef("refs/heads/"+create, id); err != nil {
				return err
			}
		}
		pos = []string{create}
	}
	if len(pos) != 1 {
		return fmt.Errorf("%s needs a branch name", cmd)
	}
	name := pos[0]
	if exists(c.r.gitPath("MERGE_HEAD")) {
		return errors.New("you are in the middle of a merge; finish it with git commit or undo it with git merge --abort")
	}
	targetRef := ""
	if _, ok, _ := c.r.readRef("refs/heads/" + name); ok && name != "HEAD" {
		targetRef = "refs/heads/" + name
	} else if detach || cmd == "checkout" {
		if _, err := c.r.resolveRev(name); err != nil {
			return fmt.Errorf("pathspec '%s' did not match any file(s) known to git, and it is not a branch", name)
		}
	} else {
		return fmt.Errorf("invalid reference: %s", name)
	}
	var id oid
	var err error
	if targetRef != "" && !detach {
		id, _, _ = c.r.readRef(targetRef)
	} else {
		id, err = c.r.resolveRev(name)
		if err != nil {
			return err
		}
		targetRef = ""
	}
	target, err := c.r.treeOf(id)
	if err != nil {
		return err
	}
	oldHead, oldRef, _ := c.r.headCommit()
	if err := c.checkout(target, force); err != nil {
		return err
	}
	if targetRef != "" {
		err = writeFileAtomic(c.r.gitPath("HEAD"), []byte("ref: "+targetRef+"\n"), 0o644)
	} else {
		err = writeFileAtomic(c.r.gitPath("HEAD"), []byte(id.String()+"\n"), 0o644)
	}
	if err != nil {
		return err
	}
	from := strings.TrimPrefix(oldRef, "refs/heads/")
	if oldRef == "" {
		from = oldHead.short()
	}
	ident, _ := c.ident()
	if ident == "" {
		ident = "botgit <botgit> 0 +0000"
	}
	logRef := targetRef
	if logRef == "" {
		logRef = "HEAD"
	}
	c.r.appendLog(logRef, oldHead, id, ident, "checkout: moving from "+from+" to "+name)
	if targetRef == "" {
		fmt.Fprintf(c.out, "HEAD is now at %s\n", id.short())
	} else if oldRef == targetRef {
		fmt.Fprintf(c.out, "Already on '%s'\n", name)
	} else {
		fmt.Fprintf(c.out, "Switched to branch '%s'\n", strings.TrimPrefix(targetRef, "refs/heads/"))
	}
	return nil
}

// ---------- restore ----------

func (c *ctx) restore(args []string) error {
	staged, worktree := false, false
	source := ""
	var paths []string
	dashdash := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if dashdash {
			paths = append(paths, a)
			continue
		}
		switch {
		case a == "--":
			dashdash = true
		case a == "-S" || a == "--staged":
			staged = true
		case a == "-W" || a == "--worktree":
			worktree = true
		case a == "-s" || a == "--source":
			if i+1 >= len(args) {
				return errors.New("--source needs a revision")
			}
			source = args[i+1]
			i++
		case strings.HasPrefix(a, "--source="):
			source = strings.TrimPrefix(a, "--source=")
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("restore option %s is not supported", a)
			}
			paths = append(paths, a)
		}
	}
	if len(paths) == 0 {
		return errors.New("you must specify path(s) to restore")
	}
	if !staged && !worktree {
		worktree = true
	}
	specs, err := c.specs(paths)
	if err != nil {
		return err
	}
	s, err := c.r.loadState()
	if err != nil {
		return err
	}
	src := s.headT
	if source == "" && staged && !worktree {
		src = s.headT
	}
	if source == "" && worktree && !staged {
		src = s.indexT
	}
	if source != "" {
		id, err := c.r.resolveRev(source)
		if err != nil {
			return err
		}
		if src, err = c.r.treeOf(id); err != nil {
			return err
		}
	}
	ix := s.ix
	done := map[string]bool{}
	for p, e := range src {
		if !underAny(p, specs) {
			continue
		}
		done[p] = true
		if staged {
			var mode uint32
			fmt.Sscanf(e.mode, "%o", &mode)
			ix.remove(p)
			ne := indexEntry{mode: mode, id: e.id, name: p}
			fillStat(&ne, filepath.Join(c.r.Root, filepath.FromSlash(p)))
			ix.entries = append(ix.entries, ne)
		}
		if worktree {
			if err := c.r.writeWorkFile(p, e); err != nil {
				return err
			}
		}
	}
	// paths present in index/worktree but not in source: remove
	cands := map[string]bool{}
	for _, e := range ix.entries {
		cands[e.name] = true
	}
	for p := range s.work {
		if _, t := s.indexT[p]; t {
			cands[p] = true
		}
	}
	for p := range cands {
		if done[p] || !underAny(p, specs) {
			continue
		}
		if staged {
			ix.remove(p)
		}
		if worktree {
			if _, inIndex := s.indexT[p]; inIndex || source != "" {
				c.r.removeWorkFile(p)
			}
		}
	}
	if staged {
		return c.r.writeIndex(ix)
	}
	return nil
}

// ---------- rev-parse / show ----------

func (c *ctx) revParse(args []string) error {
	short := false
	for _, a := range args {
		switch a {
		case "--short":
			short = true
		case "--show-toplevel":
			fmt.Fprintln(c.out, filepath.ToSlash(c.r.Root))
			return nil
		case "--git-dir":
			fmt.Fprintln(c.out, ".git")
			return nil
		case "--abbrev-ref" , "--is-inside-work-tree":
			if a == "--is-inside-work-tree" {
				fmt.Fprintln(c.out, "true")
				return nil
			}
			_, ref, _ := c.r.headCommit()
			fmt.Fprintln(c.out, strings.TrimPrefix(ref, "refs/heads/"))
			return nil
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("rev-parse option %s is not supported", a)
			}
			id, err := c.r.resolveRev(a)
			if err != nil {
				return err
			}
			if short {
				fmt.Fprintln(c.out, id.short())
			} else {
				fmt.Fprintln(c.out, id.String())
			}
		}
	}
	return nil
}

func (c *ctx) show(args []string) error {
	rev := "HEAD"
	if len(args) == 1 {
		rev = args[0]
	}
	id, err := c.r.resolveRev(rev)
	if err != nil {
		return err
	}
	cm, err := c.r.readCommit(id)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "commit %s\nAuthor: %s\n\n    %s\n", id, authorDisplay(cm.author), strings.SplitN(cm.message, "\n", 2)[0])
	base := flatTree{}
	if len(cm.parents) > 0 {
		if base, err = c.r.treeOf(cm.parents[0]); err != nil {
			return err
		}
	}
	cur, err := c.r.treeOf(id)
	if err != nil {
		return err
	}
	names := map[string]bool{}
	for p := range base {
		names[p] = true
	}
	for p := range cur {
		names[p] = true
	}
	var all []string
	for p := range names {
		all = append(all, p)
	}
	sort.Strings(all)
	for _, p := range all {
		a, aok := base[p]
		b, bok := cur[p]
		if sameEntry(a, aok, b, bok) {
			continue
		}
		var ab, bb []byte
		if aok {
			ab = c.blobBytes(a.id)
		}
		if bok {
			bb = c.blobBytes(b.id)
		}
		writeUnified(c.out, p, ab, bb, aok, bok, a.mode, b.mode)
	}
	return nil
}

var _ = bytes.Equal
