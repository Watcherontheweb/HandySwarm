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

// ---------- log ----------

func (c *ctx) log(args []string) error {
	oneline := false
	n := -1
	rev := "HEAD"
	haveRev := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--oneline":
			oneline = true
		case a == "-n" && i+1 < len(args):
			fmt.Sscanf(args[i+1], "%d", &n)
			i++
		case strings.HasPrefix(a, "-n") && len(a) > 2:
			fmt.Sscanf(a[2:], "%d", &n)
		case len(a) > 1 && a[0] == '-' && a[1] >= '0' && a[1] <= '9':
			fmt.Sscanf(a[1:], "%d", &n)
		case a == "--max-count" && i+1 < len(args):
			fmt.Sscanf(args[i+1], "%d", &n)
			i++
		case a == "--graph" || a == "--all" || a == "--decorate" || a == "--no-decorate" || a == "--stat":
			if a == "--all" {
				return errors.New("log --all is not supported")
			}
		case a == "--":
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("log option %s is not supported", a)
			}
			if haveRev {
				return errors.New("log with paths is not supported")
			}
			rev, haveRev = a, true
		}
	}
	id, err := c.r.resolveRev(rev)
	if err != nil {
		if !haveRev && rev == "HEAD" {
			return errors.New("your current branch does not have any commits yet")
		}
		return err
	}
	seen := map[oid]bool{}
	type item struct {
		id oid
		c  commit
	}
	var queue []oid
	queue = append(queue, id)
	var items []item
	for len(queue) > 0 {
		// pick newest committer time
		best := 0
		for i := range queue {
			ci, _ := c.r.readCommit(queue[i])
			cb, _ := c.r.readCommit(queue[best])
			if identTime(ci.commitr).After(identTime(cb.commitr)) {
				best = i
			}
		}
		cur := queue[best]
		queue = append(queue[:best], queue[best+1:]...)
		if seen[cur] {
			continue
		}
		seen[cur] = true
		cm, err := c.r.readCommit(cur)
		if err != nil {
			return err
		}
		items = append(items, item{cur, cm})
		if n >= 0 && len(items) >= n {
			break
		}
		for _, p := range cm.parents {
			if !seen[p] {
				queue = append(queue, p)
			}
		}
	}
	for _, it := range items {
		if oneline {
			fmt.Fprintf(c.out, "%s %s\n", it.id.short(), strings.SplitN(it.c.message, "\n", 2)[0])
			continue
		}
		fmt.Fprintf(c.out, "commit %s\n", it.id)
		if len(it.c.parents) > 1 {
			var ps []string
			for _, p := range it.c.parents {
				ps = append(ps, p.short())
			}
			fmt.Fprintf(c.out, "Merge: %s\n", strings.Join(ps, " "))
		}
		fmt.Fprintf(c.out, "Author: %s\n", authorDisplay(it.c.author))
		fmt.Fprintf(c.out, "Date:   %s\n\n", identTime(it.c.author).Format("Mon Jan 2 15:04:05 2006 -0700"))
		for _, line := range strings.Split(strings.TrimRight(it.c.message, "\n"), "\n") {
			fmt.Fprintf(c.out, "    %s\n", line)
		}
		fmt.Fprintln(c.out)
	}
	return nil
}

func authorDisplay(ident string) string {
	if i := strings.Index(ident, ">"); i >= 0 {
		return ident[:i+1]
	}
	return ident
}

// ---------- diff ----------

type dline struct {
	kind byte // ' ', '-', '+'
	text string
}

func splitLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	s := string(b)
	lines := strings.SplitAfter(s, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// lineDiff is a simple LCS diff.
func lineDiff(a, b []string) []dline {
	n, m := len(a), len(b)
	if n*m > 4_000_000 {
		var out []dline
		for _, l := range a {
			out = append(out, dline{'-', l})
		}
		for _, l := range b {
			out = append(out, dline{'+', l})
		}
		return out
	}
	dp := make([][]int32, n+1)
	for i := range dp {
		dp[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var out []dline
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			out = append(out, dline{' ', a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			out = append(out, dline{'-', a[i]})
			i++
		} else {
			out = append(out, dline{'+', b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, dline{'-', a[i]})
	}
	for ; j < m; j++ {
		out = append(out, dline{'+', b[j]})
	}
	return out
}

func isBinary(b []byte) bool {
	if len(b) > 8000 {
		b = b[:8000]
	}
	return bytes.IndexByte(b, 0) >= 0
}

func writeUnified(out interface{ Write([]byte) (int, error) }, p string, oldB, newB []byte, oldExists, newExists bool, oldMode, newMode string) {
	fmt.Fprintf(out, "diff --git a/%s b/%s\n", p, p)
	if !oldExists {
		fmt.Fprintf(out, "new file mode %s\n", newMode)
	} else if !newExists {
		fmt.Fprintf(out, "deleted file mode %s\n", oldMode)
	}
	if isBinary(oldB) || isBinary(newB) {
		fmt.Fprintf(out, "Binary files a/%s and b/%s differ\n", p, p)
		return
	}
	if !oldExists {
		fmt.Fprintln(out, "--- /dev/null")
	} else {
		fmt.Fprintf(out, "--- a/%s\n", p)
	}
	if !newExists {
		fmt.Fprintln(out, "+++ /dev/null")
	} else {
		fmt.Fprintf(out, "+++ b/%s\n", p)
	}
	dl := lineDiff(splitLines(oldB), splitLines(newB))
	// hunks with 3 lines of context
	changed := []int{}
	for i, d := range dl {
		if d.kind != ' ' {
			changed = append(changed, i)
		}
	}
	if len(changed) == 0 {
		return
	}
	type hunk struct{ s, e int }
	var hunks []hunk
	for _, ci := range changed {
		s, e := ci-3, ci+3
		if s < 0 {
			s = 0
		}
		if e >= len(dl) {
			e = len(dl) - 1
		}
		if len(hunks) > 0 && s <= hunks[len(hunks)-1].e+1 {
			hunks[len(hunks)-1].e = e
		} else {
			hunks = append(hunks, hunk{s, e})
		}
	}
	// line numbers before each dl index
	oldNo := make([]int, len(dl)+1)
	newNo := make([]int, len(dl)+1)
	o, nw := 1, 1
	for i, d := range dl {
		oldNo[i], newNo[i] = o, nw
		if d.kind != '+' {
			o++
		}
		if d.kind != '-' {
			nw++
		}
	}
	for _, h := range hunks {
		oc, nc := 0, 0
		for i := h.s; i <= h.e; i++ {
			if dl[i].kind != '+' {
				oc++
			}
			if dl[i].kind != '-' {
				nc++
			}
		}
		os_, ns := oldNo[h.s], newNo[h.s]
		if oc == 0 {
			os_ = oldNo[h.s] - 1
			if !oldExists {
				os_ = 0
			}
		}
		if nc == 0 {
			ns = newNo[h.s] - 1
			if !newExists {
				ns = 0
			}
		}
		fmt.Fprintf(out, "@@ -%d,%d +%d,%d @@\n", os_, oc, ns, nc)
		for i := h.s; i <= h.e; i++ {
			t := dl[i].text
			if strings.HasSuffix(t, "\n") {
				fmt.Fprintf(out, "%c%s", dl[i].kind, t)
			} else {
				fmt.Fprintf(out, "%c%s\n\\ No newline at end of file\n", dl[i].kind, t)
			}
		}
	}
}

func (c *ctx) blobBytes(id oid) []byte {
	obj, err := c.r.readObject(id)
	if err != nil {
		return nil
	}
	return obj.data
}

func (c *ctx) diff(args []string) error {
	cached := false
	var revs []string
	var paths []string
	dashdash := false
	for _, a := range args {
		if dashdash {
			paths = append(paths, a)
			continue
		}
		switch {
		case a == "--":
			dashdash = true
		case a == "--cached" || a == "--staged":
			cached = true
		case a == "--no-color" || a == "--stat" && false || a == "-p" || a == "--patch" || a == "--no-renames" || a == "--no-ext-diff" || a == "--no-textconv":
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("diff option %s is not supported", a)
		default:
			revs = append(revs, a)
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
	type side struct {
		data   []byte
		exists bool
		mode   string
	}
	left := map[string]side{}
	right := map[string]side{}
	fromTree := func(t flatTree, dst map[string]side) {
		for p, e := range t {
			dst[p] = side{c.blobBytes(e.id), true, e.mode}
		}
	}
	fromIndex := func(dst map[string]side) {
		for p, e := range s.indexT {
			dst[p] = side{c.blobBytes(e.id), true, e.mode}
		}
	}
	fromWork := func(dst map[string]side) error {
		for p, w := range s.work {
			if _, tracked := s.indexT[p]; !tracked {
				continue
			}
			b, err := readWork(w)
			if err != nil {
				continue
			}
			dst[p] = side{b, true, w.mode}
		}
		// tracked but deleted
		return nil
	}
	switch len(revs) {
	case 0:
		if cached {
			fromTree(s.headT, left)
			fromIndex(right)
		} else {
			fromIndex(left)
			fromWork(right)
		}
	case 1:
		id, err := c.r.resolveRev(revs[0])
		if err != nil {
			// maybe a path
			if rel, e2 := c.r.relPath(c.cwd, revs[0]); e2 == nil {
				specs = append(specs, rel)
				if cached {
					fromTree(s.headT, left)
					fromIndex(right)
				} else {
					fromIndex(left)
					fromWork(right)
				}
				break
			}
			return err
		}
		cm, err := c.r.readCommit(id)
		if err != nil {
			return err
		}
		t := flatTree{}
		if err := c.r.flatten(cm.tree, "", t); err != nil {
			return err
		}
		fromTree(t, left)
		if cached {
			fromIndex(right)
		} else {
			fromWork(right)
		}
	case 2:
		for i, rv := range revs {
			id, err := c.r.resolveRev(rv)
			if err != nil {
				return err
			}
			cm, err := c.r.readCommit(id)
			if err != nil {
				return err
			}
			t := flatTree{}
			if err := c.r.flatten(cm.tree, "", t); err != nil {
				return err
			}
			if i == 0 {
				fromTree(t, left)
			} else {
				fromTree(t, right)
			}
		}
	default:
		return errors.New("too many revisions for diff")
	}
	names := map[string]bool{}
	for p := range left {
		names[p] = true
	}
	for p := range right {
		names[p] = true
	}
	var all []string
	for p := range names {
		all = append(all, p)
	}
	sort.Strings(all)
	for _, p := range all {
		if !underAny(p, specs) {
			continue
		}
		l, r := left[p], right[p]
		if l.exists == r.exists && bytes.Equal(l.data, r.data) && (!l.exists || normMode(l.mode) == normMode(r.mode)) {
			continue
		}
		writeUnified(c.out, p, l.data, r.data, l.exists, r.exists, l.mode, r.mode)
	}
	return nil
}

// ---------- branch ----------

func (c *ctx) branch(args []string) error {
	del := false
	force := false
	var names []string
	for _, a := range args {
		switch a {
		case "-d", "--delete":
			del = true
		case "-D":
			del, force = true, true
		case "-l", "--list", "-a", "--all", "-v", "-vv":
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("branch option %s is not supported", a)
			}
			names = append(names, a)
		}
	}
	cur, _, err := c.r.headRef()
	if err != nil {
		return err
	}
	if del {
		for _, n := range names {
			if !validRefName(n) {
				return fmt.Errorf("'%s' is not a valid branch name", n)
			}
			if cur == "refs/heads/"+n {
				return fmt.Errorf("cannot delete branch '%s' checked out", n)
			}
			id, ok, _ := c.r.readRef("refs/heads/" + n)
			if !ok {
				return fmt.Errorf("branch '%s' not found", n)
			}
			if !force {
				if merged, err := c.r.isAncestor(id, mustHead(c.r)); err == nil && !merged {
					return fmt.Errorf("the branch '%s' is not fully merged", n)
				}
			}
			p := c.r.gitPath("refs", "heads", filepath.FromSlash(n))
			if err := os.Remove(p); err != nil {
				return fmt.Errorf("branch '%s' is stored packed; deleting packed branches is not supported", n)
			}
			fmt.Fprintf(c.out, "Deleted branch %s (was %s).\n", n, id.short())
		}
		return nil
	}
	if len(names) == 0 {
		bs, _ := c.r.listBranches()
		for _, b := range bs {
			mark := "  "
			if cur == "refs/heads/"+b {
				mark = "* "
			}
			fmt.Fprintf(c.out, "%s%s\n", mark, b)
		}
		return nil
	}
	if len(names) > 2 {
		return errors.New("too many arguments for branch")
	}
	name := names[0]
	if !validRefName(name) {
		return fmt.Errorf("'%s' is not a valid branch name", name)
	}
	if _, ok, _ := c.r.readRef("refs/heads/" + name); ok {
		return fmt.Errorf("a branch named '%s' already exists", name)
	}
	start := "HEAD"
	if len(names) == 2 {
		start = names[1]
	}
	id, err := c.r.resolveRev(start)
	if err != nil {
		return err
	}
	return c.r.updateRef("refs/heads/"+name, id)
}

func mustHead(r *Repo) oid {
	h, _, _ := r.headCommit()
	return h
}

func (r *Repo) ancestors(id oid) map[oid]bool {
	seen := map[oid]bool{}
	stack := []oid{id}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if x.isZero() || seen[x] {
			continue
		}
		seen[x] = true
		if c, err := r.readCommit(x); err == nil {
			stack = append(stack, c.parents...)
		}
	}
	return seen
}

func (r *Repo) isAncestor(a, b oid) (bool, error) {
	if b.isZero() {
		return false, nil
	}
	return r.ancestors(b)[a], nil
}

// mergeBase finds a best common ancestor (newest by committer time).
func (r *Repo) mergeBase(a, b oid) (oid, error) {
	aa := r.ancestors(a)
	ba := r.ancestors(b)
	var common []oid
	for x := range aa {
		if ba[x] {
			common = append(common, x)
		}
	}
	if len(common) == 0 {
		return oid{}, errors.New("no common ancestor")
	}
	// drop ancestors of other common commits
	var bases []oid
	for _, x := range common {
		isAnc := false
		for _, y := range common {
			if x != y && r.ancestors(y)[x] {
				isAnc = true
				break
			}
		}
		if !isAnc {
			bases = append(bases, x)
		}
	}
	sort.Slice(bases, func(i, j int) bool { return bases[i].String() < bases[j].String() })
	return bases[0], nil
}
