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

func splitKeep(b []byte) []string { return splitLines(b) }

// merge3 does a line-based three-way merge. Returns merged content and conflict flag.
func merge3(base, ours, theirs []byte, label string) ([]byte, bool) {
	if bytes.Equal(ours, theirs) {
		return ours, false
	}
	if bytes.Equal(base, ours) {
		return theirs, false
	}
	if bytes.Equal(base, theirs) {
		return ours, false
	}
	if isBinary(base) || isBinary(ours) || isBinary(theirs) {
		return ours, true
	}
	b, o, t := splitKeep(base), splitKeep(ours), splitKeep(theirs)
	// map base line index -> replacement in ours/theirs using diff
	type change struct {
		s, e int // base range [s,e)
		rep  []string
	}
	changes := func(x []string) []change {
		dl := lineDiff(b, x)
		var out []change
		bi := 0
		var cur *change
		for _, d := range dl {
			switch d.kind {
			case ' ':
				if cur != nil {
					out = append(out, *cur)
					cur = nil
				}
				bi++
			case '-':
				if cur == nil {
					cur = &change{s: bi}
				}
				bi++
				cur.e = bi
			case '+':
				if cur == nil {
					cur = &change{s: bi, e: bi}
				}
				cur.rep = append(cur.rep, d.text)
			}
		}
		if cur != nil {
			out = append(out, *cur)
		}
		return out
	}
	oc, tc := changes(o), changes(t)
	var out []string
	conflict := false
	bi := 0
	oi, ti := 0, 0
	emit := func(lines []string) { out = append(out, lines...) }
	for oi < len(oc) || ti < len(tc) {
		var next *change
		fromO := false
		if oi < len(oc) && (ti >= len(tc) || oc[oi].s <= tc[ti].s) {
			next = &oc[oi]
			fromO = true
		} else {
			next = &tc[ti]
		}
		if next.s > bi {
			emit(b[bi:next.s])
			bi = next.s
		}
		// gather overlapping changes from both sides
		end := next.e
		var os_, ts_ []change
		grew := true
		for grew {
			grew = false
			for oi < len(oc) && (oc[oi].s < end || (oc[oi].s == end && oc[oi].s == oc[oi].e && end == next.s) || len(os_)+len(ts_) == 0 && fromO) {
				if oc[oi].s > end {
					break
				}
				os_ = append(os_, oc[oi])
				if oc[oi].e > end {
					end = oc[oi].e
					grew = true
				}
				oi++
			}
			for ti < len(tc) {
				if tc[ti].s > end || (tc[ti].s == end && len(os_) > 0 && !(tc[ti].s == tc[ti].e && end == next.s && len(ts_) == 0)) {
					break
				}
				if len(os_) == 0 && len(ts_) == 0 && fromO {
					break
				}
				ts_ = append(ts_, tc[ti])
				if tc[ti].e > end {
					end = tc[ti].e
					grew = true
				}
				ti++
			}
			if len(os_) == 0 && len(ts_) == 0 {
				break
			}
		}
		apply := func(cs []change) []string {
			var res []string
			p := next.s
			for _, ch := range cs {
				res = append(res, b[p:ch.s]...)
				res = append(res, ch.rep...)
				p = ch.e
			}
			res = append(res, b[p:end]...)
			return res
		}
		ol, tl := apply(os_), apply(ts_)
		switch {
		case len(os_) == 0:
			emit(tl)
		case len(ts_) == 0:
			emit(ol)
		case equalLines(ol, tl):
			emit(ol)
		default:
			conflict = true
			out = append(out, "<<<<<<< HEAD\n")
			out = append(out, ol...)
			if len(ol) > 0 && !strings.HasSuffix(ol[len(ol)-1], "\n") {
				out[len(out)-1] += "\n"
				out = append(out, "\\ No newline\n")
			}
			out = append(out, "=======\n")
			out = append(out, tl...)
			out = append(out, ">>>>>>> "+label+"\n")
		}
		bi = end
	}
	if bi < len(b) {
		emit(b[bi:])
	}
	return []byte(strings.Join(out, "")), conflict
}

func equalLines(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (c *ctx) merge(args []string) error {
	abort := false
	noFF := false
	var names []string
	msg := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--abort":
			abort = true
		case a == "--no-ff":
			noFF = true
		case a == "-m":
			if i+1 < len(args) {
				msg = args[i+1]
				i++
			}
		case a == "--no-edit" || a == "-q" || a == "--quiet" || a == "--ff":
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("merge option %s is not supported", a)
			}
			names = append(names, a)
		}
	}
	if abort {
		mb, err := os.ReadFile(c.r.gitPath("MERGE_HEAD"))
		if err != nil {
			return errors.New("there is no merge to abort")
		}
		_ = mb
		head, _, _ := c.r.headCommit()
		t, err := c.r.treeOf(head)
		if err != nil {
			return err
		}
		if err := c.checkout(t, true); err != nil {
			return err
		}
		os.Remove(c.r.gitPath("MERGE_HEAD"))
		os.Remove(c.r.gitPath("MERGE_MSG"))
		return nil
	}
	if len(names) != 1 {
		return errors.New("merge needs one branch name")
	}
	if exists(c.r.gitPath("MERGE_HEAD")) {
		return errors.New("you have not concluded your merge; commit or run git merge --abort")
	}
	name := names[0]
	theirID, err := c.r.resolveRev(name)
	if err != nil {
		return fmt.Errorf("merge: %s - not something we can merge", name)
	}
	s, err := c.r.loadState()
	if err != nil {
		return err
	}
	if s.headRef == "" {
		return errors.New("cannot merge on a detached HEAD")
	}
	ch, err := c.r.computeChanges(s)
	if err != nil {
		return err
	}
	if len(ch.staged) > 0 || len(ch.unstaged) > 0 || len(ch.conflict) > 0 {
		return errors.New("your local changes would be overwritten by merge, or the index is not clean; commit them first")
	}
	if s.head.isZero() {
		return errors.New("cannot merge before the first commit")
	}
	if s.head == theirID {
		fmt.Fprintln(c.out, "Already up to date.")
		return nil
	}
	oursT, err := c.r.treeOf(s.head)
	if err != nil {
		return err
	}
	theirsT, err := c.r.treeOf(theirID)
	if err != nil {
		return err
	}
	if ok, _ := c.r.isAncestor(theirID, s.head); ok {
		fmt.Fprintln(c.out, "Already up to date.")
		return nil
	}
	ident, err := c.ident()
	if err != nil {
		return err
	}
	if ok, _ := c.r.isAncestor(s.head, theirID); ok && !noFF {
		if err := c.checkout(theirsT, false); err != nil {
			return err
		}
		if err := c.r.updateRef(s.headRef, theirID); err != nil {
			return err
		}
		c.r.appendLog(s.headRef, s.head, theirID, ident, "merge "+name+": Fast-forward")
		fmt.Fprintf(c.out, "Updating %s..%s\nFast-forward\n", s.head.short(), theirID.short())
		return nil
	}
	baseID, err := c.r.mergeBase(s.head, theirID)
	if err != nil {
		return errors.New("refusing to merge unrelated histories")
	}
	baseT, err := c.r.treeOf(baseID)
	if err != nil {
		return err
	}
	names2 := map[string]bool{}
	for p := range baseT {
		names2[p] = true
	}
	for p := range oursT {
		names2[p] = true
	}
	for p := range theirsT {
		names2[p] = true
	}
	var all []string
	for p := range names2 {
		all = append(all, p)
	}
	sort.Strings(all)
	result := flatTree{}
	type conf struct {
		p             string
		b, o, t       treeEntry
		bok, ook, tok bool
	}
	var conflicts []conf
	ix := &index{}
	for _, p := range all {
		b, bok := baseT[p]
		o, ook := oursT[p]
		t, tok := theirsT[p]
		var pick treeEntry
		keep := false
		switch {
		case sameEntry(o, ook, t, tok):
			pick, keep = o, ook
		case sameEntry(b, bok, o, ook):
			pick, keep = t, tok
		case sameEntry(b, bok, t, tok):
			pick, keep = o, ook
		case ook && tok && bok && o.mode == t.mode && !isTreeMode(o.mode):
			merged, cf := merge3(c.blobBytes(b.id), c.blobBytes(o.id), c.blobBytes(t.id), name)
			if !cf {
				id, err := c.r.writeObject("blob", merged)
				if err != nil {
					return err
				}
				pick, keep = treeEntry{o.mode, o.name, id}, true
			} else {
				id, _ := c.r.writeObject("blob", merged)
				conflicts = append(conflicts, conf{p, b, treeEntry{o.mode, o.name, id}, t, bok, ook, tok})
				continue
			}
		default:
			conflicts = append(conflicts, conf{p, b, o, t, bok, ook, tok})
			continue
		}
		if keep {
			result[p] = pick
		}
	}
	// write result to worktree: start from ours
	if err := c.checkout(result, true); err != nil {
		return err
	}
	if len(conflicts) == 0 {
		tree, err := c.r.writeFlatTree(result)
		if err != nil {
			return err
		}
		var bld bytes.Buffer
		m := msg
		if m == "" {
			m = "Merge branch '" + name + "'"
		}
		fmt.Fprintf(&bld, "tree %s\nparent %s\nparent %s\nauthor %s\ncommitter %s\n\n%s\n", tree, s.head, theirID, ident, ident, m)
		id, err := c.r.writeObject("commit", bld.Bytes())
		if err != nil {
			return err
		}
		if err := c.r.updateRef(s.headRef, id); err != nil {
			return err
		}
		c.r.appendLog(s.headRef, s.head, id, ident, "merge "+name+": Merge made")
		fmt.Fprintln(c.out, "Merge made by the 'ort' strategy.")
		return nil
	}
	// conflict: index stages
	ix, _ = c.r.readIndex()
	for _, cf := range conflicts {
		ix.remove(cf.p)
		add := func(e treeEntry, ok bool, stage uint16) {
			if !ok {
				return
			}
			var mode uint32
			fmt.Sscanf(e.mode, "%o", &mode)
			ix.entries = append(ix.entries, indexEntry{mode: mode, id: e.id, name: cf.p, stage: stage})
		}
		add(cf.b, cf.bok, 1)
		add(cf.o, cf.ook, 2)
		add(cf.t, cf.tok, 3)
		if cf.ook {
			c.r.writeWorkFile(cf.p, cf.o)
		} else {
			c.r.removeWorkFile(cf.p)
		}
		fmt.Fprintf(c.out, "CONFLICT in %s\n", cf.p)
	}
	if err := c.r.writeIndex(ix); err != nil {
		return err
	}
	writeFileAtomic(c.r.gitPath("MERGE_HEAD"), []byte(theirID.String()+"\n"), 0o644)
	writeFileAtomic(c.r.gitPath("MERGE_MSG"), []byte("Merge branch '"+name+"'\n"), 0o644)
	fmt.Fprintln(c.out, "Automatic merge failed; fix conflicts and then commit the result.")
	return exitErr{1, ""}
}

var _ = filepath.Join
