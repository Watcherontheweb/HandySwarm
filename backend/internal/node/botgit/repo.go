// Package botgit is a small, self-contained implementation of everyday local
// git commands (init, status, add, commit, log, diff, branch, switch, merge,
// restore). It uses only the Go standard library and reads and writes the
// normal git formats (loose objects, index v2, refs, and packed objects), so
// repositories can be shared with real git.
//
// It is meant to run inside a bot's sandbox. It never looks at folders above
// the repository root: the root is the working folder unless -C names a
// folder inside it. It never uses the network, never runs hooks, filters,
// fsmonitor, diff/merge drivers, aliases or config includes, and never reads
// the user's global or system git config.
package botgit

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type oid [20]byte

func (o oid) String() string { return hex.EncodeToString(o[:]) }
func (o oid) short() string  { return o.String()[:7] }
func (o oid) isZero() bool   { return o == oid{} }

func parseOID(s string) (oid, error) {
	var o oid
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 20 {
		return o, fmt.Errorf("bad object id")
	}
	copy(o[:], b)
	return o, nil
}

// Repo is an opened repository rooted at Root.
type Repo struct {
	Root   string // absolute working folder
	GitDir string // absolute .git folder
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// openRepo opens the repository whose root is dir. It does not search parents.
func openRepo(dir string) (*Repo, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	gd := filepath.Join(abs, ".git")
	st, err := os.Lstat(gd)
	if err != nil {
		return nil, errors.New("not a git repository (no .git in the working folder)")
	}
	if !st.IsDir() {
		return nil, errors.New(".git is not a folder (linked worktrees are not supported)")
	}
	return &Repo{Root: abs, GitDir: gd}, nil
}

func (r *Repo) gitPath(parts ...string) string {
	return filepath.Join(append([]string{r.GitDir}, parts...)...)
}

// ---------- objects ----------

type object struct {
	typ  string
	data []byte
}

func hashObject(typ string, data []byte) oid {
	h := sha1.New()
	fmt.Fprintf(h, "%s %d\x00", typ, len(data))
	h.Write(data)
	var o oid
	copy(o[:], h.Sum(nil))
	return o
}

func (r *Repo) writeObject(typ string, data []byte) (oid, error) {
	o := hashObject(typ, data)
	p := r.gitPath("objects", o.String()[:2], o.String()[2:])
	if exists(p) {
		return o, nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return o, err
	}
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	fmt.Fprintf(zw, "%s %d\x00", typ, len(data))
	zw.Write(data)
	zw.Close()
	tmp, err := os.CreateTemp(filepath.Dir(p), "tmp_obj_")
	if err != nil {
		return o, err
	}
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return o, err
	}
	if err := tmp.Close(); err != nil {
		return o, err
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		os.Remove(tmp.Name())
		return o, err
	}
	return o, nil
}

func readZlib(b []byte) ([]byte, error) {
	zr, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(io.LimitReader(zr, 1<<31))
}

func (r *Repo) readObject(o oid) (object, error) {
	p := r.gitPath("objects", o.String()[:2], o.String()[2:])
	if b, err := os.ReadFile(p); err == nil {
		raw, err := readZlib(b)
		if err != nil {
			return object{}, err
		}
		i := bytes.IndexByte(raw, 0)
		if i < 0 {
			return object{}, errors.New("corrupt object")
		}
		typ := string(raw[:i])
		if sp := strings.IndexByte(typ, ' '); sp >= 0 {
			typ = typ[:sp]
		}
		return object{typ, raw[i+1:]}, nil
	}
	return r.readPacked(o)
}

// ---------- trees ----------

type treeEntry struct {
	mode string // "100644", "100755", "40000", "120000"
	name string
	id   oid
}

func parseTree(data []byte) ([]treeEntry, error) {
	var out []treeEntry
	for len(data) > 0 {
		sp := bytes.IndexByte(data, ' ')
		if sp < 0 {
			return nil, errors.New("corrupt tree")
		}
		mode := string(data[:sp])
		data = data[sp+1:]
		nul := bytes.IndexByte(data, 0)
		if nul < 0 || len(data) < nul+21 {
			return nil, errors.New("corrupt tree")
		}
		name := string(data[:nul])
		var id oid
		copy(id[:], data[nul+1:nul+21])
		data = data[nul+21:]
		if mode == "40000" {
			mode = "040000"
		}
		out = append(out, treeEntry{mode, name, id})
	}
	return out, nil
}

func isTreeMode(m string) bool { return m == "040000" || m == "40000" }

// treeSortKey sorts like git: directories compare as if they ended in '/'.
func treeSortKey(e treeEntry) string {
	if isTreeMode(e.mode) {
		return e.name + "/"
	}
	return e.name
}

func encodeTree(entries []treeEntry) []byte {
	es := append([]treeEntry(nil), entries...)
	sort.Slice(es, func(i, j int) bool { return treeSortKey(es[i]) < treeSortKey(es[j]) })
	var b bytes.Buffer
	for _, e := range es {
		m := e.mode
		if m == "040000" {
			m = "40000"
		}
		b.WriteString(m)
		b.WriteByte(' ')
		b.WriteString(e.name)
		b.WriteByte(0)
		b.Write(e.id[:])
	}
	return b.Bytes()
}

// flatTree maps slash paths to entries (files and symlinks only).
type flatTree map[string]treeEntry

func (r *Repo) flatten(id oid, prefix string, out flatTree) error {
	if id.isZero() {
		return nil
	}
	obj, err := r.readObject(id)
	if err != nil {
		return err
	}
	if obj.typ != "tree" {
		return errors.New("expected tree")
	}
	ents, err := parseTree(obj.data)
	if err != nil {
		return err
	}
	for _, e := range ents {
		p := e.name
		if prefix != "" {
			p = prefix + "/" + e.name
		}
		if isTreeMode(e.mode) {
			if err := r.flatten(e.id, p, out); err != nil {
				return err
			}
		} else {
			out[p] = treeEntry{e.mode, e.name, e.id}
		}
	}
	return nil
}

func (r *Repo) writeFlatTree(ft flatTree) (oid, error) {
	type node struct {
		files map[string]treeEntry
		dirs  map[string]*node
	}
	root := &node{files: map[string]treeEntry{}, dirs: map[string]*node{}}
	for p, e := range ft {
		parts := strings.Split(p, "/")
		n := root
		for _, d := range parts[:len(parts)-1] {
			if n.dirs[d] == nil {
				n.dirs[d] = &node{files: map[string]treeEntry{}, dirs: map[string]*node{}}
			}
			n = n.dirs[d]
		}
		n.files[parts[len(parts)-1]] = e
	}
	var write func(n *node) (oid, error)
	write = func(n *node) (oid, error) {
		var ents []treeEntry
		for name, e := range n.files {
			ents = append(ents, treeEntry{e.mode, name, e.id})
		}
		for name, c := range n.dirs {
			id, err := write(c)
			if err != nil {
				return oid{}, err
			}
			ents = append(ents, treeEntry{"040000", name, id})
		}
		return r.writeObject("tree", encodeTree(ents))
	}
	return write(root)
}

// ---------- commits ----------

type commit struct {
	tree    oid
	parents []oid
	author  string
	commitr string
	message string
	raw     []byte
}

func parseCommit(data []byte) (commit, error) {
	c := commit{raw: data}
	s := string(data)
	head, msg, _ := strings.Cut(s, "\n\n")
	c.message = msg
	for _, line := range strings.Split(head, "\n") {
		switch {
		case strings.HasPrefix(line, "tree "):
			id, err := parseOID(line[5:])
			if err != nil {
				return c, err
			}
			c.tree = id
		case strings.HasPrefix(line, "parent "):
			id, err := parseOID(line[7:])
			if err != nil {
				return c, err
			}
			c.parents = append(c.parents, id)
		case strings.HasPrefix(line, "author "):
			c.author = line[7:]
		case strings.HasPrefix(line, "committer "):
			c.commitr = line[10:]
		}
	}
	return c, nil
}

func (r *Repo) readCommit(id oid) (commit, error) {
	obj, err := r.readObject(id)
	if err != nil {
		return commit{}, err
	}
	if obj.typ != "commit" {
		return commit{}, fmt.Errorf("object %s is not a commit", id.short())
	}
	return parseCommit(obj.data)
}

func identTime(ident string) time.Time {
	f := strings.Fields(ident)
	if len(f) >= 2 {
		var sec int64
		fmt.Sscanf(f[len(f)-2], "%d", &sec)
		return time.Unix(sec, 0)
	}
	return time.Time{}
}

func identName(ident string) string {
	if i := strings.Index(ident, " <"); i >= 0 {
		return ident[:i]
	}
	return ident
}
