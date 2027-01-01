package botgit

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ---------- index v2 ----------

type indexEntry struct {
	ctimeS, ctimeN uint32
	mtimeS, mtimeN uint32
	dev, ino       uint32
	mode           uint32
	uid, gid       uint32
	size           uint32
	id             oid
	stage          uint16
	name           string
}

type index struct {
	entries []indexEntry
}

func (r *Repo) readIndex() (*index, error) {
	b, err := os.ReadFile(r.gitPath("index"))
	if os.IsNotExist(err) {
		return &index{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) < 12+20 || string(b[:4]) != "DIRC" {
		return nil, errors.New("index file is corrupt")
	}
	ver := binary.BigEndian.Uint32(b[4:8])
	if ver != 2 {
		return nil, fmt.Errorf("index version %d is not supported (only version 2)", ver)
	}
	sum := sha1.Sum(b[:len(b)-20])
	if !bytes.Equal(sum[:], b[len(b)-20:]) {
		return nil, errors.New("index file checksum does not match")
	}
	n := int(binary.BigEndian.Uint32(b[8:12]))
	p := 12
	end := len(b) - 20
	ix := &index{}
	for i := 0; i < n; i++ {
		start := p
		if p+62 > end {
			return nil, errors.New("index file is truncated")
		}
		var e indexEntry
		e.ctimeS = binary.BigEndian.Uint32(b[p:])
		e.ctimeN = binary.BigEndian.Uint32(b[p+4:])
		e.mtimeS = binary.BigEndian.Uint32(b[p+8:])
		e.mtimeN = binary.BigEndian.Uint32(b[p+12:])
		e.dev = binary.BigEndian.Uint32(b[p+16:])
		e.ino = binary.BigEndian.Uint32(b[p+20:])
		e.mode = binary.BigEndian.Uint32(b[p+24:])
		e.uid = binary.BigEndian.Uint32(b[p+28:])
		e.gid = binary.BigEndian.Uint32(b[p+32:])
		e.size = binary.BigEndian.Uint32(b[p+36:])
		copy(e.id[:], b[p+40:p+60])
		flags := binary.BigEndian.Uint16(b[p+60:])
		e.stage = (flags >> 12) & 3
		p += 62
		if flags&0x4000 != 0 {
			return nil, errors.New("index uses extended flags (version 3 features), which are not supported")
		}
		nul := bytes.IndexByte(b[p:end], 0)
		if nul < 0 {
			return nil, errors.New("index file is truncated")
		}
		e.name = string(b[p : p+nul])
		p += nul + 1
		// pad to a multiple of 8 from entry start
		for (p-start)%8 != 0 {
			p++
		}
		ix.entries = append(ix.entries, e)
	}
	return ix, nil
}

func (ix *index) sortEntries() {
	sort.SliceStable(ix.entries, func(i, j int) bool {
		if ix.entries[i].name != ix.entries[j].name {
			return ix.entries[i].name < ix.entries[j].name
		}
		return ix.entries[i].stage < ix.entries[j].stage
	})
}

func (r *Repo) writeIndex(ix *index) error {
	ix.sortEntries()
	var b bytes.Buffer
	b.WriteString("DIRC")
	binary.Write(&b, binary.BigEndian, uint32(2))
	binary.Write(&b, binary.BigEndian, uint32(len(ix.entries)))
	for _, e := range ix.entries {
		start := b.Len()
		for _, v := range []uint32{e.ctimeS, e.ctimeN, e.mtimeS, e.mtimeN, e.dev, e.ino, e.mode, e.uid, e.gid, e.size} {
			binary.Write(&b, binary.BigEndian, v)
		}
		b.Write(e.id[:])
		nl := len(e.name)
		if nl > 0xfff {
			nl = 0xfff
		}
		binary.Write(&b, binary.BigEndian, uint16(e.stage&3)<<12|uint16(nl))
		b.WriteString(e.name)
		b.WriteByte(0)
		for (b.Len()-start)%8 != 0 {
			b.WriteByte(0)
		}
	}
	sum := sha1.Sum(b.Bytes())
	b.Write(sum[:])
	return writeFileAtomic(r.gitPath("index"), b.Bytes(), 0o644)
}

func writeFileAtomic(p string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), "tmp_")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

func (ix *index) find(name string, stage uint16) int {
	for i, e := range ix.entries {
		if e.name == name && e.stage == stage {
			return i
		}
	}
	return -1
}

func (ix *index) remove(name string) {
	out := ix.entries[:0]
	for _, e := range ix.entries {
		if e.name != name {
			out = append(out, e)
		}
	}
	ix.entries = out
}

func (ix *index) hasConflict() bool {
	for _, e := range ix.entries {
		if e.stage != 0 {
			return true
		}
	}
	return false
}

// ---------- refs ----------

func validRefName(name string) bool {
	if name == "" || strings.HasPrefix(name, "-") || strings.HasPrefix(name, ".") || strings.Contains(name, "..") || strings.ContainsAny(name, " ~^:?*[\\") || strings.HasSuffix(name, "/") || strings.HasSuffix(name, ".lock") || strings.Contains(name, "@{") {
		return false
	}
	for _, c := range name {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// headRef returns the branch HEAD points to ("refs/heads/x"), or "" if detached,
// plus the detached id.
func (r *Repo) headRef() (string, oid, error) {
	b, err := os.ReadFile(r.gitPath("HEAD"))
	if err != nil {
		return "", oid{}, errors.New("cannot read .git/HEAD")
	}
	s := strings.TrimSpace(string(b))
	if strings.HasPrefix(s, "ref: ") {
		return strings.TrimSpace(s[5:]), oid{}, nil
	}
	id, err := parseOID(s)
	return "", id, err
}

func (r *Repo) readRef(ref string) (oid, bool, error) {
	for depth := 0; depth < 8; depth++ {
		b, err := os.ReadFile(r.gitPath(filepath.FromSlash(ref)))
		if err == nil {
			s := strings.TrimSpace(string(b))
			if strings.HasPrefix(s, "ref: ") {
				ref = strings.TrimSpace(s[5:])
				continue
			}
			id, err := parseOID(s)
			return id, err == nil, err
		}
		// packed-refs
		pb, perr := os.ReadFile(r.gitPath("packed-refs"))
		if perr != nil {
			return oid{}, false, nil
		}
		for _, line := range strings.Split(string(pb), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || line[0] == '#' || line[0] == '^' {
				continue
			}
			h, name, ok := strings.Cut(line, " ")
			if ok && name == ref {
				id, err := parseOID(h)
				return id, err == nil, err
			}
		}
		return oid{}, false, nil
	}
	return oid{}, false, errors.New("too many symbolic refs")
}

// headCommit returns the commit HEAD resolves to; zero if unborn.
func (r *Repo) headCommit() (oid, string, error) {
	ref, det, err := r.headRef()
	if err != nil {
		return oid{}, "", err
	}
	if ref == "" {
		return det, "", nil
	}
	id, ok, err := r.readRef(ref)
	if err != nil || !ok {
		return oid{}, ref, err
	}
	return id, ref, nil
}

func (r *Repo) updateRef(ref string, id oid) error {
	p := r.gitPath(filepath.FromSlash(ref))
	return writeFileAtomic(p, []byte(id.String()+"\n"), 0o644)
}

func (r *Repo) listBranches() ([]string, error) {
	set := map[string]bool{}
	base := r.gitPath("refs", "heads")
	filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(base, p)
		set[filepath.ToSlash(rel)] = true
		return nil
	})
	if pb, err := os.ReadFile(r.gitPath("packed-refs")); err == nil {
		for _, line := range strings.Split(string(pb), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || line[0] == '#' || line[0] == '^' {
				continue
			}
			if _, name, ok := strings.Cut(line, " "); ok && strings.HasPrefix(name, "refs/heads/") {
				set[strings.TrimPrefix(name, "refs/heads/")] = true
			}
		}
	}
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

// resolveRev resolves a branch name, full or short id, HEAD, or name~N / name^ .
func (r *Repo) resolveRev(s string) (oid, error) {
	orig := s
	var ups int
	for strings.HasSuffix(s, "^") {
		ups++
		s = strings.TrimSuffix(s, "^")
	}
	if i := strings.LastIndex(s, "~"); i > 0 {
		n := 1
		if t := s[i+1:]; t != "" {
			fmt.Sscanf(t, "%d", &n)
		}
		ups += n
		s = s[:i]
	}
	var id oid
	found := false
	switch {
	case s == "HEAD" || s == "":
		h, _, err := r.headCommit()
		if err != nil {
			return id, err
		}
		id, found = h, !h.isZero()
	case strings.HasPrefix(s, "refs/"):
		x, ok, err := r.readRef(s)
		if err != nil {
			return id, err
		}
		id, found = x, ok
	default:
		if x, ok, _ := r.readRef("refs/heads/" + s); ok {
			id, found = x, true
		} else if x, ok, _ := r.readRef("refs/tags/" + s); ok {
			id, found = x, true
			if obj, err := r.readObject(id); err == nil && obj.typ == "tag" {
				if c, err := parseCommit(obj.data); err == nil {
					id = c.tree // "object <id>" is parsed as tree line? no
				}
				for _, line := range strings.Split(string(obj.data), "\n") {
					if strings.HasPrefix(line, "object ") {
						id, _ = parseOID(line[7:])
					}
				}
			}
		} else if len(s) >= 4 && len(s) <= 40 {
			if full, err := r.findPrefix(s); err == nil {
				id, found = full, true
			}
		}
	}
	if !found {
		return oid{}, fmt.Errorf("unknown revision or path: %s", orig)
	}
	for ups > 0 {
		c, err := r.readCommit(id)
		if err != nil {
			return id, err
		}
		if len(c.parents) == 0 {
			return id, fmt.Errorf("revision %s goes past the first commit", orig)
		}
		id = c.parents[0]
		ups--
	}
	// peel tags
	for {
		obj, err := r.readObject(id)
		if err != nil || obj.typ != "tag" {
			break
		}
		next := oid{}
		for _, line := range strings.Split(string(obj.data), "\n") {
			if strings.HasPrefix(line, "object ") {
				next, _ = parseOID(line[7:])
			}
		}
		id = next
	}
	return id, nil
}

func (r *Repo) findPrefix(prefix string) (oid, error) {
	prefix = strings.ToLower(prefix)
	var hits []oid
	dirs, _ := os.ReadDir(r.gitPath("objects"))
	for _, d := range dirs {
		if !d.IsDir() || len(d.Name()) != 2 || !strings.HasPrefix(prefix, d.Name()) && len(prefix) > 2 {
			if len(prefix) >= 2 && d.Name() != prefix[:2] {
				continue
			}
		}
		if len(d.Name()) != 2 || d.Name() != prefix[:2] {
			continue
		}
		files, _ := os.ReadDir(r.gitPath("objects", d.Name()))
		for _, f := range files {
			if id, err := parseOID(d.Name() + f.Name()); err == nil && strings.HasPrefix(id.String(), prefix) {
				hits = append(hits, id)
			}
		}
	}
	pis, _ := r.packIndexes()
	for _, pi := range pis {
		for _, id := range pi.ids {
			if strings.HasPrefix(id.String(), prefix) {
				dup := false
				for _, h := range hits {
					if h == id {
						dup = true
					}
				}
				if !dup {
					hits = append(hits, id)
				}
			}
		}
	}
	if len(hits) == 1 {
		return hits[0], nil
	}
	if len(hits) > 1 {
		return oid{}, errors.New("short object id is ambiguous")
	}
	return oid{}, errors.New("not found")
}
