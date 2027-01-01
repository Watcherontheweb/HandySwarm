package toolpolicy

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"
	"testing"
	"time"
)

// fakeNode is one file or directory in the fake filesystem.
type fakeNode struct {
	data []byte
	mode fs.FileMode
}

// fakeFS is a minimal in-memory fs.FS for the pinning tests. It holds no clock
// and no wall-clock read (CONTRACT R5).
type fakeFS struct {
	nodes map[string]*fakeNode
}

func newFakeFS() *fakeFS {
	return &fakeFS{nodes: map[string]*fakeNode{}}
}

func (f *fakeFS) put(p string, data []byte, mode fs.FileMode) {
	f.nodes[p] = &fakeNode{data: data, mode: mode}
}

func (f *fakeFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	n, ok := f.nodes[name]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return &fakeFile{
		Reader: bytes.NewReader(n.data),
		info:   fakeInfo{name: path.Base(name), size: len(n.data), mode: n.mode},
	}, nil
}

func (f *fakeFS) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrInvalid}
	}
	if n, ok := f.nodes[name]; ok {
		return fakeInfo{name: path.Base(name), size: len(n.data), mode: n.mode}, nil
	}
	if name == "." {
		return fakeInfo{name: ".", mode: fs.ModeDir | 0o755}, nil
	}
	if _, ok := f.dirEntries(name); ok {
		return fakeInfo{name: path.Base(name), mode: fs.ModeDir | 0o755}, nil
	}
	return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
}

func (f *fakeFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	seen, ok := f.dirEntries(name)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]fs.DirEntry, 0, len(names))
	for _, n := range names {
		out = append(out, fakeEntry{info: fakeInfo{name: n, mode: seen[n]}})
	}
	return out, nil
}

// dirEntries lists the immediate children of name, sorted by name.
func (f *fakeFS) dirEntries(name string) (map[string]fs.FileMode, bool) {
	prefix := ""
	if name != "." {
		prefix = name + "/"
	}
	seen := map[string]fs.FileMode{}
	found := false
	for p, n := range f.nodes {
		if !strings.HasPrefix(p, prefix) || p == name {
			continue
		}
		found = true
		rest := p[len(prefix):]
		child, mode := rest, n.mode
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			child, mode = rest[:i], fs.ModeDir|0o755
		}
		if prev, ok := seen[child]; ok {
			if prev&fs.ModeDir == 0 && mode&fs.ModeDir != 0 {
				seen[child] = mode
			}
			continue
		}
		seen[child] = mode
	}
	return seen, found || name == "."
}

type fakeFile struct {
	*bytes.Reader
	info fakeInfo
}

func (f *fakeFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *fakeFile) Close() error               { return nil }

type fakeInfo struct {
	name string
	size int
	mode fs.FileMode
}

func (i fakeInfo) Name() string       { return i.name }
func (i fakeInfo) Size() int64        { return int64(i.size) }
func (i fakeInfo) Mode() fs.FileMode  { return i.mode }
func (i fakeInfo) ModTime() time.Time { return time.Time{} }
func (i fakeInfo) IsDir() bool        { return i.mode.IsDir() }
func (i fakeInfo) Sys() any           { return nil }

type fakeEntry struct {
	info fakeInfo
}

func (e fakeEntry) Name() string               { return e.info.name }
func (e fakeEntry) IsDir() bool                { return e.info.IsDir() }
func (e fakeEntry) Type() fs.FileMode          { return e.info.mode.Type() }
func (e fakeEntry) Info() (fs.FileInfo, error) { return e.info, nil }

// pinFS builds the standard test tree: a pinned tree under "src" and one config
// at the workspace root, outside the tree.
func pinFS() *fakeFS {
	f := newFakeFS()
	f.put("src/main.py", []byte("print(1)\n"), 0o644)
	f.put("src/util.py", []byte("x = 1\n"), 0o644)
	f.put("pyproject.toml", []byte("[project]\nname = \"demo\"\n"), 0o644)
	return f
}

func TestG508_SameTreeSameHash(t *testing.T) {
	f := pinFS()
	a, err := TreeHash(f, "src")
	if err != nil {
		t.Fatalf("TreeHash: %v", err)
	}
	b, err := TreeHash(f, "src")
	if err != nil {
		t.Fatalf("TreeHash: %v", err)
	}
	if a != b {
		t.Fatalf("same tree gave different hashes")
	}
	p1, err := NewPin(f, "src", ".")
	if err != nil {
		t.Fatalf("NewPin: %v", err)
	}
	p2, err := NewPin(f, "src", ".")
	if err != nil {
		t.Fatalf("NewPin: %v", err)
	}
	if p1.Tree != p2.Tree {
		t.Fatal("NewPin: tree hashes differ")
	}
	if !sameHashes(p1.Configs, p2.Configs) {
		t.Fatal("NewPin: config hashes differ")
	}
	if err := Verify(p1, f, "src", "."); err != nil {
		t.Fatalf("Verify on unchanged tree: %v", err)
	}
}

func TestG508_OneByteChangedVoids(t *testing.T) {
	f := pinFS()
	p, err := NewPin(f, "src", ".")
	if err != nil {
		t.Fatalf("NewPin: %v", err)
	}
	f.put("src/main.py", []byte("print(2)\n"), 0o644)
	if err := Verify(p, f, "src", "."); !errors.Is(err, ErrPinChanged) {
		t.Fatalf("one byte changed: got %v, want ErrPinChanged", err)
	}
}

func TestG508_NewFileVoids(t *testing.T) {
	f := pinFS()
	p, err := NewPin(f, "src", ".")
	if err != nil {
		t.Fatalf("NewPin: %v", err)
	}
	f.put("src/extra.py", []byte("y = 2\n"), 0o644)
	if err := Verify(p, f, "src", "."); !errors.Is(err, ErrPinChanged) {
		t.Fatalf("new file: got %v, want ErrPinChanged", err)
	}
}

func TestG508_RemovedFileVoids(t *testing.T) {
	f := pinFS()
	p, err := NewPin(f, "src", ".")
	if err != nil {
		t.Fatalf("NewPin: %v", err)
	}
	delete(f.nodes, "src/util.py")
	if err := Verify(p, f, "src", "."); !errors.Is(err, ErrPinChanged) {
		t.Fatalf("removed file: got %v, want ErrPinChanged", err)
	}
}

func TestG508_ModeChangeVoids(t *testing.T) {
	f := pinFS()
	p, err := NewPin(f, "src", ".")
	if err != nil {
		t.Fatalf("NewPin: %v", err)
	}
	f.put("src/main.py", []byte("print(1)\n"), 0o600)
	if err := Verify(p, f, "src", "."); !errors.Is(err, ErrPinChanged) {
		t.Fatalf("mode change: got %v, want ErrPinChanged", err)
	}
}

func TestG508_SymlinkRefused(t *testing.T) {
	f := pinFS()
	f.put("src/link.py", nil, fs.ModeSymlink|0o777)
	if _, err := TreeHash(f, "src"); !errors.Is(err, ErrPinSymlink) {
		t.Fatalf("symlink: got %v, want ErrPinSymlink", err)
	}
}

func TestG508_SymlinkAfterPinVoids(t *testing.T) {
	f := pinFS()
	p, err := NewPin(f, "src", ".")
	if err != nil {
		t.Fatalf("NewPin: %v", err)
	}
	f.put("src/link.py", nil, fs.ModeSymlink|0o777)
	if err := Verify(p, f, "src", "."); !errors.Is(err, ErrPinSymlink) {
		t.Fatalf("symlink after pin: got %v, want ErrPinSymlink", err)
	}
}

func TestG508_SpecialFileRefused(t *testing.T) {
	f := pinFS()
	f.put("src/sock", nil, fs.ModeSocket)
	if _, err := TreeHash(f, "src"); !errors.Is(err, ErrPinSpecial) {
		t.Fatalf("special file: got %v, want ErrPinSpecial", err)
	}
}

func TestG508_PycRefused(t *testing.T) {
	f := pinFS()
	f.put("src/__pycache__/main.pyc", []byte("compiled"), 0o644)
	if _, err := TreeHash(f, "src"); !errors.Is(err, ErrPinBytecode) {
		t.Fatalf(".pyc: got %v, want ErrPinBytecode", err)
	}
}

func TestG508_PyoRefused(t *testing.T) {
	f := pinFS()
	f.put("src/old.pyo", []byte("compiled"), 0o644)
	if _, err := TreeHash(f, "src"); !errors.Is(err, ErrPinBytecode) {
		t.Fatalf(".pyo: got %v, want ErrPinBytecode", err)
	}
}

func TestG508_ConfigChangeVoids(t *testing.T) {
	f := pinFS()
	p, err := NewPin(f, "src", ".")
	if err != nil {
		t.Fatalf("NewPin: %v", err)
	}
	before, err := TreeHash(f, "src")
	if err != nil {
		t.Fatalf("TreeHash: %v", err)
	}
	f.put("pyproject.toml", []byte("[project]\nname = \"other\"\n"), 0o644)
	after, err := TreeHash(f, "src")
	if err != nil {
		t.Fatalf("TreeHash: %v", err)
	}
	if before != after {
		t.Fatal("tree hash changed when only the config changed")
	}
	if err := Verify(p, f, "src", "."); !errors.Is(err, ErrPinConfigChanged) {
		t.Fatalf("config change: got %v, want ErrPinConfigChanged", err)
	}
}

func TestG508_ConfigAddedOutsideTreeVoids(t *testing.T) {
	f := newFakeFS()
	f.put("src/main.py", []byte("print(1)\n"), 0o644)
	p, err := NewPin(f, "src", ".")
	if err != nil {
		t.Fatalf("NewPin: %v", err)
	}
	if len(p.Configs) != 0 {
		t.Fatalf("expected no configs, got %d", len(p.Configs))
	}
	f.put("package.json", []byte("{}\n"), 0o644)
	if err := Verify(p, f, "src", "."); !errors.Is(err, ErrPinConfigChanged) {
		t.Fatalf("config added outside the tree: got %v, want ErrPinConfigChanged", err)
	}
}

func TestG508_ConfigHashesOmitsMissing(t *testing.T) {
	f := newFakeFS()
	f.put("pyproject.toml", []byte("x"), 0o644)
	m := ConfigHashes(f, ".")
	if len(m) != 1 {
		t.Fatalf("expected 1 config, got %d", len(m))
	}
	if _, ok := m["pyproject.toml"]; !ok {
		t.Fatal("pyproject.toml missing from the config hashes")
	}
}

func TestG508_RepinAfterVoidVerifies(t *testing.T) {
	f := pinFS()
	p, err := NewPin(f, "src", ".")
	if err != nil {
		t.Fatalf("NewPin: %v", err)
	}
	f.put("src/main.py", []byte("print(2)\n"), 0o644)
	if err := Verify(p, f, "src", "."); !errors.Is(err, ErrPinChanged) {
		t.Fatalf("changed tree: got %v, want ErrPinChanged", err)
	}
	q, err := NewPin(f, "src", ".")
	if err != nil {
		t.Fatalf("NewPin: %v", err)
	}
	if err := Verify(q, f, "src", "."); err != nil {
		t.Fatalf("re-pinned tree: %v", err)
	}
}

func TestG508_PinnedFormIsTheFixedList(t *testing.T) {
	for _, tool := range []string{"python3", "pip", "node", "npm", "make", "go", "cargo"} {
		if !PinnedForm(tool) {
			t.Fatalf("%s should run in pinned form", tool)
		}
	}
	for _, tool := range []string{"ls", "cat", "sh", "bash", ""} {
		if PinnedForm(tool) {
			t.Fatalf("%s must not run in pinned form", tool)
		}
	}
}
