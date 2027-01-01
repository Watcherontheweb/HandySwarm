// G5-12: tests for the neutralised version-control tools. Every refusal rule
// has its own negative test, plus one clean repository that passes. The
// fixtures are fstest.MapFS trees with synthetic names only (CONTRACT 6, 11).
package toolpolicy

import (
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"
	"time"
)

// cleanRepo is the repository that must pass: a plain https remote, a config
// with only harmless keys, and no pointer, symlink, alternates or nesting. It
// sits at the root of the fsys so CheckRepo can be called with ".".
func cleanRepo() fstest.MapFS {
	return fstest.MapFS{
		".git/config": {Mode: 0o644, Data: []byte("" +
			"# a comment\n" +
			"; another comment\n" +
			"\n" +
			"[core]\n" +
			"\trepositoryformatversion = 0\n" +
			"\tfilemode = true\n" +
			"\tbare = false\n" +
			"\tlogallrefupdates = true\n" +
			"[remote \"origin\"]\n" +
			"\turl = https://node-a.example/owner-1/repo.git\n" +
			"\tfetch = +refs/heads/*:refs/remotes/origin/*\n" +
			"[user]\n" +
			"\tname = owner-1\n" +
			"\temail = owner-1@example.invalid\n")},
		".git/HEAD":               {Mode: 0o644, Data: []byte("ref: refs/heads/main\n")},
		".git/description":        {Mode: 0o644, Data: []byte("unnamed repository\n")},
		".git/objects/info/packs": {Mode: 0o644, Data: []byte("")},
		"README.md":               {Mode: 0o644, Data: []byte("# example\n")},
		"src/main.go":             {Mode: 0o644, Data: []byte("package main\n")},
		".gitignore":              {Mode: 0o644, Data: []byte("*.tmp\n")},
		".gitattributes":          {Mode: 0o644, Data: []byte("*.md text\n")},
	}
}

// underRoot returns the same tree moved below a subdirectory, so a non-root
// repository root is exercised too.
func underRoot(m fstest.MapFS, dir string) fstest.MapFS {
	out := make(fstest.MapFS, len(m))
	for name, f := range m {
		out[dir+"/"+name] = f
	}
	return out
}

func TestG3VCS_CleanRepositoryPasses(t *testing.T) {
	if err := CheckRepo(cleanRepo(), "."); err != nil {
		t.Fatalf("a clean repository was refused: %v", err)
	}
	if err := CheckRepo(underRoot(cleanRepo(), "repo"), "repo"); err != nil {
		t.Fatalf("a clean repository below a subdirectory was refused: %v", err)
	}
}

func TestG3VCS_GitDirPointerOutsideRootRefused(t *testing.T) {
	fsys := fstest.MapFS{
		"repo/.git": {Mode: 0o644, Data: []byte("gitdir: ../outside/.git\n")},
	}
	if err := CheckRepo(fsys, "repo"); !errors.Is(err, ErrGitDirEscape) {
		t.Fatalf("want ErrGitDirEscape, got %v", err)
	}
}

func TestG3VCS_GitDirPointerAbsoluteRefused(t *testing.T) {
	fsys := fstest.MapFS{
		"repo/.git": {Mode: 0o644, Data: []byte("gitdir: /srv/other/repo.git\n")},
	}
	if err := CheckRepo(fsys, "repo"); !errors.Is(err, ErrGitDirEscape) {
		t.Fatalf("want ErrGitDirEscape, got %v", err)
	}
}

func TestG3VCS_GitDirPointerInsideRootPasses(t *testing.T) {
	fsys := fstest.MapFS{
		"repo/.git":           {Mode: 0o644, Data: []byte("gitdir: .gitdir\n")},
		"repo/.gitdir":        {Mode: fs.ModeDir | 0o755},
		"repo/.gitdir/config": {Mode: 0o644, Data: []byte("[core]\n\tbare = true\n")},
	}
	if err := CheckRepo(fsys, "repo"); err != nil {
		t.Fatalf("a pointer inside the root was refused: %v", err)
	}
}

func TestG3VCS_GitDirPointerMalformedRefused(t *testing.T) {
	fsys := fstest.MapFS{
		"repo/.git": {Mode: 0o644, Data: []byte("not a pointer\n")},
	}
	if err := CheckRepo(fsys, "repo"); !errors.Is(err, ErrBadGitDirFile) {
		t.Fatalf("want ErrBadGitDirFile, got %v", err)
	}
}

func TestG3VCS_NoGitDirRefused(t *testing.T) {
	fsys := fstest.MapFS{
		"repo/README.md": {Mode: 0o644, Data: []byte("# example\n")},
	}
	if err := CheckRepo(fsys, "repo"); !errors.Is(err, ErrNoGitDir) {
		t.Fatalf("want ErrNoGitDir, got %v", err)
	}
}

func TestG3VCS_SymlinkOnPathToGitDirRefused(t *testing.T) {
	fsys := &linkFS{
		MapFS: fstest.MapFS{
			"repo/.git/config": {Mode: 0o644, Data: []byte("[core]\n\tbare = true\n")},
		},
		links: map[string]bool{"repo": true},
	}
	if err := CheckRepo(fsys, "repo"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("want ErrSymlink, got %v", err)
	}
}

func TestG3VCS_SymlinkInsideGitDirRefused(t *testing.T) {
	fsys := &linkFS{
		MapFS: fstest.MapFS{
			"repo/.git/config":        {Mode: 0o644, Data: []byte("[core]\n\tbare = true\n")},
			"repo/.git/objects/loose": {Mode: 0o644, Data: []byte("x\n")},
		},
		links: map[string]bool{"repo/.git/objects/loose": true},
	}
	if err := CheckRepo(fsys, "repo"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("want ErrSymlink, got %v", err)
	}
}

func TestG3VCS_AlternatesRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/objects/info/alternates"] = &fstest.MapFile{Mode: 0o644, Data: []byte("../other/objects\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrAlternates) {
		t.Fatalf("want ErrAlternates, got %v", err)
	}
}

func TestG3VCS_NestedRepositoryRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys["libs/inner/.git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte("[core]\n\tbare = true\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrNestedRepo) {
		t.Fatalf("want ErrNestedRepo, got %v", err)
	}
}

func TestG3VCS_IncludeDirectiveRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[include]\n\tpath = ../extra.config\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrConfigInclude) {
		t.Fatalf("want ErrConfigInclude, got %v", err)
	}
}

func TestG3VCS_IncludeIfDirectiveRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[includeIf \"gitdir: /elsewhere/\"]\n\tpath = ../extra.config\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrConfigInclude) {
		t.Fatalf("want ErrConfigInclude, got %v", err)
	}
}

func TestG3VCS_HooksPathRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[core]\n\thooksPath = /tmp/hooks\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrConfigKey) {
		t.Fatalf("want ErrConfigKey, got %v", err)
	}
}

func TestG3VCS_FsMonitorRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[core]\n\tfsmonitor = true\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrConfigKey) {
		t.Fatalf("want ErrConfigKey, got %v", err)
	}
}

func TestG3VCS_SSHCommandRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[core]\n\tsshCommand = ssh -o ProxyCommand=sh\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrConfigKey) {
		t.Fatalf("want ErrConfigKey, got %v", err)
	}
}

func TestG3VCS_CredentialHelperRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[credential]\n\thelper = store\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrConfigKey) {
		t.Fatalf("want ErrConfigKey, got %v", err)
	}
}

func TestG3VCS_CredentialHelperInSubsectionRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[credential \"https://node-a.example\"]\n\thelper = cache\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrConfigKey) {
		t.Fatalf("want ErrConfigKey, got %v", err)
	}
}

func TestG3VCS_RemoteSSHURLRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[remote \"origin\"]\n\turl = git" + "@node-a.example:owner-1/repo.git\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrRemoteURL) {
		t.Fatalf("want ErrRemoteURL, got %v", err)
	}
}

func TestG3VCS_RemoteGitProtocolURLRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[remote \"origin\"]\n\turl = git://node-a.example/repo.git\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrRemoteURL) {
		t.Fatalf("want ErrRemoteURL, got %v", err)
	}
}

func TestG3VCS_RemoteFileURLRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[remote \"origin\"]\n\turl = file:///srv/repo.git\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrRemoteURL) {
		t.Fatalf("want ErrRemoteURL, got %v", err)
	}
}

func TestG3VCS_RemoteExtURLRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[remote \"origin\"]\n\turl = ext::ssh://node-a.example/repo\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrRemoteURL) {
		t.Fatalf("want ErrRemoteURL, got %v", err)
	}
}

func TestG3VCS_RemoteLocalPathRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[remote \"origin\"]\n\turl = ../other/repo.git\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrRemoteURL) {
		t.Fatalf("want ErrRemoteURL, got %v", err)
	}
}

func TestG3VCS_RemotePushURLRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[remote \"origin\"]\n" +
			"\turl = https://node-a.example/owner-1/repo.git\n" +
			"\tpushurl = ssh://node-a.example/owner-1/repo.git\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrRemoteURL) {
		t.Fatalf("want ErrRemoteURL, got %v", err)
	}
}

func TestG3VCS_UrlInsteadOfRewriteRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[url \"https://node-a.example/\"]\n\tinsteadOf = git://node-a.example/\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrRemoteURL) {
		t.Fatalf("want ErrRemoteURL, got %v", err)
	}
}

func TestG3VCS_ConfigUnparsableRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"this line is not a section and not a key\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrBadConfig) {
		t.Fatalf("want ErrBadConfig, got %v", err)
	}
}

func TestG3VCS_ConfigKeyWithoutSectionRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"bare = true\n[core]\n\tfilemode = true\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrBadConfig) {
		t.Fatalf("want ErrBadConfig, got %v", err)
	}
}

func TestG3VCS_ConfigIndentedLineWithoutKeyRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[core]\n\t= yes\n\tfilemode = true\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrBadConfig) {
		t.Fatalf("want ErrBadConfig, got %v", err)
	}
}

func TestG3VCS_ConfigUnterminatedQuoteRefused(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[user]\n\tname = \"owner-1\n")}
	if err := CheckRepo(fsys, "."); !errors.Is(err, ErrBadConfig) {
		t.Fatalf("want ErrBadConfig, got %v", err)
	}
}

func TestG3VCS_ConfigQuotedValueParsed(t *testing.T) {
	fsys := cleanRepo()
	fsys[".git/config"] = &fstest.MapFile{Mode: 0o644, Data: []byte(
		"[user]\n\tname = \"owner-1\"\n" +
			"[remote \"origin\"]\n\turl = \"https://node-a.example/owner-1/repo.git\"\n")}
	if err := CheckRepo(fsys, "."); err != nil {
		t.Fatalf("a quoted value was refused: %v", err)
	}
}

func TestG3VCS_BadRootRefused(t *testing.T) {
	for _, root := range []string{"/abs", "../up", "a/../b", `win\path`} {
		if err := CheckRepo(cleanRepo(), root); !errors.Is(err, ErrBadRoot) {
			t.Fatalf("root %q: want ErrBadRoot, got %v", root, err)
		}
	}
}

func TestG3VCS_ArgvConfigFlagRefused(t *testing.T) {
	if err := CheckGitArgv([]string{"git", "-c", "core.hooksPath=/tmp", "status"}); !errors.Is(err, ErrForbiddenArg) {
		t.Fatalf("want ErrForbiddenArg, got %v", err)
	}
}

func TestG3VCS_ArgvConfigEnvRefused(t *testing.T) {
	if err := CheckGitArgv([]string{"git", "--config-env=core.hooksPath=X", "status"}); !errors.Is(err, ErrForbiddenArg) {
		t.Fatalf("want ErrForbiddenArg, got %v", err)
	}
}

func TestG3VCS_ArgvExecPathRefused(t *testing.T) {
	if err := CheckGitArgv([]string{"git", "--exec-path=/tmp", "status"}); !errors.Is(err, ErrForbiddenArg) {
		t.Fatalf("want ErrForbiddenArg, got %v", err)
	}
}

func TestG3VCS_ArgvUploadPackRefused(t *testing.T) {
	if err := CheckGitArgv([]string{"git", "fetch", "--upload-pack=/tmp/x"}); !errors.Is(err, ErrForbiddenArg) {
		t.Fatalf("want ErrForbiddenArg, got %v", err)
	}
}

func TestG3VCS_ArgvReceivePackRefused(t *testing.T) {
	if err := CheckGitArgv([]string{"git", "receive-pack", "--receive-pack=/tmp/x"}); !errors.Is(err, ErrForbiddenArg) {
		t.Fatalf("want ErrForbiddenArg, got %v", err)
	}
}

func TestG3VCS_ArgvChangeDirRefused(t *testing.T) {
	if err := CheckGitArgv([]string{"git", "-C", "/tmp", "status"}); !errors.Is(err, ErrForbiddenArg) {
		t.Fatalf("want ErrForbiddenArg, got %v", err)
	}
}

func TestG3VCS_ArgvGitDirRefused(t *testing.T) {
	if err := CheckGitArgv([]string{"git", "--git-dir=/tmp/x", "status"}); !errors.Is(err, ErrForbiddenArg) {
		t.Fatalf("want ErrForbiddenArg, got %v", err)
	}
}

func TestG3VCS_ArgvWorkTreeRefused(t *testing.T) {
	if err := CheckGitArgv([]string{"git", "--work-tree", "/tmp", "status"}); !errors.Is(err, ErrForbiddenArg) {
		t.Fatalf("want ErrForbiddenArg, got %v", err)
	}
}

func TestG3VCS_ArgvPinnedFormPasses(t *testing.T) {
	for _, argv := range [][]string{
		{"git", "status", "--porcelain"},
		{"git", "diff", "--name-only"},
		{"git", "log", "--oneline", "-n", "1"},
	} {
		if err := CheckGitArgv(argv); err != nil {
			t.Fatalf("pinned form was refused: %v", err)
		}
	}
}

func TestG3VCS_ArgvEmptyRefused(t *testing.T) {
	if err := CheckGitArgv(nil); !errors.Is(err, ErrEmptyArgvVCS) {
		t.Fatalf("want ErrEmptyArgvVCS, got %v", err)
	}
}

// linkFS is a MapFS that also reports link information, so the symlink rule
// can be exercised without a real file system.
type linkFS struct {
	fstest.MapFS
	links map[string]bool
}

func (f *linkFS) Lstat(name string) (fs.FileInfo, error) {
	if f.links[name] {
		return linkInfo{name: name}, nil
	}
	return f.MapFS.Stat(name)
}

type linkInfo struct{ name string }

func (i linkInfo) Name() string       { return i.name }
func (i linkInfo) Size() int64        { return 0 }
func (i linkInfo) Mode() fs.FileMode  { return fs.ModeSymlink | 0o777 }
func (i linkInfo) ModTime() time.Time { return time.Time{} }
func (i linkInfo) IsDir() bool        { return false }
func (i linkInfo) Sys() any           { return nil }
