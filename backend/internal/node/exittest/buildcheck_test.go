// Build hygiene checks for Gate 6 (G6-10). These tests only read the tree; they change no build inputs.
//
//  1. The production binaries (cmd/skein-node, cmd/skein-runner) must not depend on any
//     test-only package (a dependency path containing /mock, /fake, /testutil, /netsim or /foldtest).
//  2. The front end embedded by the shim (any //go:embed directive under cmd/ or internal/) must contain no
//     http:// or https:// URL except the W3C/WebAuthn specification strings in allowedSpecURLs.
//  3. No production .go file under cmd/ or internal/ may contain a literal http:// or https:// URL outside the
//     same allowlist. Loopback hosts, reserved documentation hosts (.localhost/.invalid/.example/.test), the
//     192.0.2.0/24 documentation range, single-label hosts (the node only ever talks to itself or to a unix
//     socket) and bracketed format placeholders such as host[:port] are not external URLs and are allowed.
package exittest

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// testOnlyMarkers are path fragments that mark a package as test-only scaffolding.
var testOnlyMarkers = []string{"/mock", "/fake", "/testutil", "/netsim", "/foldtest"}

// allowedSpecURLs is the allowlist of W3C/WebAuthn specification URLs that may appear in the embedded front end
// and in production Go files. Keys are normalized: no fragment, no query, no trailing slash.
var allowedSpecURLs = map[string]string{
	// WebAuthn Level 3: the passkey registration and assertion specification the front end implements.
	"https://www.w3.org/TR/webauthn-3": "WebAuthn Level 3 specification",
	// WebAuthn Level 2: the earlier revision the front end still cites in compatibility notes.
	"https://www.w3.org/TR/webauthn-2": "WebAuthn Level 2 specification",
	// WebAuthn Level 1: the original specification, cited for the attestation format history.
	"https://www.w3.org/TR/webauthn-1": "WebAuthn Level 1 specification",
	// The WebAuthn specification hub page, cited as the canonical entry point.
	"https://www.w3.org/TR/webauthn": "WebAuthn specification hub",
	// Generic Sensor Level 1: referenced by the WebAuthn user-presence and backup-state model.
	"https://www.w3.org/TR/generic-sensor": "Generic Sensor Level 1 specification",
	// Hugging Face: the one built-in model source (routing spec section 2.5, G8-08f). Reached only through
	// the skein-egress fetcher, after a passkey-approved download.
	"https://huggingface.co": "built-in model source (G8-08f)",
	// OpenRouter: the optional cloud provider the user turns on with their own API key.
	"https://openrouter.ai/api/v1": "optional OpenRouter cloud provider",
	// Other optional cloud providers for the first-run Setup assistant; contacted only when the user chooses one.
	"https://api.x.ai/v1":                                     "optional xAI cloud provider",
	"https://api.openai.com/v1":                               "optional OpenAI cloud provider",
	"https://generativelanguage.googleapis.com/v1beta/openai": "optional Google cloud provider",
	// HandySwarm bug-report relay: bug reports go here only when the user presses Send report.
	"https://collector.handyswarm.com/bugs/reports": "HandySwarm bug-report relay (user-initiated)",
	// TinyASR: the speech-to-text model pack, downloaded from Hugging Face only when the user presses Download.
	"https://huggingface.co/TelegramMessenger/TinyASR/resolve/main/models": "TinyASR model download (user-initiated)",
	// TinyASR: the upstream project, shown as the source on the Voice page.
	"https://github.com/dkaraush/tinyasr": "TinyASR upstream source",
	// stable-diffusion.cpp: official prebuilt image server releases, downloaded only when the user asks.
	"https://github.com/leejet/stable-diffusion.cpp/releases/download": "stable-diffusion.cpp prebuilt releases (user-initiated)",
	// Official engine releases, looked up only when the user presses Install engine.
	"https://api.github.com/repos/ggml-org/llama.cpp/releases":   "llama.cpp official release list (user-initiated)",
	"https://api.github.com/repos/ollama/ollama/releases/latest": "Ollama official latest release (user-initiated)",
	// Stable Diffusion 1.5 GGUF image model, downloaded only when the user asks.
	"https://huggingface.co/second-state/stable-diffusion-v1-5-GGUF/resolve/main/stable-diffusion-v1-5-pruned-emaonly-Q4_0.gguf": "image model download (user-initiated)",
}

// docRange is the RFC 5737 documentation prefix: an address in it is never a real external host.
var docRange = netip.PrefixFrom(netip.MustParseAddr("192.0.2.0"), 24)

// urlRe matches a literal http:// or https:// URL up to the first whitespace or quote character.
var urlRe = regexp.MustCompile("https?://[^\\s\"'<>`]+")

// offendingDeps returns the dependencies whose path contains a test-only marker.
func offendingDeps(deps []string) []string {
	var bad []string
	for _, d := range deps {
		for _, m := range testOnlyMarkers {
			if strings.Contains(d, m) {
				bad = append(bad, d)
				break
			}
		}
	}
	return bad
}

// normalizeURL strips trailing punctuation, the fragment, the query and the trailing slash so that
// allowlist keys compare cleanly against URLs found in source.
func normalizeURL(u string) string {
	u = strings.TrimRight(u, ".,;:)]}'\"")
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	return strings.TrimRight(u, "/")
}

// urlHost returns the host part of a URL: scheme and path/query/fragment removed, port removed, brackets stripped.
func urlHost(u string) string {
	rest := strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if host, _, err := net.SplitHostPort(rest); err == nil {
		rest = host
	}
	return strings.Trim(rest, "[]")
}

// loopbackHost reports whether the URL points at 127.0.0.0/8, ::1 or localhost.
func loopbackHost(u string) bool {
	host := urlHost(u)
	if host == "localhost" || host == "::1" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsLoopback()
	}
	return strings.HasPrefix(host, "127.")
}

// placeholderHost reports whether the URL host is a non-external placeholder: a bracketed format string such as
// host[:port], a reserved documentation host, the 192.0.2.0/24 documentation range, or a single-label host that
// is not a routable external name (the node only ever talks to itself, to a unix socket, or to a loopback peer).
func placeholderHost(u string) bool {
	if strings.Contains(u, "[") {
		return true // bracketed placeholder like host[:port] or loopback-host[:port]
	}
	host := urlHost(u)
	if host == "" {
		return true
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if strings.HasSuffix(host, ".invalid") || strings.HasSuffix(host, ".example") || strings.HasSuffix(host, ".test") {
		return true
	}
	if !strings.Contains(host, ".") {
		return true // single-label host: not a routable external name
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return docRange.Contains(ip)
	}
	return false
}

// offendingURLs returns the URLs in content that are neither on the allowlist nor a non-external placeholder.
func offendingURLs(name, content string) []string {
	var bad []string
	for _, u := range urlRe.FindAllString(content, -1) {
		if _, ok := allowedSpecURLs[normalizeURL(u)]; ok {
			continue
		}
		if loopbackHost(u) || placeholderHost(u) {
			continue
		}
		bad = append(bad, name+": "+u)
	}
	return bad
}

// requireGo skips the test when the go tool is not on PATH; that is the only skip condition for the go-list check.
func requireGo(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go tool not on PATH: build hygiene checks need it")
	}
}

// moduleRoot walks up from the test package directory to the directory holding go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("workdir: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod found above the test package")
		}
		dir = parent
	}
}

// listModeFor picks the go module mode for a module tree: -mod=vendor when the tree carries a vendored
// dependency list (vendor/modules.txt), otherwise -mod=readonly. A vendor/ directory without modules.txt is
// not a usable vendor tree, so it stays on readonly. Neither mode downloads anything: the caller pins GOPROXY=off.
func listModeFor(root string) string {
	if _, err := os.Stat(filepath.Join(root, "vendor", "modules.txt")); err == nil {
		return "-mod=vendor"
	}
	return "-mod=readonly"
}

// goListDepsErr runs go list -deps for pkg from the module root in the mode the tree calls for and returns the
// package paths. A non-zero exit is an error (never an empty list): the go stderr is folded into the message so a
// real listing failure is diagnosable instead of looking like "no dependencies".
func goListDepsErr(root, pkg string) ([]string, error) {
	mode := listModeFor(root)
	cmd := exec.Command("go", "list", mode, "-deps", pkg)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOPROXY=off")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return nil, &listError{Mode: mode, Pkg: pkg, Err: err}
		}
		return nil, &listError{Mode: mode, Pkg: pkg, Err: err, Stderr: msg}
	}
	var deps []string
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			deps = append(deps, line)
		}
	}
	return deps, nil
}

// listError reports a failed dependency listing together with the module mode that was used.
type listError struct {
	Mode   string
	Pkg    string
	Err    error
	Stderr string
}

func (e *listError) Error() string {
	if e.Stderr == "" {
		return "go list " + e.Mode + " -deps " + e.Pkg + ": " + e.Err.Error()
	}
	return "go list " + e.Mode + " -deps " + e.Pkg + ": " + e.Err.Error() + ": " + e.Stderr
}

// goListDeps runs go list -deps for pkg from the module root and returns the package paths, failing the test when
// the listing cannot be produced.
func goListDeps(t *testing.T, root, pkg string) []string {
	t.Helper()
	deps, err := goListDepsErr(root, pkg)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return deps
}

// embeddedFrontendFiles finds every //go:embed directive in non-test .go files under cmd/ and internal/ (skipping
// vendor), resolves each pattern relative to the directory of the file that declares it, and returns every embedded
// file (directories are walked). Patterns may carry the all: prefix and may be quoted.
func embeddedFrontendFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	seen := map[string]bool{}
	add := func(path string) {
		if !seen[path] {
			seen[path] = true
			files = append(files, path)
		}
	}
	for _, top := range []string{"cmd", "internal"} {
		base := filepath.Join(root, top)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			dir := filepath.Dir(path)
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if !strings.HasPrefix(line, "//go:embed") {
					continue
				}
				pattern := strings.TrimSpace(strings.TrimPrefix(line, "//go:embed"))
				pattern = strings.TrimPrefix(pattern, "all:")
				for _, p := range strings.Fields(pattern) {
					p = strings.Trim(p, "\"")
					if p == "" {
						continue
					}
					matches, err := filepath.Glob(filepath.Join(dir, p))
					if err != nil {
						return err
					}
					for _, m := range matches {
						fi, err := os.Stat(m)
						if err != nil {
							return err
						}
						if fi.IsDir() {
							_ = filepath.WalkDir(m, func(fp string, de fs.DirEntry, err error) error {
								if err != nil {
									return err
								}
								if !de.IsDir() {
									add(fp)
								}
								return nil
							})
						} else {
							add(m)
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	return files
}

// productionGoFiles returns every non-test .go file under cmd/ and internal/, skipping vendor.
func productionGoFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	for _, top := range []string{"cmd", "internal"} {
		base := filepath.Join(root, top)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	return files
}

func TestG3BuildCheck_ProdBinariesHaveNoTestOnlyDeps(t *testing.T) {
	requireGo(t)
	root := moduleRoot(t)
	for _, pkg := range []string{"./cmd/skein-node", "./cmd/skein-runner"} {
		deps := goListDeps(t, root, pkg)
		if bad := offendingDeps(deps); len(bad) != 0 {
			t.Errorf("%s depends on test-only packages: %v", pkg, bad)
		}
	}
}

func TestG3BuildCheck_DepsCheckerRejectsTestOnlyPaths(t *testing.T) {
	bad := offendingDeps([]string{
		"skeinworks/shim/internal/node/netsim",
		"skeinworks/shim/internal/node/fold/foldtest",
		"skeinworks/shim/internal/mock",
		"skeinworks/shim/internal/fakestore",
		"skeinworks/shim/internal/testutil",
	})
	if len(bad) != 5 {
		t.Fatalf("checker flagged %d of 5 test-only deps, want 5: %v", len(bad), bad)
	}
	if got := offendingDeps([]string{"skeinworks/shim/internal/node/fold", "skeinworks/shim/internal/store"}); len(got) != 0 {
		t.Fatalf("checker flagged production deps: %v", got)
	}
}

// TestG3BuildCheck_ListModeFollowsVendorTree checks that the dependency listing picks its module mode from the
// tree: -mod=vendor only when vendor/modules.txt is there, -mod=readonly otherwise (a bare vendor/ directory is
// not a vendor tree).
func TestG3BuildCheck_ListModeFollowsVendorTree(t *testing.T) {
	root := t.TempDir()
	if got := listModeFor(root); got != "-mod=readonly" {
		t.Fatalf("listModeFor of a tree with no vendor directory = %q, want -mod=readonly", got)
	}
	if err := os.MkdirAll(filepath.Join(root, "vendor"), 0o755); err != nil {
		t.Fatalf("mkdir vendor: %v", err)
	}
	if got := listModeFor(root); got != "-mod=readonly" {
		t.Fatalf("listModeFor of a vendor directory without modules.txt = %q, want -mod=readonly", got)
	}
	if err := os.WriteFile(filepath.Join(root, "vendor", "modules.txt"), []byte("# synthetic module list\n"), 0o644); err != nil {
		t.Fatalf("write modules.txt: %v", err)
	}
	if got := listModeFor(root); got != "-mod=vendor" {
		t.Fatalf("listModeFor of a tree with vendor/modules.txt = %q, want -mod=vendor", got)
	}
}

// TestG3BuildCheck_ListFailureIsNotAnEmptyList checks the negative side: when go list cannot produce the
// dependency list the check reports an error naming the mode it used, so a real listing failure never reads as
// "no dependencies at all".
func TestG3BuildCheck_ListFailureIsNotAnEmptyList(t *testing.T) {
	requireGo(t)
	root := moduleRoot(t)
	deps, err := goListDepsErr(root, "./cmd/no-such-package-for-this-check")
	if err == nil {
		t.Fatalf("go list of a package that does not exist returned %d deps and no error", len(deps))
	}
	if deps != nil {
		t.Fatalf("a failed listing returned %d deps alongside the error", len(deps))
	}
	if !strings.Contains(err.Error(), listModeFor(root)) {
		t.Fatalf("the listing failure does not name the module mode used: %v", err)
	}
}

func TestG3BuildCheck_EmbeddedFrontendHasNoExternalURLs(t *testing.T) {
	root := moduleRoot(t)
	files := embeddedFrontendFiles(t, root)
	if len(files) == 0 {
		// cmd/skein-node serves the front end from -dist on disk (see cmd/skein-node/guiwire.go); if the module
		// carries no //go:embed directive at all there is no embedded front end to scan.
		t.Skip("no //go:embed directive under cmd/ or internal/: the front end is served from -dist on disk, not embedded")
	}
	var bad []string
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read embedded file: %v", err)
		}
		if strings.HasSuffix(f, ".gz") {
			bad = append(bad, compressedEmbeddedURLs(f, data)...)
			continue
		}
		bad = append(bad, offendingURLs(f, string(data))...)
	}
	if len(bad) != 0 {
		t.Errorf("embedded front end contains non-allowlisted URLs: %v", bad)
	}
}

func TestG3BuildCheck_URLCheckerRejectsExternalURLs(t *testing.T) {
	bad := offendingURLs("synthetic", "see https://example.com/track and http://cdn.vendor.io/x")
	if len(bad) != 2 {
		t.Fatalf("checker flagged %d external URLs, want 2: %v", len(bad), bad)
	}
	clean := offendingURLs("synthetic",
		"spec https://www.w3.org/TR/webauthn-3/#sec-authenticator-attestation "+
			"loopback http://127.0.0.1:8788 "+
			"single-label http://skein-node and http://unix/ and http://node and http://skeind "+
			"host-port http://host:port "+
			"bracketed https://host[:port] and http://loopback-host[:port] "+
			"reserved http://gui.localhost "+
			"doc-range https://192.0.2.5/x")
	if len(clean) != 0 {
		t.Fatalf("checker flagged allowlisted or non-external URLs: %v", clean)
	}
}

func TestG3BuildCheck_ProductionGoFilesHaveNoExternalURLs(t *testing.T) {
	root := moduleRoot(t)
	var bad []string
	for _, f := range productionGoFiles(t, root) {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		rel, err := filepath.Rel(root, f)
		if err != nil {
			rel = f
		}
		bad = append(bad, offendingURLs(rel, string(data))...)
	}
	if len(bad) != 0 {
		t.Errorf("production Go files contain non-allowlisted URLs: %v", bad)
	}
}

// builtinGitRuntimeURL is the one URL the Go runtime puts inside the
// compressed built-in git for Windows.
const builtinGitRuntimeURL = "https://go.dev/doc/godebug#go-1casgstatus"

// compressedEmbeddedURLs unpacks a compressed embedded file and checks what
// is inside it. Only the built-in git may carry the known Go runtime URL;
// any other URL, or a compressed file that cannot be unpacked, fails.
func compressedEmbeddedURLs(name string, data []byte) []string {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return []string{name + ": cannot unpack: " + err.Error()}
	}
	inner, err := io.ReadAll(zr)
	if err != nil {
		return []string{name + ": cannot unpack: " + err.Error()}
	}
	var bad []string
	builtin := strings.HasSuffix(filepath.ToSlash(name), "winsandbox/botgitbin/botgit-windows-amd64.exe.gz")
	for _, u := range urlRe.FindAllString(string(inner), -1) {
		if builtin && (u == builtinGitRuntimeURL || u == builtinGitRuntimeURL+":") {
			continue
		}
		if _, ok := allowedSpecURLs[normalizeURL(u)]; ok {
			continue
		}
		if loopbackHost(u) || placeholderHost(u) {
			continue
		}
		bad = append(bad, name+" (unpacked): "+u)
	}
	return bad
}

func TestG3BuildCheck_CompressedBuiltInGitIsUnpackedAndChecked(t *testing.T) {
	root := moduleRoot(t)
	p := filepath.Join(root, "internal", "node", "winsandbox", "botgitbin", "botgit-windows-amd64.exe.gz")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Skip("no compressed built-in git in this tree")
	}
	if bad := compressedEmbeddedURLs(p, data); len(bad) != 0 {
		t.Errorf("built-in git contains unexpected URLs: %v", bad)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte("runtime https://go.dev/doc/godebug#go-1casgstatus and https://example.com/new"))
	_ = zw.Close()
	if bad := compressedEmbeddedURLs(p, buf.Bytes()); len(bad) != 1 || !strings.Contains(bad[0], "example.com/new") {
		t.Errorf("a new URL inside the compressed file must fail, got %v", bad)
	}
	if bad := compressedEmbeddedURLs(filepath.Join(root, "other.gz"), buf.Bytes()); len(bad) != 2 {
		t.Errorf("the runtime URL is allowed only in the built-in git, got %v", bad)
	}
}
