package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

type engineInstallState struct {
	mu       sync.Mutex
	Engine   string `json:"engine"`
	Status   string `json:"status"`
	Message  string `json:"message"`
	Received int64  `json:"received_bytes"`
	Total    int64  `json:"total_bytes"`
	Path     string `json:"path,omitempty"`
	Variant  string `json:"variant,omitempty"`
	Reused   bool   `json:"reused"`
	cancel   context.CancelFunc
}

var engineInstalls = &engineInstallState{Status: "idle"}

func (s *engineInstallState) snapshot() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{
		"engine": s.Engine, "status": s.Status, "message": s.Message,
		"received_bytes": s.Received, "total_bytes": s.Total,
		"path": s.Path, "variant": s.Variant, "reused": s.Reused,
	}
}

type ghAsset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
}

type ghRelease struct {
	Tag    string    `json:"tag_name"`
	Assets []ghAsset `json:"assets"`
}

func githubJSON(ctx context.Context, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "HandySwarm")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("GitHub returned HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
}

func pickLlamaAsset(assets []ghAsset, want string) (ghAsset, bool) {
	for _, a := range assets {
		if a.Name == want {
			return a, true
		}
	}
	return ghAsset{}, false
}

func llamaAssetName(tagName, variant string) string {
	if runtime.GOOS == "windows" {
		switch variant {
		case "cuda":
			return "llama-" + tagName + "-bin-win-cuda-12.4-x64.zip"
		case "vulkan":
			return "llama-" + tagName + "-bin-win-vulkan-x64.zip"
		default:
			return "llama-" + tagName + "-bin-win-cpu-x64.zip"
		}
	}
	switch variant {
	case "cuda":
		return "llama-" + tagName + "-bin-ubuntu-cuda-12.8-x64.tar.gz"
	case "vulkan":
		return "llama-" + tagName + "-bin-ubuntu-vulkan-x64.tar.gz"
	default:
		return "llama-" + tagName + "-bin-ubuntu-x64.tar.gz"
	}
}

func recommendedLlamaVariant() string {
	hw := probeLocalHardware()
	if hw.GPUCount > 0 {
		return "cuda"
	}
	return "cpu"
}

func latestLlamaRelease(ctx context.Context) (ghRelease, error) {
	var rels []ghRelease
	if err := githubJSON(ctx, "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=12", &rels); err != nil {
		return ghRelease{}, err
	}
	for _, rel := range rels {
		if !strings.HasPrefix(rel.Tag, "b") {
			continue
		}
		if _, ok := pickLlamaAsset(rel.Assets, llamaAssetName(rel.Tag, "cpu")); ok {
			return rel, nil
		}
	}
	return ghRelease{}, errors.New("No official llama.cpp build was found in the recent releases.")
}

func digestHex(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	return strings.TrimPrefix(d, "sha256:")
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func downloadWithResume(ctx context.Context, url, dest, wantSum string, st *engineInstallState) error {
	if wantSum != "" {
		if sum, err := fileSHA256(dest); err == nil && sum == wantSum {
			st.mu.Lock()
			st.Reused = true
			st.Message = "Already on this computer"
			st.mu.Unlock()
			return nil
		}
	}
	part := dest + ".part"
	var offset int64
	if info, err := os.Stat(part); err == nil {
		offset = info.Size()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "HandySwarm")
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if offset > 0 && resp.StatusCode == http.StatusOK {
		offset = 0
	} else if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return fmt.Errorf("The download server returned HTTP %d", resp.StatusCode)
	}
	flag := os.O_CREATE | os.O_WRONLY
	if offset == 0 {
		flag |= os.O_TRUNC
	} else {
		flag |= os.O_APPEND
	}
	f, err := os.OpenFile(part, flag, 0o644)
	if err != nil {
		return err
	}
	total := resp.ContentLength
	if total > 0 {
		total += offset
	}
	st.mu.Lock()
	st.Total = total
	st.Received = offset
	st.mu.Unlock()
	buf := make([]byte, 256*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				f.Close()
				return werr
			}
			st.mu.Lock()
			st.Received += int64(n)
			st.mu.Unlock()
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			f.Close()
			return rerr
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	if wantSum != "" {
		sum, err := fileSHA256(part)
		if err != nil {
			return err
		}
		if sum != wantSum {
			_ = os.Remove(part)
			return errors.New("The downloaded engine did not match the published checksum. It was deleted.")
		}
	}
	return os.Rename(part, dest)
}

func extractArchive(archive, dest string) error {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	if strings.HasSuffix(archive, ".zip") {
		zr, err := zip.OpenReader(archive)
		if err != nil {
			return err
		}
		defer zr.Close()
		for _, zf := range zr.File {
			if err := extractOne(dest, zf.Name, zf.FileInfo().IsDir(), zf.Mode(), func() (io.ReadCloser, error) { return zf.Open() }); err != nil {
				return err
			}
		}
		return nil
	}
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(archive, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	} else if strings.HasSuffix(archive, ".zst") {
		return errors.New("zstd")
	}
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			target := filepath.Join(dest, filepath.Clean(hdr.Name))
			if !strings.HasPrefix(target, filepath.Clean(dest)+string(os.PathSeparator)) {
				continue
			}
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			_ = os.Remove(target)
			_ = os.Symlink(hdr.Linkname, target)
			continue
		}
		if err := extractOne(dest, hdr.Name, hdr.FileInfo().IsDir(), hdr.FileInfo().Mode(), func() (io.ReadCloser, error) {
			return io.NopCloser(tr), nil
		}); err != nil {
			return err
		}
	}
}

func extractOne(dest, name string, dir bool, mode os.FileMode, open func() (io.ReadCloser, error)) error {
	clean := filepath.Clean(name)
	if strings.HasPrefix(clean, "..") {
		return nil
	}
	target := filepath.Join(dest, clean)
	if !strings.HasPrefix(target, filepath.Clean(dest)+string(os.PathSeparator)) && target != filepath.Clean(dest) {
		return nil
	}
	if dir {
		return os.MkdirAll(target, 0o755)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	rc, err := open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode|0o644)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, rc)
	cerr := out.Close()
	if err != nil {
		return err
	}
	return cerr
}

func findNamedFile(root, name string) string {
	var hit string
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || hit != "" {
			return nil
		}
		if info.Name() == name {
			hit = p
		}
		return nil
	})
	return hit
}

func engineCacheDir() string {
	root := engineInstallRoot()
	if root == "" {
		return ""
	}
	return filepath.Join(root, "cache")
}

func startEngineInstall(engine string) error {
	engineInstalls.mu.Lock()
	if engineInstalls.Status == "downloading" || engineInstalls.Status == "installing" {
		engineInstalls.mu.Unlock()
		return errString("An engine install is already running.")
	}
	ctx, cancel := context.WithCancel(context.Background())
	engineInstalls.cancel = cancel
	engineInstalls.Engine = engine
	engineInstalls.Status = "downloading"
	engineInstalls.Message = "Checking this computer and the official release…"
	engineInstalls.Received = 0
	engineInstalls.Total = 0
	engineInstalls.Path = ""
	engineInstalls.Reused = false
	engineInstalls.mu.Unlock()
	go runEngineInstall(ctx, engine)
	return nil
}

func runEngineInstall(ctx context.Context, engine string) {
	err := installEngine(ctx, engine)
	engineInstalls.mu.Lock()
	defer engineInstalls.mu.Unlock()
	if err != nil {
		engineInstalls.Status = "failed"
		engineInstalls.Message = err.Error()
		return
	}
	engineInstalls.Status = "installed"
	if engineInstalls.Reused {
		engineInstalls.Message = "Already on this computer"
	} else if engineInstalls.Message == "" || strings.HasPrefix(engineInstalls.Message, "Checking") || strings.HasPrefix(engineInstalls.Message, "Downloading") {
		engineInstalls.Message = "Engine installed."
	}
}

func installEngine(ctx context.Context, engine string) error {
	switch engine {
	case "llama.cpp":
		return installLlama(ctx)
	case "ollama":
		return installOllama(ctx)
	default:
		return errString("HandySwarm can install llama.cpp and Ollama from official releases. LM Studio and vLLM are not installed automatically.")
	}
}

func installLlama(ctx context.Context) error {
	if p := findLlamaServer(); p != "" {
		engineInstalls.mu.Lock()
		engineInstalls.Reused = true
		engineInstalls.Path = p
		engineInstalls.Message = "Already on this computer"
		engineInstalls.mu.Unlock()
		return nil
	}
	rel, err := latestLlamaRelease(ctx)
	if err != nil {
		return err
	}
	variant := recommendedLlamaVariant()
	asset, ok := pickLlamaAsset(rel.Assets, llamaAssetName(rel.Tag, variant))
	if !ok && variant != "cpu" {
		variant = "cpu"
		asset, ok = pickLlamaAsset(rel.Assets, llamaAssetName(rel.Tag, variant))
	}
	if !ok {
		return errors.New("The official llama.cpp release does not include a build for this computer.")
	}
	engineInstalls.mu.Lock()
	engineInstalls.Variant = variant + " " + rel.Tag
	engineInstalls.Message = "Downloading " + asset.Name
	engineInstalls.mu.Unlock()
	cache := engineCacheDir()
	if cache == "" {
		return errors.New("Could not find the user folder for the engine cache.")
	}
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return err
	}
	sum := digestHex(asset.Digest)
	dest := filepath.Join(cache, sum+"-"+asset.Name)
	if sum == "" {
		dest = filepath.Join(cache, asset.Name)
	}
	if err := downloadWithResume(ctx, asset.URL, dest, sum, engineInstalls); err != nil {
		return err
	}
	engineInstalls.mu.Lock()
	engineInstalls.Status = "installing"
	engineInstalls.mu.Unlock()
	outDir := filepath.Join(engineInstallRoot(), "llama.cpp", rel.Tag+"-"+variant)
	if err := extractArchive(dest, outDir); err != nil {
		return err
	}
	bin := findNamedFile(outDir, engineExeName("llama-server"))
	if bin == "" {
		return errors.New("The official archive did not contain llama-server.")
	}
	_ = os.Chmod(bin, 0o755)
	if variant == "cuda" {
		if err := installCudaRuntime(ctx, rel, bin); err != nil {
			return err
		}
	}
	if err := recordEnginePath("llama.cpp", bin); err != nil {
		return err
	}
	engineInstalls.mu.Lock()
	engineInstalls.Path = bin
	engineInstalls.mu.Unlock()
	return nil
}

func installOllama(ctx context.Context) error {
	if p := findEngineBinary("ollama"); p != "" {
		engineInstalls.mu.Lock()
		engineInstalls.Reused = true
		engineInstalls.Path = p
		engineInstalls.Message = "Already on this computer"
		engineInstalls.mu.Unlock()
		return nil
	}
	var rel ghRelease
	if err := githubJSON(ctx, "https://api.github.com/repos/ollama/ollama/releases/latest", &rel); err != nil {
		return err
	}
	name := "ollama-linux-amd64.tar.zst"
	if runtime.GOOS == "windows" {
		name = "ollama-windows-amd64.zip"
	}
	asset, ok := pickLlamaAsset(rel.Assets, name)
	if !ok {
		return errors.New("The official Ollama release does not include a portable build for this computer.")
	}
	cache := engineCacheDir()
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return err
	}
	sum := digestHex(asset.Digest)
	dest := filepath.Join(cache, sum+"-"+asset.Name)
	engineInstalls.mu.Lock()
	engineInstalls.Variant = rel.Tag
	engineInstalls.Message = "Downloading " + asset.Name
	engineInstalls.mu.Unlock()
	if err := downloadWithResume(ctx, asset.URL, dest, sum, engineInstalls); err != nil {
		return err
	}
	outDir := filepath.Join(engineInstallRoot(), "ollama", rel.Tag)
	if strings.HasSuffix(dest, ".zst") {
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			return err
		}
		cmd := exec.CommandContext(ctx, "tar", "--zstd", "-xf", dest, "-C", outDir)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("Could not unpack the Ollama archive: %s", strings.TrimSpace(string(out)))
		}
	} else if err := extractArchive(dest, outDir); err != nil {
		return err
	}
	bin := findNamedFile(outDir, engineExeName("ollama"))
	if bin == "" {
		return errors.New("The official Ollama archive did not contain the ollama program.")
	}
	_ = os.Chmod(bin, 0o755)
	if err := recordEnginePath("ollama", bin); err != nil {
		return err
	}
	engineInstalls.mu.Lock()
	engineInstalls.Path = bin
	engineInstalls.mu.Unlock()
	return nil
}

func cudaRuntimeName(tag string) string {
	if runtime.GOOS == "windows" {
		return "cudart-llama-bin-win-cuda-12.4-x64.zip"
	}
	return "cudart-llama-" + tag + "-bin-ubuntu-cuda-12.8-x64.tar.gz"
}

func installCudaRuntime(ctx context.Context, rel ghRelease, bin string) error {
	name := cudaRuntimeName(rel.Tag)
	asset, ok := pickLlamaAsset(rel.Assets, name)
	if !ok {
		return errors.New("The official llama.cpp release does not include the CUDA runtime for this build.")
	}
	cache := engineCacheDir()
	sum := digestHex(asset.Digest)
	dest := filepath.Join(cache, sum+"-"+asset.Name)
	if sum == "" {
		dest = filepath.Join(cache, asset.Name)
	}
	engineInstalls.mu.Lock()
	engineInstalls.Status = "downloading"
	engineInstalls.Message = "Downloading " + asset.Name
	engineInstalls.mu.Unlock()
	if err := downloadWithResume(ctx, asset.URL, dest, sum, engineInstalls); err != nil {
		return err
	}
	engineInstalls.mu.Lock()
	engineInstalls.Status = "installing"
	engineInstalls.mu.Unlock()
	runtimeDir := filepath.Join(filepath.Dir(bin), "cudart")
	if err := extractArchive(dest, runtimeDir); err != nil {
		return err
	}
	return copyRuntimeLibs(runtimeDir, filepath.Dir(bin))
}

func copyRuntimeLibs(from, to string) error {
	return filepath.Walk(from, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		name := strings.ToLower(info.Name())
		if !strings.Contains(name, "cudart") && !strings.Contains(name, "cublas") {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(filepath.Join(to, info.Name()), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, in)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
}
