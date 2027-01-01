package imagegen

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"time"
)

// SDCppRelease is the official stable-diffusion.cpp prebuilt release used.
const SDCppRelease = "master-1352-400a530"

// Download is one file HandySwarm can fetch for the managed image server.
type Download struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Bytes   int64  `json:"bytes"`
	License string `json:"license"`
	Zip     bool   `json:"zip"`
}

const releaseBase = "https://github.com/leejet/stable-diffusion.cpp/releases/download/" + SDCppRelease + "/"

// EngineDownloads lists the official prebuilt stable-diffusion.cpp servers.
func EngineDownloads() []Download {
	return []Download{
		{ID: "sdcpp-linux-cuda", Name: "stable-diffusion.cpp server for Linux with NVIDIA CUDA", URL: releaseBase + "sd-master-400a530-bin-Linux-Ubuntu-24.04-x86_64-cuda12.zip", SHA256: "371de58a09cde25469771796e8d7fdd49d81d902bd8c722ec7bf110aa2abb4ef", Bytes: 1110108999, License: "MIT", Zip: true},
		{ID: "sdcpp-linux-cpu", Name: "stable-diffusion.cpp server for Linux (CPU)", URL: releaseBase + "sd-master-400a530-bin-Linux-Ubuntu-24.04-x86_64.zip", SHA256: "d4ea6a1a1e3d98ae55efb136ea62c1e86406547896766fc14dd75cc75e9393dd", Bytes: 35499266, License: "MIT", Zip: true},
		{ID: "sdcpp-windows-cuda", Name: "stable-diffusion.cpp server for Windows with NVIDIA CUDA", URL: releaseBase + "sd-master-400a530-bin-win-cuda12-x64.zip", SHA256: "5418d1f04722f90dcbe6355371769899b677ada42e02af088ad62c6f86093b54", License: "MIT", Zip: true},
		{ID: "sdcpp-windows-cpu", Name: "stable-diffusion.cpp server for Windows (CPU)", URL: releaseBase + "sd-master-400a530-bin-win-cpu-x64.zip", SHA256: "3e33a8c40f7527dcf2a9e0942f44df200529badc1ba7e747c3bc023dcd7e4be0", License: "MIT", Zip: true},
	}
}

// CatalogModel is a recommended image model.
type CatalogModel struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Use         string    `json:"use"` // fast | best
	QualityTier int       `json:"quality_tier"`
	Format      string    `json:"format"`
	VRAM        string    `json:"vram"`
	License     string    `json:"license"`
	Source      string    `json:"source"`
	Steps       string    `json:"steps"`
	Notes       string    `json:"notes"`
	Download    *Download `json:"download,omitempty"`
}

// Catalog lists recommended image models and their licenses.
func Catalog() []CatalogModel {
	sd15 := Download{ID: "sd15-q4_0", Name: "Stable Diffusion 1.5 (Q4_0 GGUF)", URL: "https://huggingface.co/second-state/stable-diffusion-v1-5-GGUF/resolve/main/stable-diffusion-v1-5-pruned-emaonly-Q4_0.gguf", SHA256: "b8944e9fe0b69b36ae1b5bb0185b3a7b8ef14347fe0fa9af6c64c4829022261f", Bytes: 1566768416, License: "CreativeML OpenRAIL-M"}
	return []CatalogModel{
		{ID: "sd-turbo", Name: "SD-Turbo", Use: "fast", QualityTier: 1, Format: "GGUF", VRAM: "about 4 GB", License: "Stability AI Non-Commercial Research Community License", Source: "stabilityai/sd-turbo", Steps: "1 to 4", Notes: "Very fast, lower detail. Non-commercial license."},
		{ID: "sdxl-turbo", Name: "SDXL-Turbo", Use: "fast", QualityTier: 2, Format: "GGUF", VRAM: "about 8 GB", License: "Stability AI Non-Commercial Research Community License", Source: "stabilityai/sdxl-turbo", Steps: "1 to 4", Notes: "Fast and sharper than SD-Turbo. Non-commercial license."},
		{ID: "sd15-q4_0", Name: "Stable Diffusion 1.5 (Q4_0)", Use: "fast", QualityTier: 1, Format: "GGUF Q4_0, 1.6 GB", VRAM: "about 4 GB", License: "CreativeML OpenRAIL-M", Source: "second-state/stable-diffusion-v1-5-GGUF", Steps: "15 to 25", Notes: "Small and widely supported; runs on CPU too, slowly.", Download: &sd15},
		{ID: "sdxl-base", Name: "SDXL base 1.0", Use: "best", QualityTier: 3, Format: "GGUF Q8_0 or FP16", VRAM: "about 8 to 12 GB", License: "CreativeML Open RAIL++-M", Source: "stabilityai/stable-diffusion-xl-base-1.0", Steps: "25 to 40", Notes: "High quality at 1024x1024."},
		{ID: "flux1-schnell", Name: "FLUX.1-schnell", Use: "best", QualityTier: 3, Format: "GGUF Q4_K or Q8_0, plus text encoders and VAE", VRAM: "about 8 GB (Q4) to 16 GB (Q8)", License: "Apache-2.0", Source: "black-forest-labs/FLUX.1-schnell", Steps: "4", Notes: "Best quality with a permissive license."},
	}
}

// Managed runs the stable-diffusion.cpp server that HandySwarm starts itself.
type Managed struct {
	mu      sync.Mutex
	dir     string
	cmd     *exec.Cmd
	done    chan struct{}
	port    int
	model   string
	logPath string
	lastErr string
}

// NewManaged uses dir as the image folder (engine/, models/).
func NewManaged(dir string) *Managed { return &Managed{dir: dir, port: 8368} }

func (g *Managed) enginePath() string {
	name := "sd-server"
	if runtime.GOOS == "windows" {
		name = "sd-server.exe"
	}
	var found string
	_ = filepath.WalkDir(filepath.Join(g.dir, "engine"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == name && found == "" {
			found = p
		}
		return nil
	})
	return found
}

func (g *Managed) models() []string {
	var out []string
	entries, _ := os.ReadDir(filepath.Join(g.dir, "models"))
	for _, e := range entries {
		n := strings.ToLower(e.Name())
		if !e.IsDir() && (strings.HasSuffix(n, ".gguf") || strings.HasSuffix(n, ".safetensors") || strings.HasSuffix(n, ".ckpt")) {
			out = append(out, e.Name())
		}
	}
	return out
}

// Status describes the managed server.
func (g *Managed) Status() map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	running := g.cmd != nil && g.done != nil && !closed(g.done)
	return map[string]any{
		"engine_installed": g.enginePath() != "",
		"models":           g.models(),
		"running":          running,
		"port":             g.port,
		"model":            g.model,
		"last_error":       g.lastErr,
		"folder":           g.dir,
		"release":          SDCppRelease,
	}
}

func closed(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// DefaultEngineDownload chooses the official build for the computer running HandySwarm.
func DefaultEngineDownload() (string, error) {
	if runtime.GOARCH != "amd64" || (runtime.GOOS != "linux" && runtime.GOOS != "windows") {
		return "", errors.New("HandySwarm can download stable-diffusion.cpp for 64-bit Windows and Linux only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nvidia-smi", "-L")
	hideWindow(cmd)
	variant := "cpu"
	if out, err := cmd.Output(); err == nil && strings.Contains(string(out), "GPU ") {
		variant = "cuda"
	}
	return "sdcpp-" + runtime.GOOS + "-" + variant, nil
}

// Fetch downloads one catalog file into the image folder and checks its hash.
func (g *Managed) Fetch(ctx context.Context, id string) error {
	if id == "auto" || id == "auto-cpu" {
		if id == "auto-cpu" {
			if runtime.GOARCH != "amd64" || (runtime.GOOS != "linux" && runtime.GOOS != "windows") {
				return errors.New("HandySwarm can download stable-diffusion.cpp for 64-bit Windows and Linux only")
			}
			id = "sdcpp-" + runtime.GOOS + "-cpu"
		} else {
			var err error
			id, err = DefaultEngineDownload()
			if err != nil {
				return err
			}
		}
	}
	var d *Download
	for _, e := range EngineDownloads() {
		if e.ID == id {
			ee := e
			d = &ee
		}
	}
	for _, c := range Catalog() {
		if c.Download != nil && c.Download.ID == id {
			d = c.Download
		}
	}
	if d == nil {
		return errors.New("Unknown download")
	}
	sub := "models"
	if d.Zip {
		sub = "downloads"
	}
	dir := filepath.Join(g.dir, sub)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	dst := filepath.Join(dir, filepath.Base(d.URL))
	if err := downloadFile(ctx, d.URL, dst, d.SHA256); err != nil {
		return err
	}
	if d.Zip {
		g.mu.Lock()
		running := g.cmd != nil && g.done != nil && !closed(g.done)
		g.mu.Unlock()
		if running {
			return errors.New("Stop the image server before downloading another one")
		}
		if err := unzip(dst, filepath.Join(g.dir, "engine")); err != nil {
			return err
		}
		if d.ID == "sdcpp-windows-cuda" {
			rt := filepath.Join(dir, "cudart-sd-bin-win-cu12-x64.zip")
			if err := downloadFile(ctx, releaseBase+"cudart-sd-bin-win-cu12-x64.zip", rt, "fe20366827d357c00797eebb58244dddab7fd9a348d70090c3871004c320f38d"); err != nil {
				return err
			}
			if err := unzip(rt, filepath.Dir(g.enginePath())); err != nil {
				return err
			}
		}
		return os.WriteFile(filepath.Join(g.dir, "engine-build"), []byte(d.ID), 0o600)
	}
	return nil
}

func downloadFile(ctx context.Context, url, dst, sum string) error {
	if sum != "" {
		if ok, _ := fileHasSum(dst, sum); ok {
			return nil
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}
	tmp := dst + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), resp.Body)
	cerr := f.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if sum != "" && hex.EncodeToString(h.Sum(nil)) != sum {
		_ = os.Remove(tmp)
		return errors.New("the downloaded file did not match its checksum")
	}
	return os.Rename(tmp, dst)
}

func fileHasSum(p, sum string) (bool, error) {
	f, err := os.Open(p)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return hex.EncodeToString(h.Sum(nil)) == sum, nil
}

func unzip(src, dst string) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, f := range zr.File {
		name := filepath.Clean(f.Name)
		if strings.HasPrefix(name, "..") || filepath.IsAbs(name) {
			continue
		}
		p := filepath.Join(dst, name)
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(p, 0o700)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		if f.Mode()&os.ModeSymlink != 0 {
			target, err := io.ReadAll(io.LimitReader(rc, 4096))
			rc.Close()
			if err != nil {
				return err
			}
			link := string(target)
			if link == "" || link == "." || link == ".." || strings.ContainsAny(link, "/:") || filepath.Base(link) != link {
				return fmt.Errorf("the downloaded archive contains an unsafe link: %s", f.Name)
			}
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return err
			}
			if runtime.GOOS == "windows" {
				return errors.New("the Windows download unexpectedly contains a symbolic link")
			}
			if err := os.Symlink(link, p); err != nil {
				return err
			}
			continue
		}
		mode := os.FileMode(0o600)
		if f.Mode()&0o111 != 0 {
			mode = 0o700
		}
		out, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		rc.Close()
		out.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// Start launches sd-server on 127.0.0.1 with the chosen model. device is
// "cpu" or "" (let sd-server pick the GPU).
func (g *Managed) Start(model, device string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cmd != nil && g.done != nil && !closed(g.done) {
		return nil
	}
	exe := g.enginePath()
	if exe == "" {
		return errors.New("The stable-diffusion.cpp server is not downloaded yet")
	}
	if model == "" {
		ms := g.models()
		if len(ms) == 0 {
			return errors.New("No image model is downloaded yet")
		}
		model = ms[0]
	}
	if model != filepath.Base(model) {
		return errors.New("Bad model name")
	}
	mp := filepath.Join(g.dir, "models", model)
	if _, err := os.Stat(mp); err != nil {
		return errors.New("That image model is not in the models folder")
	}
	args := []string{"-m", mp, "--listen-ip", "127.0.0.1", "--listen-port", fmt.Sprint(g.port)}
	installed, _ := os.ReadFile(filepath.Join(g.dir, "engine-build"))
	if device == "cpu" || strings.HasSuffix(strings.TrimSpace(string(installed)), "-cpu") {
		args = append(args, "--backend", "cpu")
	}
	_ = os.MkdirAll(filepath.Join(g.dir, "logs"), 0o700)
	g.logPath = filepath.Join(g.dir, "logs", "sd-server.log")
	lf, err := os.OpenFile(g.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, args...)
	cmd.Dir = filepath.Dir(exe)
	cmd.Stdout, cmd.Stderr = lf, lf
	hideWindow(cmd)
	if err := cmd.Start(); err != nil {
		lf.Close()
		return err
	}
	g.cmd, g.model = cmd, model
	g.done = make(chan struct{})
	done := g.done
	go func() {
		_ = cmd.Wait()
		lf.Close()
		close(done)
	}()
	return nil
}

// Stop ends the managed server if it is running.
func (g *Managed) Stop() {
	g.mu.Lock()
	cmd, done := g.cmd, g.done
	g.mu.Unlock()
	if cmd == nil || done == nil || closed(done) {
		return
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		_ = cmd.Process.Kill()
	}
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
}

// Port is the managed server port.
func (g *Managed) Port() int { return g.port }
