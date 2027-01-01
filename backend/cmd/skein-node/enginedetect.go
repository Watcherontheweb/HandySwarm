package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type detectedEngine struct {
	Engine   string `json:"engine"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	Version  string `json:"version,omitempty"`
	Source   string `json:"source"`
	Running  bool   `json:"running,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
}

type foundRunFile struct {
	Path     string            `json:"path"`
	Kind     string            `json:"kind"`
	Engine   string            `json:"engine,omitempty"`
	Model    string            `json:"model,omitempty"`
	Settings map[string]string `json:"settings"`
}

type engineChoice struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Installed   bool   `json:"installed"`
	Path        string `json:"path,omitempty"`
	Version     string `json:"version,omitempty"`
	CanInstall  bool   `json:"can_install"`
	Recommended bool   `json:"recommended"`
	Note        string `json:"note"`
	Runnable    bool   `json:"runnable"`
}

func engineVersion(path string, args ...string) string {
	if path == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	out, _ := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if text == "" {
		return ""
	}
	line := ""
	for _, candidate := range strings.Split(text, "\n") {
		candidate = stripANSI(strings.TrimSpace(candidate))
		if candidate == "" {
			continue
		}
		if line == "" {
			line = candidate
		}
		lower := strings.ToLower(candidate)
		if strings.Contains(lower, "version") || strings.Contains(lower, "commit") || strings.Contains(candidate, "b1") {
			line = candidate
			break
		}
	}
	if len(line) > 140 {
		line = line[:140]
	}
	return line
}

func stripANSI(s string) string {
	var b strings.Builder
	skip := false
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			skip = true
			continue
		}
		if skip {
			if (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z') {
				skip = false
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return strings.TrimSpace(b.String())
}

func lookEngine(names ...string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			if abs, err := filepath.Abs(p); err == nil && modelExecutable(abs) {
				return abs
			}
		}
	}
	return ""
}

func firstExecutable(paths []string) string {
	for _, p := range paths {
		if modelExecutable(p) {
			return p
		}
	}
	return ""
}

func commonEnginePaths(base string) []string {
	name := engineExeName(base)
	var out []string
	if home, err := os.UserHomeDir(); err == nil {
		out = append(out,
			filepath.Join(home, ".local", "bin", name),
			filepath.Join(home, ".handyswarm", "bin", name),
			filepath.Join(home, "bin", name),
		)
		if base == "ollama" {
			out = append(out, filepath.Join(home, "AppData", "Local", "Programs", "Ollama", name))
		}
		if base == "lms" {
			out = append(out, filepath.Join(home, ".lmstudio", "bin", name))
		}
	}
	if runtime.GOOS == "windows" {
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			out = append(out, filepath.Join(pf, "Ollama", name))
		}
		if la := os.Getenv("LOCALAPPDATA"); la != "" {
			out = append(out, filepath.Join(la, "Programs", "Ollama", name))
		}
	} else {
		out = append(out, "/usr/local/bin/"+name, "/usr/bin/"+name, "/opt/homebrew/bin/"+name)
	}
	return out
}

func findEngineBinary(engine string) string {
	if p := recordedEnginePath(engine); p != "" {
		return p
	}
	switch engine {
	case "llama.cpp":
		if p := findLlamaServer(); p != "" {
			return p
		}
		return firstExecutable(commonEnginePaths("llama-server"))
	case "ollama":
		if p := lookEngine(engineExeName("ollama")); p != "" {
			return p
		}
		return firstExecutable(commonEnginePaths("ollama"))
	case "lmstudio":
		if p := lookEngine(engineExeName("lms")); p != "" {
			return p
		}
		return firstExecutable(commonEnginePaths("lms"))
	case "vllm":
		if runtime.GOOS != "linux" {
			return ""
		}
		return lookEngine("vllm")
	}
	return ""
}

func detectEngines(ctx context.Context, m *modelWiring) ([]detectedEngine, []engineChoice, string) {
	hw := probeLocalHardware()
	found := []detectedEngine{}
	add := func(engine, name, path, source, version string) {
		if path == "" {
			return
		}
		for _, f := range found {
			if f.Path == path && f.Engine == engine {
				return
			}
		}
		found = append(found, detectedEngine{Engine: engine, Name: name, Path: path, Version: version, Source: source})
	}
	llama := findEngineBinary("llama.cpp")
	add("llama.cpp", "llama.cpp (llama-server)", llama, "installed", engineVersion(llama, "--version"))
	if home, err := os.UserHomeDir(); err == nil {
		backends := filepath.Join(home, ".lmstudio", "extensions", "backends")
		if entries, err := os.ReadDir(backends); err == nil {
			for _, e := range entries {
				p := filepath.Join(backends, e.Name(), engineExeName("llama-server"))
				if modelExecutable(p) {
					add("llama.cpp", "llama.cpp (LM Studio backend)", p, "lmstudio-backend", e.Name())
				}
			}
		}
	}
	ollama := findEngineBinary("ollama")
	add("ollama", "Ollama", ollama, "installed", engineVersion(ollama, "--version"))
	lms := findEngineBinary("lmstudio")
	add("lmstudio", "LM Studio", lms, "installed", engineVersion(lms, "version"))
	vllm := findEngineBinary("vllm")
	add("vllm", "vLLM", vllm, "installed", engineVersion(vllm, "--version"))

	for _, e := range imageEngineInstalls() {
		add(e.Engine, e.Name, e.Path, e.Source, e.Version)
	}
	if m != nil {
		for _, s := range m.scanLocalModels(ctx, nil) {
			found = append(found, detectedEngine{
				Engine: s.EngineID, Name: s.Name, Path: s.Process, Source: "running-server",
				Running: true, Endpoint: s.Endpoint,
			})
		}
	}

	nvidia := hw.GPUCount > 0
	llamaNote := "Recommended for GGUF models. HandySwarm starts it in the sandbox on this computer."
	if nvidia {
		llamaNote += " This computer has an NVIDIA GPU (" + hw.GPUClass + "), so the CUDA build is preferred."
	} else {
		llamaNote += " No NVIDIA GPU was detected, so the CPU build is preferred."
	}
	choices := []engineChoice{
		{ID: "llama.cpp", Name: "llama.cpp (llama-server)", Installed: llama != "", Path: llama, CanInstall: llama == "", Recommended: true, Note: llamaNote, Runnable: true},
		{ID: "ollama", Name: "Ollama", Installed: ollama != "", Path: ollama, CanInstall: ollama == "", Note: "Can be installed from the official Ollama release. HandySwarm starts library GGUF models with llama.cpp inside the sandbox.", Runnable: false},
		{ID: "lmstudio", Name: "LM Studio", Installed: lms != "", Path: lms, CanInstall: false, Note: "Shown when LM Studio is already installed. HandySwarm does not download LM Studio.", Runnable: false},
	}
	for _, e := range imageEngineInstalls() {
		exists := false
		for _, c := range choices {
			if c.ID == e.Engine {
				exists = true
			}
		}
		if !exists {
			choices = append(choices, engineChoice{ID: e.Engine, Name: e.Name, Installed: true, Path: e.Path, CanInstall: false, Runnable: false, Note: "Image engine detected. Open this engine yourself to use image models."})
		}
	}
	if runtime.GOOS == "linux" {
		note := "Available on Linux with a supported GPU. HandySwarm does not install vLLM automatically."
		if !nvidia {
			note = "vLLM needs Linux and a supported GPU. No NVIDIA GPU was detected."
		}
		choices = append(choices, engineChoice{ID: "vllm", Name: "vLLM", Installed: vllm != "", Path: vllm, CanInstall: false, Note: note, Runnable: false})
	} else {
		choices = append(choices, engineChoice{ID: "vllm", Name: "vLLM", Note: "vLLM is supported on Linux with a supported GPU, not on this operating system.", Runnable: false})
	}
	for i := range choices {
		switch choices[i].ID {
		case "llama.cpp":
			choices[i].Version = engineVersion(llama, "--version")
		case "ollama":
			choices[i].Version = engineVersion(ollama, "--version")
		case "lmstudio":
			choices[i].Version = engineVersion(lms, "version")
		case "vllm":
			choices[i].Version = engineVersion(vllm, "--version")
		}
	}
	def := "llama.cpp is the default for GGUF models on this computer."
	if nvidia {
		def += " NVIDIA GPU detected: " + hw.GPUClass + "."
	}
	return found, choices, def
}
