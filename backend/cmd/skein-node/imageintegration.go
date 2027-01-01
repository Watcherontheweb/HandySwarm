package main

import (
	"path/filepath"
	"strings"
	"sync"
)

var imageScannedEngines = struct {
	sync.Mutex
	items map[string]detectedEngine
}{items: map[string]detectedEngine{}}

func recordImageEngineFromScan(dir string) {
	n := strings.ToLower(filepath.Base(dir))
	if n != "comfyui" && !strings.Contains(n, "comfy") && !strings.Contains(n, "stable-diffusion") &&
		!strings.Contains(n, "webui") && !strings.Contains(n, "forge") && !strings.Contains(n, "fooocus") {
		return
	}
	if e, ok := identifyImageEngine(dir); ok {
		imageScannedEngines.Lock()
		if len(imageScannedEngines.items) < 100 {
			imageScannedEngines.items[findKey(dir)] = e
		}
		imageScannedEngines.Unlock()
	}
}

func imageExplicitFolder(p string) bool {
	return folderStrongImage(strings.ReplaceAll(p, "\\", "/"))
}

func ownedImageClass(j *modelDownload, p string) imageModelClass {
	if j.LocalOriginalPath != "" {
		if resolved, err := filepath.EvalSymlinks(j.LocalOriginalPath); err == nil {
			actual := p
			if r, e := filepath.EvalSymlinks(p); e == nil {
				actual = r
			}
			if sameFindPath(resolved, actual) {
				return classifyImageModel(j.LocalOriginalPath)
			}
		}
	}
	c := classifyImageModel(p)
	if c.Image {
		return c
	}
	ext := strings.ToLower(filepath.Ext(p))
	if ext == "" && j.File != "" {
		ext = strings.ToLower(filepath.Ext(j.File))
	}
	if ext == ".safetensors" || ext == ".gguf" || ext == ".ckpt" || ext == ".pth" {
		name := j.File
		if name == "" {
			name = j.Name + ext
		}
		return classifyByPath(strings.ReplaceAll(j.ModelID+"/"+name, "\\", "/"))
	}
	return imageModelClass{}
}
