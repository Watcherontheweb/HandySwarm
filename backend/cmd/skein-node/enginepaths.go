package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// engineInstallRoot is where HandySwarm keeps engines it installed itself.
// It is per user, so no administrator permission is needed.
func engineInstallRoot() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".handyswarm", "engines")
}

func engineExeName(base string) string {
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}
	return base
}

// recordedEnginePath reads the engine path HandySwarm recorded after an
// install or after the user pointed at an engine file.
func recordedEnginePath(engine string) string {
	root := engineInstallRoot()
	if root == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(root, engine+".path"))
	if err != nil {
		return ""
	}
	p := strings.TrimSpace(string(raw))
	if modelExecutable(p) {
		return p
	}
	return ""
}

func recordEnginePath(engine, p string) error {
	root := engineInstallRoot()
	if root == "" {
		return os.ErrNotExist
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, engine+".path"), []byte(p+"\n"), 0o644)
}
