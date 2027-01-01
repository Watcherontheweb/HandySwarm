package main

import (
	"os"
	"path/filepath"

	"skeinworks/desktop/internal/lifecycle"
)

// resolveBundledPaths makes relative node paths in desktop.json work when the
// app is launched from Finder, where the working directory is "/".
//
// dist is looked up beside the executable and in ../Resources (the macOS app
// bundle layout). state and socket are placed under the user config folder so
// they stay writable when the app lives in /Applications.
func resolveBundledPaths(n *lifecycle.NodeConfig) {
	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	if n.Dist != "" && !filepath.IsAbs(n.Dist) {
		if _, err := os.Stat(filepath.Join(n.Dist, "index.html")); err != nil && exeDir != "" {
			for _, cand := range []string{
				filepath.Join(exeDir, n.Dist),
				filepath.Join(exeDir, "..", "Resources", "dist"),
			} {
				if _, err := os.Stat(filepath.Join(cand, "index.html")); err == nil {
					n.Dist = filepath.Clean(cand)
					break
				}
			}
		}
	}
	base := ""
	if dir, err := os.UserConfigDir(); err == nil {
		base = dir
	}
	if base == "" {
		return
	}
	if n.State != "" && !filepath.IsAbs(n.State) {
		n.State = filepath.Join(base, n.State)
	}
	if n.Socket != "" && !filepath.IsAbs(n.Socket) {
		n.Socket = filepath.Join(base, n.Socket)
	}
}
