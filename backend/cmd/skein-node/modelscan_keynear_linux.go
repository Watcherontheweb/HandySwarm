//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strconv"
)

// serverProcessDirs returns the server executable's folder and its working directory when readable.
var serverProcessDirs = serverProcessDirsImpl

func serverProcessDirsImpl(l listeningModelPort) []string {
	if l.PID <= 0 {
		return nil
	}
	var dirs []string
	if exe, err := os.Readlink("/proc/" + strconv.Itoa(l.PID) + "/exe"); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	if cwd, err := os.Readlink("/proc/" + strconv.Itoa(l.PID) + "/cwd"); err == nil {
		dirs = append(dirs, cwd)
	}
	return dirs
}
