//go:build !windows && !linux

package main

var serverProcessDirs = serverProcessDirsImpl

func serverProcessDirsImpl(l listeningModelPort) []string { return nil }
