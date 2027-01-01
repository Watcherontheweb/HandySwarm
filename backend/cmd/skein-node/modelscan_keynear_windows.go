//go:build windows

package main

import "golang.org/x/sys/windows"

// serverProcessDirs returns folders that may hold a key file beside the server:
// the folder of the server executable. The working directory of another user's
// process is not readable without extra rights, so it is not guessed.
var serverProcessDirs = serverProcessDirsImpl

func serverProcessDirsImpl(l listeningModelPort) []string {
	if l.PID <= 4 {
		return nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(l.PID))
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil || n == 0 {
		return nil
	}
	p := windows.UTF16ToString(buf[:n])
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '\\' || p[i] == '/' {
			return []string{p[:i]}
		}
	}
	return nil
}
