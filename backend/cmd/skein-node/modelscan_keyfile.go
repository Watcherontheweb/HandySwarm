package main

import (
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const maxStartupKeyFileSize = 64 << 10

type serverStartupKey struct {
	key  string
	file string
}

func unquoteKeyFileArg(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		first, last := s[0], s[len(s)-1]
		if (first == '"' || first == '\'') && first == last {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// commandLineAPIKeyFiles returns only paths, preserving Windows separators.
func commandLineAPIKeyFiles(l listeningModelPort) []string {
	var files []string
	for i := 1; i < len(l.Args); i++ {
		a := unquoteKeyFileArg(l.Args[i])
		var p string
		switch {
		case a == "--":
			return files
		case a == "--api-key-file":
			if i+1 < len(l.Args) {
				i++
				p = unquoteKeyFileArg(l.Args[i])
			}
		case strings.HasPrefix(a, "--api-key-file="):
			p = unquoteKeyFileArg(strings.TrimPrefix(a, "--api-key-file="))
		case a == "--api-key" || a == "--apikey" || a == "--api_key" || a == "--prompt" || a == "-p":
			i++
		}
		if p != "" && !strings.HasPrefix(p, "--") {
			files = append(files, p)
		}
	}
	return files
}

func resolveStartupKeyFile(l listeningModelPort, p string) string {
	if runtime.GOOS == "linux" && l.PID > 0 && !strings.HasPrefix(p, "/") {
		// Relative paths belong to the server's working directory, not ours.
		return "/proc/" + strconv.Itoa(l.PID) + "/cwd/" + p
	}
	return p
}

func readStartupKeyFile(p string) string {
	if p == "" {
		return ""
	}
	info, err := os.Stat(p)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxStartupKeyFileSize {
		return ""
	}
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(f, maxStartupKeyFileSize+1))
	if err != nil || len(data) > maxStartupKeyFileSize {
		return ""
	}
	return parseStartupKeyFile(data)
}

func validStartupKey(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// parseStartupKeyFile follows llama-server's format: one key per line, with
// lines beginning with # treated as comments.
func parseStartupKeyFile(data []byte) string {
	s := ""
	if len(data) >= 2 && ((data[0] == 0xff && data[1] == 0xfe) || (data[0] == 0xfe && data[1] == 0xff)) {
		if len(data)%2 != 0 {
			return ""
		}
		var order binary.ByteOrder = binary.LittleEndian
		if data[0] == 0xfe {
			order = binary.BigEndian
		}
		units := make([]uint16, 0, (len(data)-2)/2)
		for i := 2; i < len(data); i += 2 {
			units = append(units, order.Uint16(data[i:i+2]))
		}
		s = string(utf16.Decode(units))
	} else {
		s = strings.TrimPrefix(string(data), "\uFEFF")
	}
	s = strings.TrimSpace(s)
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !validStartupKey(line) {
			return ""
		}
		return line
	}
	return ""
}

// linuxStartupEnvironment reads only the discovered llama-server's environment.
func linuxStartupEnvironment(l listeningModelPort) []string {
	if runtime.GOOS != "linux" || l.PID <= 0 || listenerEngine(l) != "llama-server" {
		return nil
	}
	f, err := os.Open("/proc/" + strconv.Itoa(l.PID) + "/environ")
	if err != nil {
		return nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil
	}
	return strings.Split(string(data), "\x00")
}

// nearbyKeyFileNames are common names for a key file kept next to a model server.
var nearbyKeyFileNames = []string{"api-key.txt", "api_key.txt", "apikey.txt", "api-key", "api_key", ".api-key", "server-key.txt"}

// startupKeyNearServer looks for a key file beside the server executable or in its
// working directory. Used when the command line cannot be read, for example when
// the server runs as another Windows account. Key values are never logged.
func startupKeyNearServer(l listeningModelPort) serverStartupKey {
	for _, dir := range serverProcessDirs(l) {
		for _, name := range nearbyKeyFileNames {
			p := filepath.Join(dir, name)
			if key := readStartupKeyFile(p); key != "" {
				return serverStartupKey{key: key, file: p}
			}
		}
	}
	return serverStartupKey{}
}

func startupKeyFromListener(l listeningModelPort) serverStartupKey {
	if key := commandLineAPIKey(l); key != "" {
		return serverStartupKey{key: key}
	}
	files := commandLineAPIKeyFiles(l)
	for _, p := range files {
		if key := readStartupKeyFile(resolveStartupKeyFile(l, p)); key != "" {
			return serverStartupKey{key: key, file: p}
		}
	}
	if len(files) > 0 {
		// An explicit but unreadable file falls back to manual entry.
		return serverStartupKey{file: files[0]}
	}
	if k := startupKeyFromEnvironment(l, linuxStartupEnvironment(l)); k.key != "" || k.file != "" {
		return k
	}
	return startupKeyNearServer(l)
}

func startupKeyFromEnvironment(l listeningModelPort, env []string) serverStartupKey {
	file := ""
	for _, entry := range env {
		if value, ok := strings.CutPrefix(entry, "LLAMA_API_KEY="); ok {
			key := strings.TrimSpace(strings.SplitN(value, ",", 2)[0])
			if validStartupKey(key) {
				return serverStartupKey{key: key}
			}
		}
		if value, ok := strings.CutPrefix(entry, "LLAMA_ARG_API_KEY_FILE="); ok {
			file = value
		}
	}
	if file != "" {
		return serverStartupKey{key: readStartupKeyFile(resolveStartupKeyFile(l, file)), file: file}
	}
	return serverStartupKey{}
}

func (f *foundModelServer) setStartupKey(l listeningModelPort) {
	k := startupKeyFromListener(l)
	f.HasStartupKey = k.key != ""
	f.StartupKeyFile = k.file
}
