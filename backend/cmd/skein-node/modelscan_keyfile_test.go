package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestCommandLineAPIKeyFiles(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"windows separate", splitScanCommand(`C:\AI\llama-server.exe --api-key-file C:\AI-Sandbox\bench\kit2\api.key --port 8080`), `C:\AI-Sandbox\bench\kit2\api.key`},
		{"windows equals", splitScanCommand(`C:\AI\llama-server.exe --api-key-file=C:\AI-Sandbox\bench\kit2\api.key --port 8080`), `C:\AI-Sandbox\bench\kit2\api.key`},
		{"windows quoted", splitScanCommand(`"C:\Program Files\llama-server.exe" --api-key-file "C:\AI Sandbox\api.key" --port 8080`), `C:\AI Sandbox\api.key`},
		{"windows equals quoted", splitScanCommand(`llama-server.exe --api-key-file="C:\AI Sandbox\api.key" --port 8080`), `C:\AI Sandbox\api.key`},
		{"windows single quoted", splitScanCommand(`llama-server.exe --api-key-file 'D:\AI Sandbox\api.key'`), `D:\AI Sandbox\api.key`},
		{"windows whole argument quoted", []string{"llama-server.exe", `"--api-key-file=D:\AI Sandbox\api.key"`}, `D:\AI Sandbox\api.key`},
		{"windows retained quotes", []string{"llama-server.exe", "--api-key-file", `"C:\AI Sandbox\api.key"`}, `C:\AI Sandbox\api.key`},
		{"windows retained equals quotes", []string{"llama-server.exe", `--api-key-file="C:\AI Sandbox\api.key"`}, `C:\AI Sandbox\api.key`},
		{"windows forward slashes", []string{"llama-server.exe", "--api-key-file=C:/AI Sandbox/api.key"}, "C:/AI Sandbox/api.key"},
		{"linux separate", splitScanCommand("/usr/bin/llama-server --api-key-file /opt/example/api.key --port 8080"), "/opt/example/api.key"},
		{"linux equals", splitScanCommand("/usr/bin/llama-server --api-key-file=/opt/example/api=key"), "/opt/example/api=key"},
		{"linux quoted", splitScanCommand(`llama-server --api-key-file='/opt/example/my keys/api.key'`), "/opt/example/my keys/api.key"},
		{"linux double quoted", splitScanCommand(`llama-server --api-key-file "/opt/example/my keys/api.key"`), "/opt/example/my keys/api.key"},
		{"apostrophe in path", []string{"llama-server", "--api-key-file", "/opt/example/sam's key"}, "/opt/example/sam's key"},
		{"relative", []string{"llama-server", "--api-key-file", "keys/api.key"}, "keys/api.key"},
		{"missing value", []string{"llama-server", "--api-key-file"}, ""},
		{"empty equals", []string{"llama-server", "--api-key-file="}, ""},
		{"empty quotes", []string{"llama-server", "--api-key-file", `""`}, ""},
		{"next flag", []string{"llama-server", "--api-key-file", "--port", "8080"}, ""},
		{"direct key", []string{"llama-server", "--api-key", "test-direct-key"}, ""},
		{"similar flag", []string{"llama-server", "--api-key-files", "/tmp/api.key"}, ""},
		{"prompt value", []string{"llama-server", "--prompt", "--api-key-file=/tmp/api.key"}, ""},
		{"after separator", []string{"llama-server", "--", "--api-key-file", "/tmp/api.key"}, ""},
		{"no arguments", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := commandLineAPIKeyFiles(listeningModelPort{Args: tc.args})
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("got %q, want no file", got)
				}
				return
			}
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStartupKeyFromFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "key folder")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "api.key")
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	utf16data := func(order binary.ByteOrder, bom []byte) []byte {
		out := append([]byte(nil), bom...)
		for _, u := range utf16.Encode([]rune("test-file-key\r\n")) {
			var b [2]byte
			order.PutUint16(b[:], u)
			out = append(out, b[0], b[1])
		}
		return out
	}
	for _, tc := range []struct {
		name string
		data []byte
		want string
	}{
		{"plain", []byte("test-file-key"), "test-file-key"},
		{"whitespace", []byte(" \t\r\ntest-file-key \r\n"), "test-file-key"},
		{"utf8 bom", []byte("\uFEFFtest-file-key\n"), "test-file-key"},
		{"utf16 little endian", utf16data(binary.LittleEndian, []byte{0xff, 0xfe}), "test-file-key"},
		{"utf16 big endian", utf16data(binary.BigEndian, []byte{0xfe, 0xff}), "test-file-key"},
		{"comments and multiple keys", []byte("# comment\n\n test-file-key \nother-test-key\n"), "test-file-key"},
		{"empty", nil, ""},
		{"only whitespace", []byte(" \r\n\t"), ""},
		{"only comments", []byte("# comment\n"), ""},
		{"binary", []byte{'a', 0, 'b'}, ""},
		{"invalid utf8", []byte{0xff, 0x01}, ""},
		{"too large", []byte(strings.Repeat("a", maxStartupKeyFileSize+1)), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(tc.data)
			for _, args := range [][]string{
				{"llama-server", "--api-key-file", p},
				{"llama-server", "--api-key-file=" + p},
				{"llama-server", "--api-key-file", `"` + p + `"`},
			} {
				got := startupKeyFromListener(listeningModelPort{Args: args})
				if got.key != tc.want || got.file != p {
					t.Fatalf("unexpected key or file (key matches: %v, file: %q)", got.key == tc.want, got.file)
				}
			}
		})
	}

	for _, missing := range []string{filepath.Join(dir, "missing.key"), dir} {
		got := startupKeyFromListener(listeningModelPort{Args: []string{"llama-server", "--api-key-file", missing}})
		if got.key != "" || got.file != missing {
			t.Fatal("missing or unreadable file should not provide a key")
		}
	}

	write([]byte("test-file-key\n"))
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if err := os.Chmod(p, 0000); err != nil {
			t.Fatal(err)
		}
		got := startupKeyFromListener(listeningModelPort{Args: []string{"llama-server", "--api-key-file", p}})
		if err := os.Chmod(p, 0600); err != nil {
			t.Fatal(err)
		}
		if got.key != "" {
			t.Fatal("file without read permission provided a key")
		}
	}

	direct := startupKeyFromListener(listeningModelPort{Args: []string{"llama-server", "--api-key", "direct-one,direct-two", "--api-key-file", p}})
	if direct.key != "direct-one" || direct.file != "" {
		t.Fatal("existing direct command-line key behavior changed")
	}
	direct = startupKeyFromListener(listeningModelPort{Args: []string{"llama-server", "--api-key=direct-three"}})
	if direct.key != "direct-three" {
		t.Fatal("existing equals-form command-line key behavior changed")
	}

	env := startupKeyFromEnvironment(listeningModelPort{}, []string{"OTHER=value", "LLAMA_API_KEY= env-one,env-two "})
	if env.key != "env-one" || env.file != "" {
		t.Fatal("environment key was not read")
	}
	env = startupKeyFromEnvironment(listeningModelPort{}, []string{"LLAMA_ARG_API_KEY_FILE=" + p})
	if env.key != "test-file-key" || env.file != p {
		t.Fatal("environment key file was not read")
	}
	if runtime.GOOS == "linux" {
		l := listeningModelPort{PID: os.Getpid(), Args: []string{"llama-server", "--api-key-file", p}}
		if got := startupKeyFromListener(l); got.key != "test-file-key" {
			t.Fatal("absolute path with a process id was not read")
		}
		cwd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if rel, err := filepath.Rel(cwd, p); err == nil {
			l.Args = []string{"llama-server", "--api-key-file=" + rel}
			if got := startupKeyFromListener(l); got.key != "test-file-key" {
				t.Fatal("relative path was not resolved from the server's directory")
			}
		}
	}
}

func TestProbeStartupKeyFileDoesNotExposeKey(t *testing.T) {
	const secret = "test-private-file-key"
	p := filepath.Join(t.TempDir(), "api.key")
	if err := os.WriteFile(p, []byte(secret+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				t.Error("initial scan sent a key without a user action")
			}
			w.WriteHeader(status)
		}))
		for _, file := range []string{p, p + ".missing"} {
			f := probeScanCandidate(context.Background(), modelScanClient(3*time.Second), scanCandidate{
				base: s.URL, prefix: "/v1",
				listener: listeningModelPort{Process: "llama-server", Args: []string{"llama-server", "--api-key-file=" + file}},
			})
			if f == nil || !f.NeedsKey {
				s.Close()
				t.Fatal("protected server was not detected")
			}
			if f.HasStartupKey != (file == p) || f.StartupKeyFile != file {
				s.Close()
				t.Fatal("scan reported incorrect key file availability")
			}
			data, err := json.Marshal(f)
			if err != nil || strings.Contains(string(data), secret) {
				s.Close()
				t.Fatal("scan response could not be encoded or exposed the key")
			}
		}
		s.Close()
	}
}
