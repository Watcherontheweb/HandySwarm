package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Run before flag parsing so the helper can accept the same arguments as a
// real model server.
func init() {
	dir := os.Getenv("HS_TEST_STARTUP_KEY_HELPER")
	if dir == "" {
		return
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "expected"))
	expected := "Bearer " + string(data)
	go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != expected {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("{\"data\":[{\"id\":\"test-model\",\"owned_by\":\"llamacpp\"}]}"))
	}))
	fmt.Fprintln(os.Stdout, "READY", listener.Addr().String())
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

func TestDiscoveredProcessStartupKeyFile(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses Linux process command lines and environment")
	}
	for _, mode := range []string{"separate", "equals", "environment", "environment-file"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "server keys")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			const secret = "test-process-file-key"
			for name, content := range map[string]string{"expected": secret, "api.key": "  " + secret + "\r\n"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			p := filepath.Join(dir, "api.key")
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			env := []string{}
			for _, e := range os.Environ() {
				if !strings.HasPrefix(e, "LLAMA_API_KEY=") && !strings.HasPrefix(e, "LLAMA_ARG_API_KEY_FILE=") && !strings.HasPrefix(e, "HS_TEST_STARTUP_KEY_HELPER=") {
					env = append(env, e)
				}
			}
			env = append(env, "HS_TEST_STARTUP_KEY_HELPER="+dir)
			args := []string{}
			wantFile := ""
			switch mode {
			case "separate":
				args = append(args, "--api-key-file", p)
				wantFile = p
			case "equals":
				args = append(args, "--api-key-file=api.key")
				wantFile = "api.key"
			case "environment":
				env = append(env, "LLAMA_API_KEY="+secret)
			case "environment-file":
				env = append(env, "LLAMA_ARG_API_KEY_FILE="+p)
				wantFile = p
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, args...)
			cmd.Args[0] = "llama-server"
			cmd.Dir = dir
			cmd.Env = env
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = stdin.Close()
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}()
			scanner := bufio.NewScanner(stdout)
			if !scanner.Scan() || !strings.HasPrefix(scanner.Text(), "READY ") {
				t.Fatal("test server did not start")
			}
			address := "http://" + strings.TrimPrefix(scanner.Text(), "READY ")
			_, portText, _ := net.SplitHostPort(strings.TrimPrefix(address, "http://"))
			var port int
			fmt.Sscan(portText, &port)

			find := func() *foundModelServer {
				t.Helper()
				listeners, err := listModelListeners(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, l := range listeners {
					if l.Port == port && l.PID == cmd.Process.Pid {
						return probeScanCandidate(ctx, modelScanClient(3*time.Second), scanCandidate{base: address, prefix: "/v1", listener: l})
					}
				}
				t.Fatal("test server was not discovered")
				return nil
			}
			f := find()
			if f == nil || !f.NeedsKey || !f.HasStartupKey || f.StartupKeyFile != wantFile {
				t.Fatalf("unexpected discovery result: %+v", f)
			}
			encoded, _ := json.Marshal(f)
			if strings.Contains(string(encoded), secret) {
				t.Fatal("discovery exposed the key")
			}
			key := startupKeyForAddress(ctx, address)
			if key != secret {
				t.Fatal("startup key was not retrieved")
			}
			models, _, ok := probeOpenAIModels(ctx, address, "/v1", key, 3*time.Second)
			if !ok || len(models) != 1 {
				t.Fatal("retrieved startup key did not list models")
			}
			if mode == "environment" {
				return
			}
			if err := os.Rename(p, p+".moved"); err != nil {
				t.Fatal(err)
			}
			f = find()
			if f == nil || !f.NeedsKey || f.HasStartupKey {
				t.Fatal("missing key file did not fall back to manual entry")
			}
			if startupKeyForAddress(ctx, address) != "" {
				t.Fatal("missing key file still returned a key")
			}
		})
	}
}
