package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSkeinEgress_RejectsNonLoopback(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"--listen", "198.51.100.10:3128"}, &out, &errBuf, nil)
	if code != 2 {
		t.Fatalf("non-loopback listen exit = %d, want 2 (stderr=%q)", code, errBuf.String())
	}
}

func TestSkeinEgress_MalformedPolicyRefuses(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(p, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"--policy", p, "--listen", "127.0.0.1:0"}, &out, &errBuf, nil)
	if code != 2 {
		t.Fatalf("malformed policy exit = %d, want 2", code)
	}
}

func TestSkeinEgress_StartsLoopbackAndDeniesByDefault(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "policy.json")
	raw, _ := json.Marshal(policyFile{
		AdminKeys: map[string]string{"admin-1": base64.RawURLEncoding.EncodeToString(pub)},
	})
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	addrCh := make(chan string, 1)
	done := make(chan int, 1)
	var out, errBuf bytes.Buffer
	go func() {
		done <- run(ctx, []string{"--policy", p, "--listen", "127.0.0.1:0"}, &out, &errBuf, func(addr string) {
			addrCh <- addr
		})
	}()
	addr := <-addrCh
	resp, err := http.Get("http://" + addr + "/fetch?url=https://example.com&task=t1")
	if err != nil {
		cancel()
		t.Fatalf("GET proxy: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		cancel()
		t.Fatalf("default-deny status = %d, want 403", resp.StatusCode)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("shutdown exit = %d, stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "skein-egress: listening on 127.0.0.1:") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}
}
