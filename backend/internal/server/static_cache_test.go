package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStatic_CacheHeadersAndHealth(t *testing.T) {
	dist := t.TempDir()
	if err := os.WriteFile(filepath.Join(dist, "index.html"), []byte("<!doctype html><div id=\"root\"></div><script src=\"/assets/app.0123456789ab.js\"></script>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dist, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "assets", "app.0123456789ab.js"), []byte("console.log(1)"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "assets", "app.abcdef012345.css"), []byte("body{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "assets", "app.js"), []byte("console.log(0)"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(o *Options) { o.DistDir = dist })

	for _, p := range []string{"/", "/index.html", "/channels/g-home/c-family", "/settings/g-home/overview"} {
		r := e.do("GET", p, nil, reqOpt{})
		if r.status != 200 && r.status != 301 && r.status != 302 {
			t.Errorf("%s: status %d", p, r.status)
		}
		if cc := r.header.Get("Cache-Control"); cc != "no-cache" {
			t.Errorf("%s: Cache-Control = %q, want no-cache", p, cc)
		}
	}
	for _, p := range []string{"/assets/app.0123456789ab.js", "/assets/app.abcdef012345.css"} {
		r := e.do("GET", p, nil, reqOpt{})
		if r.status != 200 {
			t.Errorf("%s: status %d", p, r.status)
		}
		if cc := r.header.Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
			t.Errorf("%s: Cache-Control = %q, want immutable hashed cache", p, cc)
		}
	}
	old := e.do("GET", "/assets/app.js", nil, reqOpt{})
	if old.status != 200 {
		t.Errorf("old app.js status %d", old.status)
	}
	if cc := old.header.Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("unhashed app.js Cache-Control = %q, want no-cache", cc)
	}

	h := e.do("GET", "/health", nil, reqOpt{})
	if h.status != 200 {
		t.Fatalf("/health status %d", h.status)
	}
	if ct := h.header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("/health Content-Type = %q", ct)
	}
	body := string(h.body)
	if strings.Contains(body, "<html") || strings.Contains(body, "id=\"root\"") {
		t.Errorf("/health returned the app page: %s", body)
	}
	if !strings.Contains(body, `"ok":true`) && !strings.Contains(body, `"ok": true`) {
		t.Errorf("/health body = %s", body)
	}
}

func TestStatic_RevalidationDoesNotKeepOlderHTML(t *testing.T) {
	dist := t.TempDir()
	if err := os.WriteFile(filepath.Join(dist, "index.html"), []byte("<!doctype html><script src=\"/assets/app.0123456789ab.js\"></script>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dist, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "assets", "app.js"), []byte("console.log(0)"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "assets", "app.0123456789ab.js"), []byte("console.log(1)"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(o *Options) { o.DistDir = dist })

	// A browser that cached the previous page revalidates with a future
	// If-Modified-Since when the upgraded file has an older timestamp.
	future := "Tue, 01 Jan 2030 00:00:00 GMT"
	for _, p := range []string{"/", "/training", "/assets/app.js"} {
		r := e.do("GET", p, nil, reqOpt{headers: map[string]string{"If-Modified-Since": future}})
		if r.status != 200 {
			t.Errorf("%s revalidation status %d, want 200 with the current file", p, r.status)
		}
		if len(r.body) == 0 {
			t.Errorf("%s revalidation returned an empty body", p)
		}
		if p != "/assets/app.js" && !strings.Contains(string(r.body), "app.0123456789ab.js") {
			t.Errorf("%s revalidation body did not contain the current page: %s", p, r.body)
		}
	}
}
