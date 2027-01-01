package community

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStrippedHTTPSPoster_StripsHeadersAndSendsBatch(t *testing.T) {
	var gotHeaders http.Header
	var gotBody []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	settings, err := SetLevel(Default(), LevelRoundedNumbers, true)
	if err != nil {
		t.Fatalf("SetLevel: %v", err)
	}
	rows := make([]ResultRow, MinContributionBatch)
	for i := range rows {
		rows[i] = ResultRow{Category: "coding", Speed: 42, MemoryBytes: 4 << 30, Score: 0.9, TimestampMs: 1700000000000}
	}
	batch, err := BuildContribution(settings, rows, "s1", "c1", rand.Reader)
	if err != nil {
		t.Fatalf("BuildContribution: %v", err)
	}

	poster := NewStrippedHTTPSPoster(srv.Client())
	if err := SendDirect(context.Background(), batch, srv.URL+"/collect", poster); err != nil {
		t.Fatalf("SendDirect: %v", err)
	}
	if ua := gotHeaders.Get("User-Agent"); ua != "" {
		t.Fatalf("expected stripped User-Agent, got %q", ua)
	}
	for _, forbidden := range []string{"Cookie", "X-Forwarded-For", "X-Real-IP", "Forwarded", "Referer", "Accept-Language", "Authorization", "X-Skein-Session", "X-Skein-Node-Id"} {
		if v := gotHeaders.Get(forbidden); v != "" {
			t.Fatalf("expected %s to be absent, got %q", forbidden, v)
		}
	}
	if ct := gotHeaders.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	var decoded map[string]any
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(decoded) == 0 {
		t.Fatalf("expected non-empty JSON payload")
	}
}

func TestStrippedHTTPSPoster_RefusesPlainHTTPNonOnion(t *testing.T) {
	poster := NewStrippedHTTPSPoster(nil)
	err := SendDirect(context.Background(), Batch{}, "http://198.51.100.10/collect", poster)
	if !errors.Is(err, ErrBadEndpoint) {
		t.Fatalf("expected ErrBadEndpoint, got %v", err)
	}
}

func TestStrippedHTTPSPoster_RefusesNon2xx(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	poster := NewStrippedHTTPSPoster(srv.Client())
	err := SendDirect(context.Background(), Batch{}, srv.URL+"/collect", poster)
	if !errors.Is(err, ErrDirectStatus) {
		t.Fatalf("expected ErrDirectStatus, got %v", err)
	}
}
