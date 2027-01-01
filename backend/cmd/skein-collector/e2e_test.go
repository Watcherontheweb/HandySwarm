package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"skeinworks/shim/internal/collector"
	"skeinworks/shim/internal/node/community"
)

func buildCommunityBatch(t *testing.T, score float64, memGiB int64, day time.Time) community.Batch {
	t.Helper()
	settings := community.Settings{Level: community.LevelSuiteScores}
	rows := make([]community.ResultRow, community.MinContributionBatch)
	for i := range rows {
		rows[i] = community.ResultRow{
			Category:    "coding",
			Subtype:     "patch",
			Speed:       42.5,
			MemoryBytes: memGiB << 30,
			Score:       score,
			TimestampMs: day.UnixMilli(),
		}
	}
	b, err := community.BuildContribution(settings, rows, "suite-2", "cats-1", rand.Reader)
	if err != nil {
		t.Fatalf("BuildContribution: %v", err)
	}
	if b.WireRows() < collector.MinRows {
		t.Fatalf("expected at least %d wire rows, got %d", collector.MinRows, b.WireRows())
	}
	return b
}

func TestE2E_CollectorDirectHTTPSOfflineSignAndServe(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	stateDir := t.TempDir()
	store, err := collector.OpenStore(stateDir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	safeLogWriter := &lockedWriter{mu: &logMu, buf: &logBuf}
	srv := collector.NewServer(store, pub, log.New(safeLogWriter, "", 0))

	// Wrap handler strictly to assert inbound requests from StrippedHTTPSPoster
	// carry zero identifying headers.
	var headerViolations []string
	var headerMu sync.Mutex
	checkHeaders := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/collect/batch" && r.Header.Get("X-Test-Skip-Header-Check") == "" {
			headerMu.Lock()
			if ua := r.Header.Get("User-Agent"); ua != "" {
				headerViolations = append(headerViolations, "User-Agent="+ua)
			}
			for _, bad := range []string{
				"Cookie", "X-Forwarded-For", "X-Real-IP", "Forwarded",
				"Via", "Referer", "Origin", "Accept-Language",
				"Authorization", "X-Skein-Session", "X-Skein-Node-Id",
			} {
				if v := r.Header.Get(bad); v != "" {
					headerViolations = append(headerViolations, bad+"="+v)
				}
			}
			headerMu.Unlock()
		}
		srv.Handler().ServeHTTP(w, r)
	})

	ts := httptest.NewTLSServer(checkHeaders)
	defer ts.Close()

	poster := community.NewStrippedHTTPSPoster(ts.Client())
	ctx := context.Background()
	day := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	// 1. Submit 6 batches via community.SendDirect (5 normal around 0.85, 1 outlier at 0.05).
	scores := []float64{0.85, 0.85, 0.85, 0.85, 0.85, 0.05}
	for i, sc := range scores {
		batch := buildCommunityBatch(t, sc, 24, day)
		if err := community.SendDirect(ctx, batch, ts.URL+"/v1/collect/batch", poster); err != nil {
			t.Fatalf("SendDirect batch %d: %v", i, err)
		}
	}

	headerMu.Lock()
	if len(headerViolations) > 0 {
		t.Fatalf("StrippedHTTPSPoster sent identifying headers: %v", headerViolations)
	}
	headerMu.Unlock()

	// 2. Feeds must fail closed (503) before signed bundles are loaded.
	for _, path := range []string{"/v1/feed/recommendations", "/v1/feed/standards"} {
		resp, err := ts.Client().Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("GET %s before load: status=%d, want 503", path, resp.StatusCode)
		}
	}

	// 3. Export unsigned feed + standards via CLI with a widening option that MUST be dropped.
	exportDir := t.TempDir()
	candPath := filepath.Join(t.TempDir(), "options.json")
	candidates := []community.OptItem{
		{ID: "safe-tweak-1", Kind: community.OptKindTweak, Label: "Prefer 4-bit KV cache on 24 GiB"},
		{ID: "widens-perm", Kind: community.OptKindTweak, Label: "Enable shell", Widens: community.WidensPermission},
		{ID: "widens-cloud", Kind: community.OptKindModel, Label: "Fallback to cloud", Widens: community.WidensCloud},
		{ID: "unknown-kind", Kind: "bogus", Label: "Unknown"},
	}
	candRaw, _ := json.Marshal(candidates)
	if err := os.WriteFile(candPath, candRaw, 0o600); err != nil {
		t.Fatalf("write candidates: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"export-unsigned",
		"-state", stateDir,
		"-out", exportDir,
		"-suite-version", "suite-2",
		"-category-list-version", "cats-1",
		"-day", "2026-12-18",
		"-options", candPath,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("export-unsigned failed (%d): %s", code, stderr.String())
	}

	feedBytes, err := os.ReadFile(filepath.Join(exportDir, "feed.unsigned.json"))
	if err != nil {
		t.Fatalf("read feed.unsigned.json: %v", err)
	}
	stdBytes, err := os.ReadFile(filepath.Join(exportDir, "standards.unsigned.json"))
	if err != nil {
		t.Fatalf("read standards.unsigned.json: %v", err)
	}

	// Verify exported feed dropped all 3 disallowed options and outlier trimming kept median=0.85.
	var exportedFeed collector.DailyFeed
	if err := json.Unmarshal(feedBytes, &exportedFeed); err != nil {
		t.Fatalf("unmarshal feed: %v", err)
	}
	if len(exportedFeed.Issue.Items) != 1 {
		t.Fatalf("expected 1 aggregated issue item, got %d", len(exportedFeed.Issue.Items))
	}
	if exportedFeed.Issue.Items[0].Median != 0.85 {
		t.Fatalf("expected MAD-trimmed median 0.85, got %v", exportedFeed.Issue.Items[0].Median)
	}
	for _, it := range exportedFeed.OptFile.Items {
		if it.ID == "widens-perm" || it.ID == "widens-cloud" || it.ID == "unknown-kind" {
			t.Fatalf("disallowed option %q leaked into exported OptFile", it.ID)
		}
	}

	// 4. Sign offline with test Ed25519 keypair and verify via CLI verify-signed.
	pubPath := filepath.Join(exportDir, "feed.pub")
	if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatalf("write pub key: %v", err)
	}
	feedSig := ed25519.Sign(priv, feedBytes)
	stdSig := ed25519.Sign(priv, stdBytes)
	feedSigPath := filepath.Join(exportDir, "feed.signed.json.sig")
	stdSigPath := filepath.Join(exportDir, "standards.signed.json.sig")
	if err := os.WriteFile(feedSigPath, []byte(hex.EncodeToString(feedSig)+"\n"), 0o600); err != nil {
		t.Fatalf("write feed sig: %v", err)
	}
	if err := os.WriteFile(stdSigPath, []byte(hex.EncodeToString(stdSig)+"\n"), 0o600); err != nil {
		t.Fatalf("write std sig: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-signed", "-pub-key", pubPath, "-in", filepath.Join(exportDir, "feed.unsigned.json"), "-sig", feedSigPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("verify-signed feed failed (%d): %s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-signed", "-pub-key", pubPath, "-in", filepath.Join(exportDir, "standards.unsigned.json"), "-sig", stdSigPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("verify-signed standards failed (%d): %s", code, stderr.String())
	}

	// Negative CLI check: tampered signature must fail verification.
	badSigPath := filepath.Join(exportDir, "bad.sig")
	badSig := append([]byte(nil), feedSig...)
	badSig[0] ^= 0x01
	_ = os.WriteFile(badSigPath, []byte(hex.EncodeToString(badSig)+"\n"), 0o600)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-signed", "-pub-key", pubPath, "-in", filepath.Join(exportDir, "feed.unsigned.json"), "-sig", badSigPath}, &stdout, &stderr); code == 0 {
		t.Fatal("verify-signed accepted a tampered signature")
	}

	// 5. Load signed feed & standards into the running collector server.
	if err := srv.LoadSignedFeed(feedBytes, badSig); err == nil {
		t.Fatal("server accepted tampered feed signature")
	}
	if err := srv.LoadSignedFeed(feedBytes, feedSig); err != nil {
		t.Fatalf("server LoadSignedFeed: %v", err)
	}
	if err := srv.LoadSignedStandards(stdBytes, stdSig); err != nil {
		t.Fatalf("server LoadSignedStandards: %v", err)
	}

	// 6. Fetch signed feed & standards over HTTPS and verify signatures on exact wire bytes.
	fetchAndVerify := func(path string) []byte {
		resp, err := ts.Client().Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status=%d, want 200", path, resp.StatusCode)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		sigHex := resp.Header.Get("X-Skein-Signature")
		sigRaw, err := collector.DecodeSignature([]byte(sigHex))
		if err != nil {
			t.Fatalf("%s bad X-Skein-Signature: %v", path, err)
		}
		if err := collector.VerifyEd25519(pub, body, sigRaw); err != nil {
			t.Fatalf("%s Ed25519 verify failed: %v", path, err)
		}
		if gotSHA := resp.Header.Get("X-Skein-SHA256"); gotSHA != collector.SHA256Hex(body) {
			t.Fatalf("%s X-Skein-SHA256 mismatch: got %q", path, gotSHA)
		}
		return body
	}

	gotFeedRaw := fetchAndVerify("/v1/feed/recommendations")
	gotStdRaw := fetchAndVerify("/v1/feed/standards")

	var fetchedStd collector.SuiteManifest
	if err := json.Unmarshal(gotStdRaw, &fetchedStd); err != nil {
		t.Fatalf("unmarshal standards: %v", err)
	}
	if fetchedStd.SuiteVersion != "suite-2" || !fetchedStd.HonestyBattery.HardGate || len(fetchedStd.HonestyBattery.TestSuites) < 4 {
		t.Fatalf("unexpected standards manifest: %+v", fetchedStd)
	}
	var fetchedFeed collector.DailyFeed
	if err := json.Unmarshal(gotFeedRaw, &fetchedFeed); err != nil {
		t.Fatalf("unmarshal fetched feed: %v", err)
	}
	if len(fetchedFeed.OptFile.Items) < 2 {
		t.Fatalf("expected safe tweak + aggregate insight in OptFile, got %d", len(fetchedFeed.OptFile.Items))
	}

	// 7. Negative HTTP intake checks: oversized (>256 KiB), malformed JSON, forbidden field, duplicate.
	sendRaw := func(payload []byte) int {
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/collect/batch", bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test-Skip-Header-Check", "1")
		req.Header.Set("X-Forwarded-For", "203.0.113.99")
		req.Header.Set("X-Real-IP", "198.51.100.42")
		req.Header.Set("User-Agent", "ProbeBot/1.0")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	oversized := bytes.Repeat([]byte("a"), collector.MaxBatchBytes+128)
	if st := sendRaw(oversized); st != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized batch status=%d, want 413", st)
	}
	if st := sendRaw([]byte("{not json")); st != http.StatusBadRequest {
		t.Fatalf("malformed JSON status=%d, want 400", st)
	}
	if st := sendRaw([]byte(`{"batch_id":"bad-1","submitted_day":"2026-12-18","category_list_version":"cats-1","ip":"192.0.2.1","rows":[]}`)); st != http.StatusBadRequest {
		t.Fatalf("forbidden field status=%d, want 400", st)
	}

	// 8. Health endpoint check.
	hResp, err := ts.Client().Get(ts.URL + "/v1/health")
	if err != nil {
		t.Fatalf("GET /v1/health: %v", err)
	}
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("health status=%d, want 200", hResp.StatusCode)
	}

	// 9. Strict zero-IP-logging check across the entire captured log buffer.
	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	for _, forbidden := range []string{"127.0.0.1", "203.0.113.99", "198.51.100.42", "192.0.2.1", "ProbeBot", "X-Forwarded-For"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("collector logs leaked client identifier %q:\n%s", forbidden, logs)
		}
	}
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (lw *lockedWriter) Write(p []byte) (int, error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.buf.Write(p)
}
