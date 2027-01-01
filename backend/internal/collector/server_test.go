package collector

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/community"
)

func makeTestBatch(id, day, hw, category, subtype string, values []float64) Batch {
	rows := make([]Row, 0, len(values))
	for _, v := range values {
		rows = append(rows, Row{
			SuiteVersion:  "suite-1",
			Category:      category,
			Subtype:       subtype,
			HardwareClass: hw,
			Day:           day,
			Value:         v,
		})
	}
	return Batch{
		BatchID:             id,
		SubmittedDay:        day,
		CategoryListVersion: "cats-1",
		Rows:                rows,
	}
}

func TestCompactStore_FixedReservoirAndHardCapEviction(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStoreWithOptions(dir, StoreOptions{
		MaxBuckets:     3,
		MaxSeenBatches: 4,
	})
	if err != nil {
		t.Fatalf("OpenStoreWithOptions: %v", err)
	}

	// Fold 20 batches x 10 rows = 200 samples into bucket 1 (exceeds MaxReservoirSamples=64).
	for i := 0; i < 20; i++ {
		vals := make([]float64, 10)
		for j := range vals {
			vals[j] = 0.80 + 0.01*float64(j%3)
		}
		b := makeTestBatch(fmt.Sprintf("b-heavy-%d", i), "2026-12-10", "mem-24g", "coding", "patch", vals)
		if _, err := store.Ingest(b); err != nil {
			t.Fatalf("Ingest heavy %d: %v", i, err)
		}
	}

	// Add 3 more distinct buckets on newer days to trigger stale-bucket eviction (cap=3).
	for idx, day := range []string{"2026-12-11", "2026-12-12", "2026-12-13"} {
		b := makeTestBatch(fmt.Sprintf("b-cap-%d", idx), day, fmt.Sprintf("mem-%dg", 8*(idx+1)), "chat", "qa", []float64{0.7, 0.72, 0.71, 0.73, 0.74})
		if _, err := store.Ingest(b); err != nil {
			t.Fatalf("Ingest cap %d: %v", idx, err)
		}
	}

	if got := store.BucketCount(); got != 3 {
		t.Fatalf("BucketCount=%d, want hard cap 3", got)
	}
	// The oldest bucket (2026-12-10) should have been evicted.
	if _, ok := store.buckets[bucketKey("suite-1", "coding", "patch", "mem-24g")+"|||||0||"]; ok {
		t.Fatal("expected stalest bucket (2026-12-10) to be evicted")
	}

	// Dedup ring buffer should be capped at 4.
	if len(store.seenOrder) != 4 {
		t.Fatalf("seenOrder len=%d, want 4", len(store.seenOrder))
	}

	// Verify gzipped state file mode 0600 and clean reload across restart.
	statePath := filepath.Join(dir, stateFileName)
	fi, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat state file: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file perm=%o, want 0600", fi.Mode().Perm())
	}

	reloaded, err := OpenStoreWithOptions(dir, StoreOptions{MaxBuckets: 3, MaxSeenBatches: 4})
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	if reloaded.BucketCount() != 3 {
		t.Fatalf("reloaded BucketCount=%d, want 3", reloaded.BucketCount())
	}
	if reloaded.BatchCount() != 23 {
		t.Fatalf("reloaded BatchCount=%d, want 23", reloaded.BatchCount())
	}
}

func TestCompactStore_MeasureFootprintAndReservoirCap(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	// Populate 200 distinct buckets, each with 80 samples (exceeding MaxReservoirSamples=64)
	// so every bucket reaches its steady-state maximum fixed size.
	const numBuckets = 100
	for bIdx := 0; bIdx < numBuckets; bIdx++ {
		hw := fmt.Sprintf("mem-%dg", 8+(bIdx%16)*4)
		cat := fmt.Sprintf("cat-%d", bIdx%10)
		sub := fmt.Sprintf("sub-%d", bIdx/10)
		for rep := 0; rep < 4; rep++ {
			vals := make([]float64, 40)
			for j := range vals {
				vals[j] = 0.50 + 0.05*float64((bIdx+rep+j)%10)
			}
			batch := makeTestBatch(fmt.Sprintf("fp-%d-%d", bIdx, rep), "2026-12-18", hw, cat, sub, vals)
			if _, err := store.Ingest(batch); err != nil {
				t.Fatalf("Ingest: %v", err)
			}
		}
	}

	for k, rec := range store.buckets {
		if len(rec.Sample) != MaxReservoirSamples {
			t.Fatalf("bucket %s sample len=%d, want %d", k, len(rec.Sample), MaxReservoirSamples)
		}
		if rec.Count != 160 {
			t.Fatalf("bucket %s count=%d, want 160", k, rec.Count)
		}
		if math.IsNaN(rec.Variance()) || rec.Variance() < 0 {
			t.Fatalf("bucket %s invalid variance %v", k, rec.Variance())
		}
	}

	st := store.Stats()
	bytesPerBucket := float64(st.DiskBytes) / float64(st.Buckets)
	t.Logf("steady-state footprint: buckets=%d total_samples=%d disk_bytes=%d bytes_per_bucket=%.1f projected_10k_buckets_MB=%.2f",
		st.Buckets, st.TotalSamples, st.DiskBytes, bytesPerBucket, (bytesPerBucket*10000)/(1024*1024))

	// Legacy-row buckets with a full 128-sample reservoir stay bounded.
	if bytesPerBucket > 2048 {
		t.Fatalf("per-bucket disk footprint %.1f bytes exceeds 512-byte compact budget", bytesPerBucket)
	}
}

func TestServer_FailClosedAndZeroIPLogging(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	var logBuf bytes.Buffer
	srv := NewServer(store, pub, log.New(&logBuf, "", 0))
	h := srv.Handler()

	// Before loading signed feeds, both feed endpoints must fail closed with 503.
	for _, ep := range []string{"/v1/feed/recommendations", "/v1/feed/standards"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		req.RemoteAddr = "192.0.2.55:44321"
		req.Header.Set("X-Forwarded-For", "198.51.100.77")
		req.Header.Set("User-Agent", "LeakyAgent/9.9")
		req.Header.Set("Cookie", "sid=supersecret")
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET %s before load: got %d, want 503", ep, rec.Code)
		}
	}

	// Load a valid signed standards manifest and verify tampered signature is rejected.
	manifest := DefaultSuiteManifest("suite-2", "cats-1", "2026-12-18")
	rawStd, err := CanonicalJSON(manifest)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	sig := ed25519.Sign(priv, rawStd)
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0xff
	if err := srv.LoadSignedStandards(rawStd, badSig); err == nil {
		t.Fatal("expected tampered standards signature to be rejected")
	}
	if err := srv.LoadSignedStandards(rawStd, sig); err != nil {
		t.Fatalf("LoadSignedStandards valid: %v", err)
	}

	// Refuse a signed feed that contains a widening option (defense-in-depth).
	wideningFeed := DailyFeed{
		FormatVersion:       FeedFormatVersion,
		SuiteVersion:        "suite-2",
		CategoryListVersion: "cats-1",
		PublishedDay:        "2026-12-18",
		OptFile: community.OptFile{
			Items: []community.OptItem{
				{ID: "bad-1", Kind: community.OptKindTweak, Label: "open cloud", Widens: community.WidensCloud},
			},
		},
	}
	rawBadFeed, _ := CanonicalJSON(wideningFeed)
	sigBadFeed := ed25519.Sign(priv, rawBadFeed)
	if err := srv.LoadSignedFeed(rawBadFeed, sigBadFeed); err == nil {
		t.Fatal("expected signed feed with widening option to be refused")
	}

	// Confirm logs contain zero client IPs or identifying headers.
	logs := logBuf.String()
	for _, forbidden := range []string{"192.0.2.55", "198.51.100.77", "LeakyAgent", "supersecret"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("log buffer leaked %q: %s", forbidden, logs)
		}
	}

	// Verify /v1/health reports standards_loaded=true, feed_loaded=false.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health status=%d, want 200", rec.Code)
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health["standards_loaded"] != true || health["feed_loaded"] != false {
		t.Fatalf("unexpected health payload: %v", health)
	}
}
