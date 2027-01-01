package collector

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/community"
	"skeinworks/shim/internal/node/recfile"
)

const (
	// StateSchemaVersion identifies the persisted rich de-identified state.
	StateSchemaVersion = "skein-collector-state-v3"
	// legacyStateSchemaVersion is the compact v2 state written before rich telemetry.
	legacyStateSchemaVersion = "skein-collector-state-v2"
	// DefaultMaxBuckets hard-caps total tracked rich buckets.
	DefaultMaxBuckets = 250000
	// DefaultMaxSetupProfiles hard-caps the deduplicated setup profile table.
	DefaultMaxSetupProfiles = 50000
	// DefaultMaxSeenBatches caps the deduplication ring buffer of truncated
	// one-way batch ID digests.
	DefaultMaxSeenBatches = 50000
	// MaxReservoirSamples caps the fixed-size reservoir per metric used for
	// median, p10, p90 and MAD-trimmed stats (O(1) space per metric).
	MaxReservoirSamples = 128
	// MaxMonthsPerBucket caps coarse monthly (YYYY-MM) trend rollups per bucket.
	MaxMonthsPerBucket = 120

	stateFileName = "buckets.json.gz"
	// maxDecompressedState bounds gzip decompression of the state file.
	maxDecompressedState = 1 << 30
)

// StoreOptions tunes bounded storage caps (zero values use generous defaults).
type StoreOptions struct {
	MaxBuckets       int
	MaxSeenBatches   int
	MaxSetupProfiles int
}

// MetricStats is a reusable fixed-size running summary of one metric or score
// dimension: exact count/mean/M2/min/max (Welford) plus a fixed-size
// Algorithm R reservoir for median, p10, p90 and MAD-trimmed statistics.
type MetricStats struct {
	Count  uint64    `json:"n"`
	Mean   float64   `json:"mean"`
	M2     float64   `json:"m2"`
	Min    float64   `json:"min"`
	Max    float64   `json:"max"`
	Sample []float64 `json:"s,omitempty"`
}

func (m *MetricStats) fold(v float64, rnd uint64) {
	if m.Count == 0 {
		m.Min, m.Max = v, v
	}
	m.Count++
	d := v - m.Mean
	m.Mean += d / float64(m.Count)
	m.M2 += d * (v - m.Mean)
	if v < m.Min {
		m.Min = v
	}
	if v > m.Max {
		m.Max = v
	}
	if len(m.Sample) < MaxReservoirSamples {
		m.Sample = append(m.Sample, v)
		return
	}
	if idx := rnd % m.Count; idx < uint64(MaxReservoirSamples) {
		m.Sample[idx] = v
	}
}

func (m *MetricStats) clone() *MetricStats {
	if m == nil {
		return nil
	}
	cp := *m
	cp.Sample = append([]float64(nil), m.Sample...)
	return &cp
}

// MonthRollup is one coarse monthly (YYYY-MM) trend point of a bucket.
type MonthRollup struct {
	Count      uint64             `json:"n"`
	Batches    uint64             `json:"b"`
	DecodeSum  float64            `json:"ds,omitempty"`
	DecodeN    uint64             `json:"dn,omitempty"`
	PrefillSum float64            `json:"ps,omitempty"`
	PrefillN   uint64             `json:"pn,omitempty"`
	ScoreSum   map[string]float64 `json:"ss,omitempty"`
	ScoreN     map[string]uint64  `json:"sn,omitempty"`
}

// BucketRecord stores fixed-size, de-identified running statistics for one
// (suite_version, category, subtype, model_id, quant, card_model, card_count,
// hardware_class, backend, setup_profile_id) tuple.
//
// The legacy value metric stays in Count/Mean/M2/Min/Max/Sample (so legacy
// behaviour and the daily issue are unchanged); every other core metric lives
// in Metrics and every benchmark score dimension lives in Scores.
//
// No raw submission logs, client IPs, identities, or timestamps finer than
// UTC day are ever stored.
type BucketRecord struct {
	SuiteVersion   string    `json:"sv"`
	Category       string    `json:"cat"`
	Subtype        string    `json:"sub"`
	HardwareClass  string    `json:"hw"`
	ModelID        string    `json:"model,omitempty"`
	Quant          string    `json:"quant,omitempty"`
	CardModel      string    `json:"card,omitempty"`
	CardCount      int       `json:"cards,omitempty"`
	VRAMTotalGB    int       `json:"vram,omitempty"`
	RAMTierGB      int       `json:"ram,omitempty"`
	CPUArch        string    `json:"cpu,omitempty"`
	OSFamily       string    `json:"os,omitempty"`
	Backend        string    `json:"be,omitempty"`
	BackendVersion string    `json:"bev,omitempty"`
	SetupProfileID string    `json:"sp,omitempty"`
	Count          uint64    `json:"n"`
	BatchCount     uint64    `json:"bc"`
	Mean           float64   `json:"mean"`
	M2             float64   `json:"m2"`
	Min            float64   `json:"min"`
	Max            float64   `json:"max"`
	Sample         []float64 `json:"s"`
	FirstDay       string    `json:"first,omitempty"`
	LastDay        string    `json:"day"`

	Metrics map[string]*MetricStats `json:"m,omitempty"`
	Scores  map[string]*MetricStats `json:"sc,omitempty"`
	Monthly map[string]*MonthRollup `json:"mo,omitempty"`

	// BatchIDs tracks up to maxBucketBatchIDs truncated batch-id hashes that
	// touched this fine bucket so rollups compute distinct batch unions instead
	// of summing fine-bucket counts. Optional for backward-compatible state load.
	BatchIDs          []string `json:"bids,omitempty"`
	BatchIDsTruncated bool     `json:"bidt,omitempty"`
}

const maxBucketBatchIDs = 256

func (b *BucketRecord) addBatchID(idHash string) {
	if b.BatchIDsTruncated || idHash == "" {
		return
	}
	for _, existing := range b.BatchIDs {
		if existing == idHash {
			return
		}
	}
	if len(b.BatchIDs) >= maxBucketBatchIDs {
		b.BatchIDsTruncated = true
		return
	}
	b.BatchIDs = append(b.BatchIDs, idHash)
}

// distinctBatchAcc computes the distinct batch count across a set of fine
// buckets. When every bucket carries an untruncated set of truncated batch-id
// hashes matching its BatchCount, count() returns the exact union size. If any
// bucket was loaded from legacy state without BatchIDs or was truncated at
// maxBucketBatchIDs, count() falls back to the maximum single fine-bucket
// BatchCount in the group, which never exceeds the true distinct count.
type distinctBatchAcc struct {
	ids       map[string]struct{}
	maxSingle uint64
	exact     bool
}

func newDistinctBatchAcc() distinctBatchAcc {
	return distinctBatchAcc{ids: map[string]struct{}{}, exact: true}
}

func (a *distinctBatchAcc) add(rec *BucketRecord) {
	if rec == nil {
		return
	}
	if rec.BatchCount > a.maxSingle {
		a.maxSingle = rec.BatchCount
	}
	if rec.BatchCount == 0 {
		return
	}
	if rec.BatchIDsTruncated || len(rec.BatchIDs) == 0 || uint64(len(rec.BatchIDs)) < rec.BatchCount {
		a.exact = false
		return
	}
	if !a.exact {
		return
	}
	for _, id := range rec.BatchIDs {
		a.ids[id] = struct{}{}
	}
}

func (a *distinctBatchAcc) count() uint64 {
	if a.exact {
		return uint64(len(a.ids))
	}
	return a.maxSingle
}

// Variance returns the Welford sample variance of the value metric.
func (b BucketRecord) Variance() float64 {
	if b.Count < 2 {
		return 0
	}
	return b.M2 / float64(b.Count-1)
}

// valueStats views the legacy value fields as a MetricStats.
func (b *BucketRecord) valueStats() *MetricStats {
	return &MetricStats{Count: b.Count, Mean: b.Mean, M2: b.M2, Min: b.Min, Max: b.Max, Sample: b.Sample}
}

type persistedState struct {
	SchemaVersion   string                  `json:"v"`
	LastUpdatedDay  string                  `json:"day"`
	TotalBatches    uint64                  `json:"tb"`
	TotalSamples    uint64                  `json:"ts"`
	SeenBatchHashes []string                `json:"seen"`
	Buckets         map[string]BucketRecord `json:"b"`
	SetupProfiles   map[string]SetupProfile `json:"sp,omitempty"`
}

// legacyBucket is the v2 bucket shape, migrated on load.
type legacyState struct {
	SchemaVersion string `json:"v"`
}

// IngestReceipt summarizes one accepted batch without echoing client identity.
type IngestReceipt struct {
	RowsAccepted   int `json:"rows_accepted"`
	BucketsUpdated int `json:"buckets_updated"`
}

// StoreStats reports bounded storage metrics for observability and capacity checks.
type StoreStats struct {
	Buckets       int    `json:"buckets"`
	MaxBuckets    int    `json:"max_buckets"`
	SetupProfiles int    `json:"setup_profiles"`
	TotalBatches  uint64 `json:"total_batches"`
	TotalSamples  uint64 `json:"total_samples"`
	DiskBytes     int64  `json:"disk_bytes"`
}

// Store persists strictly de-identified, fixed-size aggregate buckets as
// gzip-compressed JSON atomically (0600) with hard bucket, profile and dedup caps.
type Store struct {
	mu               sync.RWMutex
	dir              string
	maxBuckets       int
	maxSeenBatches   int
	maxSetupProfiles int
	seenOrder        []string
	seenSet          map[string]bool
	buckets          map[string]*BucketRecord
	setups           map[string]SetupProfile
	lastUpdatedDay   string
	totalBatches     uint64
	totalSamples     uint64
	rngState         uint64
}

// OpenStore opens or initializes a de-identified bucket store in dir
// using default bounded caps. If dir is empty, the store operates in memory.
func OpenStore(dir string) (*Store, error) {
	return OpenStoreWithOptions(dir, StoreOptions{})
}

// OpenStoreWithOptions opens or initializes a bucket store with custom caps.
func OpenStoreWithOptions(dir string, opts StoreOptions) (*Store, error) {
	maxB := opts.MaxBuckets
	if maxB <= 0 {
		maxB = DefaultMaxBuckets
	}
	maxSeen := opts.MaxSeenBatches
	if maxSeen <= 0 {
		maxSeen = DefaultMaxSeenBatches
	}
	maxSP := opts.MaxSetupProfiles
	if maxSP <= 0 {
		maxSP = DefaultMaxSetupProfiles
	}
	s := &Store{
		dir:              dir,
		maxBuckets:       maxB,
		maxSeenBatches:   maxSeen,
		maxSetupProfiles: maxSP,
		seenSet:          map[string]bool{},
		buckets:          map[string]*BucketRecord{},
		setups:           map[string]SetupProfile{},
		rngState:         0x9e3779b97f4a7c15,
	}
	if dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	rawGz, err := os.ReadFile(filepath.Join(dir, stateFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	gr, err := gzip.NewReader(bytes.NewReader(rawGz))
	if err != nil {
		return nil, fmt.Errorf("collector: corrupt gzip state file: %w", err)
	}
	defer gr.Close()
	raw, err := io.ReadAll(io.LimitReader(gr, maxDecompressedState))
	if err != nil {
		return nil, fmt.Errorf("collector: read gzip state file: %w", err)
	}
	var head legacyState
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, fmt.Errorf("collector: corrupt state file: %w", err)
	}
	if head.SchemaVersion != StateSchemaVersion && head.SchemaVersion != legacyStateSchemaVersion {
		return nil, fmt.Errorf("collector: unsupported state schema %q", head.SchemaVersion)
	}
	var ps persistedState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return nil, fmt.Errorf("collector: corrupt state file: %w", err)
	}
	if ps.LastUpdatedDay != "" {
		if err := checkDay(ps.LastUpdatedDay); err != nil {
			return nil, err
		}
		s.lastUpdatedDay = ps.LastUpdatedDay
	}
	s.totalBatches = ps.TotalBatches
	s.totalSamples = ps.TotalSamples
	for _, h := range ps.SeenBatchHashes {
		if len(s.seenOrder) >= s.maxSeenBatches {
			break
		}
		if !s.seenSet[h] {
			s.seenSet[h] = true
			s.seenOrder = append(s.seenOrder, h)
		}
	}
	for id, p := range ps.SetupProfiles {
		if len(s.setups) >= s.maxSetupProfiles {
			break
		}
		s.setups[id] = p
	}
	for _, rec := range ps.Buckets {
		cp := rec
		if len(cp.Sample) > MaxReservoirSamples {
			cp.Sample = cp.Sample[:MaxReservoirSamples]
		}
		cp.Sample = append([]float64(nil), cp.Sample...)
		for k, m := range cp.Metrics {
			cp.Metrics[k] = m.clone()
		}
		for k, m := range cp.Scores {
			cp.Scores[k] = m.clone()
		}
		if cp.FirstDay == "" {
			cp.FirstDay = cp.LastDay
		}
		if len(s.buckets) >= s.maxBuckets {
			break
		}
		// Re-key so v2 buckets migrate into the rich key space.
		s.buckets[richKeyOf(&cp)] = &cp
	}
	return s, nil
}

func batchIDHash(batchID string) string {
	sum := sha256.Sum256([]byte("skein-collector-batch-id-v1|" + batchID))
	return hex.EncodeToString(sum[:16])
}

// bucketKey is the legacy coarse key (suite, category, subtype, hardware class).
func bucketKey(suite, category, subtype, hw string) string {
	return suite + "|" + category + "|" + subtype + "|" + hw
}

func richKeyOf(b *BucketRecord) string {
	return strings.Join([]string{
		b.SuiteVersion, b.Category, b.Subtype, b.ModelID, b.Quant, b.CardModel,
		fmt.Sprintf("%d", b.CardCount), b.HardwareClass, b.Backend, b.SetupProfileID,
	}, "|")
}

// SetupProfileID returns the short deterministic id (sp_<12hex>) of a setup.
func SetupProfileID(p SetupProfile) string {
	raw, _ := CanonicalJSON(p)
	sum := sha256.Sum256(append([]byte("skein-setup-profile-v1|"), raw...))
	return "sp_" + hex.EncodeToString(sum[:6])
}

func normLabel(s string) string { return strings.TrimSpace(s) }

func (s *Store) nextRand64() uint64 {
	x := s.rngState
	if x == 0 {
		x = 0x9e3779b97f4a7c15
	}
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	s.rngState = x
	return x * 2685821657736338717
}

func (s *Store) mixBatchSeed(idHash string) {
	if b, err := hex.DecodeString(idHash); err == nil && len(b) >= 8 {
		s.rngState ^= binary.LittleEndian.Uint64(b[:8])
		if s.rngState == 0 {
			s.rngState = 0x9e3779b97f4a7c15
		}
	}
}

// setupIDLocked registers a setup profile in the deduplicated table.
func (s *Store) setupIDLocked(p *SetupProfile) string {
	if SetupIsEmpty(p) {
		return ""
	}
	cp := *p
	cp.ExtraFlags = append([]string(nil), p.ExtraFlags...)
	sort.Strings(cp.ExtraFlags)
	id := SetupProfileID(cp)
	if _, ok := s.setups[id]; ok {
		return id
	}
	if len(s.setups) >= s.maxSetupProfiles {
		s.gcSetupsLocked()
	}
	if len(s.setups) >= s.maxSetupProfiles {
		// Table full of referenced profiles: keep the row, drop only the
		// setup reference rather than losing the observation.
		return ""
	}
	s.setups[id] = cp
	return id
}

func (s *Store) gcSetupsLocked() {
	used := map[string]bool{}
	for _, b := range s.buckets {
		if b.SetupProfileID != "" {
			used[b.SetupProfileID] = true
		}
	}
	for id := range s.setups {
		if !used[id] {
			delete(s.setups, id)
		}
	}
}

// IngestRaw validates and folds a raw JSON batch into running buckets,
// persisting atomically as gzip-compressed JSON with 0600 permissions.
func (s *Store) IngestRaw(raw []byte) (IngestReceipt, error) {
	b, err := DecodeBatch(raw)
	if err != nil {
		return IngestReceipt{}, err
	}
	return s.Ingest(b)
}

// Ingest validates b, enforces bounded duplicate-batch rejection, folds every
// row into fixed-size running stats, enforces hard caps via stale eviction,
// and persists atomically.
func (s *Store) Ingest(b Batch) (IngestReceipt, error) {
	if err := ValidateBatch(b); err != nil {
		return IngestReceipt{}, err
	}
	idHash := batchIDHash(b.BatchID)

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.seenSet[idHash] {
		return IngestReceipt{}, ErrDuplicateBatch
	}
	s.mixBatchSeed(idHash)

	touched := map[string]bool{}
	for _, r := range b.Rows {
		spID := s.setupIDLocked(r.Setup)
		probe := &BucketRecord{
			SuiteVersion: r.SuiteVersion, Category: r.Category, Subtype: r.Subtype,
			ModelID: normLabel(r.ModelID), Quant: normLabel(r.Quant), CardModel: normLabel(r.CardModel),
			CardCount: r.CardCount, HardwareClass: r.HardwareClass, Backend: normLabel(r.Backend),
			SetupProfileID: spID,
		}
		k := richKeyOf(probe)
		rec := s.buckets[k]
		if rec == nil {
			if len(s.buckets) >= s.maxBuckets {
				s.evictStalestLocked(touched)
			}
			rec = probe
			rec.VRAMTotalGB, rec.RAMTierGB = r.VRAMTotalGB, r.RAMTierGB
			rec.CPUArch, rec.OSFamily = r.CPUArch, r.OSFamily
			rec.BackendVersion = normLabel(r.BackendVersion)
			rec.Sample = make([]float64, 0, MaxReservoirSamples)
			rec.FirstDay = r.Day
			s.buckets[k] = rec
		}
		if rec.VRAMTotalGB == 0 {
			rec.VRAMTotalGB = r.VRAMTotalGB
		}
		if rec.RAMTierGB == 0 {
			rec.RAMTierGB = r.RAMTierGB
		}

		// Legacy value metric (Welford + reservoir).
		vs := rec.valueStats()
		vs.fold(r.Value, s.nextRand64())
		rec.Count, rec.Mean, rec.M2, rec.Min, rec.Max, rec.Sample = vs.Count, vs.Mean, vs.M2, vs.Min, vs.Max, vs.Sample

		for _, m := range []struct {
			name string
			v    *float64
		}{
			{"decode_tok_s", r.DecodeTokS}, {"prefill_tok_s", r.PrefillTokS}, {"ttft_ms", r.TTFTMs},
			{"vram_used_mib", r.VRAMUsedMiB}, {"ram_used_mib", r.RAMUsedMiB},
		} {
			if m.v == nil {
				continue
			}
			if rec.Metrics == nil {
				rec.Metrics = map[string]*MetricStats{}
			}
			ms := rec.Metrics[m.name]
			if ms == nil {
				ms = &MetricStats{}
				rec.Metrics[m.name] = ms
			}
			ms.fold(*m.v, s.nextRand64())
		}
		for name, v := range RowScores(r) {
			if rec.Scores == nil {
				rec.Scores = map[string]*MetricStats{}
			}
			ms := rec.Scores[name]
			if ms == nil {
				ms = &MetricStats{}
				rec.Scores[name] = ms
			}
			ms.fold(v, s.nextRand64())
		}

		s.foldMonthLocked(rec, r, touched[k])

		if r.Day > rec.LastDay {
			rec.LastDay = r.Day
		}
		if rec.FirstDay == "" || r.Day < rec.FirstDay {
			rec.FirstDay = r.Day
		}
		touched[k] = true
	}
	for k := range touched {
		rec := s.buckets[k]
		rec.BatchCount++
		rec.addBatchID(idHash)
	}

	if len(s.seenOrder) >= s.maxSeenBatches {
		oldest := s.seenOrder[0]
		delete(s.seenSet, oldest)
		copy(s.seenOrder, s.seenOrder[1:])
		s.seenOrder[len(s.seenOrder)-1] = idHash
	} else {
		s.seenOrder = append(s.seenOrder, idHash)
	}
	s.seenSet[idHash] = true
	s.totalBatches++
	s.totalSamples += uint64(len(b.Rows))
	if b.SubmittedDay > s.lastUpdatedDay {
		s.lastUpdatedDay = b.SubmittedDay
	}

	if err := s.saveLocked(); err != nil {
		return IngestReceipt{}, err
	}
	return IngestReceipt{RowsAccepted: len(b.Rows), BucketsUpdated: len(touched)}, nil
}

// foldMonthLocked folds one row into the bucket's coarse monthly rollup.
// newForBatch is true when this batch already touched the bucket.
func (s *Store) foldMonthLocked(rec *BucketRecord, r Row, seenInBatch bool) {
	if len(r.Day) < 7 {
		return
	}
	month := r.Day[:7]
	if rec.Monthly == nil {
		rec.Monthly = map[string]*MonthRollup{}
	}
	mr := rec.Monthly[month]
	if mr == nil {
		if len(rec.Monthly) >= MaxMonthsPerBucket {
			oldest := ""
			for m := range rec.Monthly {
				if oldest == "" || m < oldest {
					oldest = m
				}
			}
			if month < oldest {
				return
			}
			delete(rec.Monthly, oldest)
		}
		mr = &MonthRollup{}
		rec.Monthly[month] = mr
	}
	mr.Count++
	if !seenInBatch {
		mr.Batches++
	}
	if r.DecodeTokS != nil {
		mr.DecodeSum += *r.DecodeTokS
		mr.DecodeN++
	}
	if r.PrefillTokS != nil {
		mr.PrefillSum += *r.PrefillTokS
		mr.PrefillN++
	}
	for name, v := range RowScores(r) {
		if mr.ScoreSum == nil {
			mr.ScoreSum = map[string]float64{}
			mr.ScoreN = map[string]uint64{}
		}
		mr.ScoreSum[name] += v
		mr.ScoreN[name]++
	}
}

// evictStalestLocked removes one stale bucket (oldest LastDay, then lowest
// BatchCount, then lexicographic key) while avoiding buckets touched by the
// current batch.
func (s *Store) evictStalestLocked(protect map[string]bool) {
	var victimKey string
	var victim *BucketRecord
	for k, rec := range s.buckets {
		if protect[k] {
			continue
		}
		if victim == nil ||
			rec.LastDay < victim.LastDay ||
			(rec.LastDay == victim.LastDay && rec.BatchCount < victim.BatchCount) ||
			(rec.LastDay == victim.LastDay && rec.BatchCount == victim.BatchCount && k < victimKey) {
			victimKey = k
			victim = rec
		}
	}
	if victimKey != "" {
		delete(s.buckets, victimKey)
		s.gcSetupsLocked()
	}
}

func cloneBucket(rec *BucketRecord) BucketRecord {
	cp := *rec
	cp.Sample = append([]float64(nil), rec.Sample...)
	if rec.Metrics != nil {
		cp.Metrics = make(map[string]*MetricStats, len(rec.Metrics))
		for k, m := range rec.Metrics {
			cp.Metrics[k] = m.clone()
		}
	}
	if rec.Scores != nil {
		cp.Scores = make(map[string]*MetricStats, len(rec.Scores))
		for k, m := range rec.Scores {
			cp.Scores[k] = m.clone()
		}
	}
	if rec.Monthly != nil {
		cp.Monthly = make(map[string]*MonthRollup, len(rec.Monthly))
		for k, m := range rec.Monthly {
			mc := *m
			if m.ScoreSum != nil {
				mc.ScoreSum = map[string]float64{}
				for sk, sv := range m.ScoreSum {
					mc.ScoreSum[sk] = sv
				}
				mc.ScoreN = map[string]uint64{}
				for sk, sv := range m.ScoreN {
					mc.ScoreN[sk] = sv
				}
			}
			cp.Monthly[k] = &mc
		}
	}
	return cp
}

func (s *Store) saveLocked() error {
	if s.dir == "" {
		return nil
	}
	buckets := make(map[string]BucketRecord, len(s.buckets))
	for k, rec := range s.buckets {
		buckets[k] = cloneBucket(rec)
	}
	setups := make(map[string]SetupProfile, len(s.setups))
	for k, v := range s.setups {
		setups[k] = v
	}
	day := s.lastUpdatedDay
	if day == "" {
		day = time.Now().UTC().Format("2006-01-02")
	}
	ps := persistedState{
		SchemaVersion:   StateSchemaVersion,
		LastUpdatedDay:  day,
		TotalBatches:    s.totalBatches,
		TotalSamples:    s.totalSamples,
		SeenBatchHashes: append([]string(nil), s.seenOrder...),
		Buckets:         buckets,
		SetupProfiles:   setups,
	}
	raw, err := CanonicalJSON(ps)
	if err != nil {
		return err
	}
	var gzBuf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&gzBuf, gzip.DefaultCompression)
	if err != nil {
		return err
	}
	if _, err := gw.Write(raw); err != nil {
		_ = gw.Close()
		return err
	}
	if err := gw.Close(); err != nil {
		return err
	}
	return writeFileAtomic0600(filepath.Join(s.dir, stateFileName), gzBuf.Bytes())
}

// BucketCount returns the number of tracked de-identified buckets.
func (s *Store) BucketCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.buckets)
}

// SetupProfileCount returns the number of deduplicated setup profiles.
func (s *Store) SetupProfileCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.setups)
}

// BatchCount returns the total number of accepted batches folded into the store.
func (s *Store) BatchCount() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.totalBatches
}

// Stats returns bounded storage statistics including current on-disk bytes.
func (s *Store) Stats() StoreStats {
	s.mu.RLock()
	st := StoreStats{
		Buckets:       len(s.buckets),
		MaxBuckets:    s.maxBuckets,
		SetupProfiles: len(s.setups),
		TotalBatches:  s.totalBatches,
		TotalSamples:  s.totalSamples,
	}
	dir := s.dir
	s.mu.RUnlock()
	if dir != "" {
		if fi, err := os.Stat(filepath.Join(dir, stateFileName)); err == nil {
			st.DiskBytes = fi.Size()
		}
	}
	return st
}

// coarseGroup merges fine buckets back to the legacy (suite, category,
// subtype, hardware_class) grouping for the daily issue.
type coarseGroup struct {
	suite, category, subtype, hw string
	samples                      []float64
	count                        uint64
	batchAcc                     distinctBatchAcc
}

// PublishAggregates rolls rich buckets up to the legacy coarse grouping,
// applies MAD outlier trimming and enforces the MinBatches Sybil quorum.
//
// Each group's batch count is the number of distinct batches across its fine
// buckets (exact union of truncated batch-id hashes, or the conservative
// max single-bucket count when any bucket was truncated or loaded from legacy
// state without batch-id tracking).
func (s *Store) PublishAggregates() []Aggregate {
	s.mu.RLock()
	defer s.mu.RUnlock()

	groups := map[string]*coarseGroup{}
	for _, rec := range s.buckets {
		k := bucketKey(rec.SuiteVersion, rec.Category, rec.Subtype, rec.HardwareClass)
		g := groups[k]
		if g == nil {
			g = &coarseGroup{suite: rec.SuiteVersion, category: rec.Category, subtype: rec.Subtype, hw: rec.HardwareClass, batchAcc: newDistinctBatchAcc()}
			groups[k] = g
		}
		g.samples = append(g.samples, rec.Sample...)
		g.count += rec.Count
		g.batchAcc.add(rec)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []Aggregate
	for _, k := range keys {
		g := groups[k]
		distinctBatches := g.batchAcc.count()
		if distinctBatches < uint64(MinBatches) {
			continue
		}
		kept, dropped := dropOutliers(g.samples)
		if len(kept) == 0 {
			continue
		}
		med := Median(kept)
		if math.IsNaN(med) || math.IsInf(med, 0) {
			continue
		}
		bc := int(distinctBatches)
		if distinctBatches > math.MaxInt32 {
			bc = math.MaxInt32
		}
		batchPlaceholders := make([]string, bc)
		for i := range batchPlaceholders {
			batchPlaceholders[i] = "b"
		}
		countInt := int(g.count)
		if g.count > math.MaxInt32 {
			countInt = math.MaxInt32
		}
		out = append(out, Aggregate{
			SuiteVersion:  g.suite,
			Category:      g.category,
			Subtype:       g.subtype,
			HardwareClass: g.hw,
			Median:        med,
			Count:         countInt,
			Dropped:       dropped,
			Batches:       batchPlaceholders,
		})
	}
	return out
}

// ExportUnsigned builds canonical unsigned DailyFeed + SuiteManifest files and
// their SHA-256 digest manifest in outDir for offline Ed25519 signing.
// It holds no signing key and never produces signatures.
func (s *Store) ExportUnsigned(outDir string, opts ExportOptions) (UnsignedExportResult, error) {
	if strings.TrimSpace(outDir) == "" {
		return UnsignedExportResult{}, errors.New("collector: output directory is required")
	}
	agg := s.PublishAggregates()
	kind := opts.IssueKind
	if kind == "" {
		kinds := recfile.Kinds()
		if len(kinds) > 0 {
			kind = kinds[0]
		}
	}
	issue, err := BuildIssue(kind, agg)
	if err != nil {
		return UnsignedExportResult{}, err
	}
	suiteVersion := strings.TrimSpace(opts.SuiteVersion)
	if suiteVersion == "" {
		suiteVersion = agg[0].SuiteVersion
	}
	catVersion := strings.TrimSpace(opts.CategoryListVersion)
	if catVersion == "" {
		catVersion = "cats-1"
	}
	day := strings.TrimSpace(opts.PublishedDay)
	if day == "" {
		s.mu.RLock()
		day = s.lastUpdatedDay
		s.mu.RUnlock()
	}
	if checkDay(day) != nil {
		day = time.Now().UTC().Format("2006-01-02")
	}

	candidates := append([]community.OptItem(nil), opts.CandidateOptions...)
	for i, it := range issue.Items {
		candidates = append(candidates, community.OptItem{
			ID:    fmt.Sprintf("agg-%s-%s-%s-%d", it.Category, it.Subtype, it.HardwareClass, i+1),
			Kind:  community.OptKindInsight,
			Label: fmt.Sprintf("%s/%s on %s: median %.2f across %d batches", it.Category, it.Subtype, it.HardwareClass, it.Median, it.Batches),
		})
	}
	keptOpts, droppedOpts := FilterOptItems(candidates)

	feed := DailyFeed{
		FormatVersion:       FeedFormatVersion,
		SuiteVersion:        suiteVersion,
		CategoryListVersion: catVersion,
		PublishedDay:        day,
		Issue:               issue,
		OptFile:             community.OptFile{Items: keptOpts},
	}
	if err := ValidateDailyFeed(feed); err != nil {
		return UnsignedExportResult{}, err
	}

	var manifest SuiteManifest
	if opts.Standards != nil {
		manifest = *opts.Standards
	} else {
		manifest = DefaultSuiteManifest(suiteVersion, catVersion, day)
	}
	if err := ValidateSuiteManifest(manifest); err != nil {
		return UnsignedExportResult{}, err
	}

	feedBytes, err := CanonicalJSON(feed)
	if err != nil {
		return UnsignedExportResult{}, err
	}
	stdBytes, err := CanonicalJSON(manifest)
	if err != nil {
		return UnsignedExportResult{}, err
	}

	feedSHA := SHA256Hex(feedBytes)
	stdSHA := SHA256Hex(stdBytes)

	digest := UnsignedDigestManifest{
		PublishedDay:    day,
		FeedFile:        "feed.unsigned.json",
		FeedSHA256:      feedSHA,
		StandardsFile:   "standards.unsigned.json",
		StandardsSHA256: stdSHA,
		DroppedOptions:  len(droppedOpts),
	}
	digestBytes, err := CanonicalJSON(digest)
	if err != nil {
		return UnsignedExportResult{}, err
	}

	feedPath := filepath.Join(outDir, "feed.unsigned.json")
	stdPath := filepath.Join(outDir, "standards.unsigned.json")
	digestPath := filepath.Join(outDir, "manifest.sha256.json")

	if err := writeFileAtomic0600(feedPath, feedBytes); err != nil {
		return UnsignedExportResult{}, err
	}
	if err := writeFileAtomic0600(stdPath, stdBytes); err != nil {
		return UnsignedExportResult{}, err
	}
	if err := writeFileAtomic0600(digestPath, append(digestBytes, '\n')); err != nil {
		return UnsignedExportResult{}, err
	}

	return UnsignedExportResult{
		FeedPath:        feedPath,
		StandardsPath:   stdPath,
		DigestPath:      digestPath,
		FeedSHA256:      feedSHA,
		StandardsSHA256: stdSHA,
		FeedItems:       len(issue.Items),
		KeptOptions:     len(keptOpts),
		DroppedOptions:  len(droppedOpts),
	}, nil
}
