package training

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const bytesPerGB = int64(1024 * 1024 * 1024)

// PurgeRangeRequest is the body for POST /v1/training/dataset/purge.
type PurgeRangeRequest struct {
	Range string `json:"range"`
	Days  int    `json:"days,omitempty"`
}

// PurgeResult is returned by POST /v1/training/dataset/purge and
// DELETE /v1/training/dataset/{id}.
type PurgeResult struct {
	Deleted        int   `json:"deleted"`
	Remaining      int   `json:"remaining"`
	BytesRemaining int64 `json:"bytes_remaining"`
}

// Manager coordinates local Training Suite state under <stateDir>/training.
// All directories are 0700, all files are written atomically with 0600, and
// symlinks are refused.
type Manager struct {
	mu               sync.Mutex
	dir              string
	now              func() time.Time
	hwProbe          func() HardwareInfo
	trainer          ExternalTrainer
	curator          Curator
	capBytesOverride int64 // >0 overrides StorageCapGB for deterministic unit tests

	policy       Policy
	captures     []TaskRecord
	manifests    []DatasetManifest
	runs         []RunRecord
	adapters     []AdapterRecord
	active       map[string]string
	lastCuration *CurationAudit
	nextSeq      int
}

// OpenManager opens or initializes a Training Suite store at dir.
func OpenManager(dir string) (*Manager, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("training_dir_required")
	}
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	m := &Manager{
		dir:     dir,
		now:     time.Now,
		hwProbe: func() HardwareInfo { return HardwareInfo{} },
		trainer: UnslothCLITrainer{},
		curator: HeuristicCurator{},
		policy:  DefaultPolicy(),
		active:  map[string]string{},
	}
	m.load()
	return m, nil
}

// SetHardwareProbe overrides hardware detection (used by node wiring and tests).
func (m *Manager) SetHardwareProbe(fn func() HardwareInfo) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn != nil {
		m.hwProbe = fn
	}
}

// SetTrainer overrides the external trainer implementation (used in tests).
func (m *Manager) SetTrainer(tr ExternalTrainer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tr != nil {
		m.trainer = tr
	}
}

// SetCurator overrides the storage-cap overflow curator (used by node wiring and tests).
func (m *Manager) SetCurator(c Curator) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c != nil {
		m.curator = c
	}
}

// SetClock overrides the clock (used in tests for time-range purge & retention).
func (m *Manager) SetClock(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn != nil {
		m.now = fn
	}
}

// SetStorageCapBytesForTest overrides the byte cap calculation in unit tests.
func (m *Manager) SetStorageCapBytesForTest(capBytes int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.capBytesOverride = capBytes
}

func (m *Manager) load() {
	var pol Policy
	if readPrivateJSON(filepath.Join(m.dir, "policy.json"), &pol) {
		pol.NormalizeDefaults()
		if pol.Validate() == nil {
			m.policy = pol
		}
	}
	_ = readPrivateJSON(filepath.Join(m.dir, "captures.json"), &m.captures)
	_ = readPrivateJSON(filepath.Join(m.dir, "manifests.json"), &m.manifests)
	_ = readPrivateJSON(filepath.Join(m.dir, "runs.json"), &m.runs)
	// A run still marked "running" on load was interrupted by a restart.
	for i := range m.runs {
		if m.runs[i].Status == "running" {
			m.runs[i].Status = "failed"
			m.runs[i].Error = "interrupted"
		}
	}
	_ = readPrivateJSON(filepath.Join(m.dir, "adapters.json"), &m.adapters)
	if readPrivateJSON(filepath.Join(m.dir, "active.json"), &m.active) && m.active == nil {
		m.active = map[string]string{}
	}
	var audit CurationAudit
	if readPrivateJSON(filepath.Join(m.dir, "curation_audit.json"), &audit) && audit.TimestampMs > 0 {
		m.lastCuration = &audit
	}
	m.nextSeq = len(m.captures) + len(m.manifests) + len(m.runs) + len(m.adapters)
}

func (m *Manager) nextIDLocked(prefix string) string {
	m.nextSeq++
	return fmt.Sprintf("%s-%d", prefix, m.nextSeq)
}

func (m *Manager) saveJSONLocked(name string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writePrivateFileAtomic(filepath.Join(m.dir, name), raw)
}

func (m *Manager) storageCapBytesLocked() int64 {
	if m.capBytesOverride > 0 {
		return m.capBytesOverride
	}
	if m.policy.StorageCapGB <= 0 {
		return 0
	}
	return int64(m.policy.StorageCapGB * float64(bytesPerGB))
}

func totalCaptureBytes(recs []TaskRecord) int64 {
	var total int64
	for _, r := range recs {
		total += RecordByteSize(r)
	}
	return total
}

// Policy returns a copy of the current policy.
func (m *Manager) Policy() Policy {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.policy
}

// UpdatePolicy validates and persists a policy patch. If the new storage cap
// is lower than current stored bytes, overflow curation runs immediately.
func (m *Manager) UpdatePolicy(patch PolicyPatch) (Policy, error) {
	m.mu.Lock()
	next := m.policy.ApplyPatch(patch)
	next.NormalizeDefaults()
	if err := next.Validate(); err != nil {
		m.mu.Unlock()
		return m.policy, err
	}
	if err := m.saveJSONLocked("policy.json", next); err != nil {
		m.mu.Unlock()
		return m.policy, err
	}
	m.policy = next
	m.mu.Unlock()

	_ = m.enforceOverflow(context.Background())
	return m.Policy(), nil
}

// CaptureTask stores an opt-in task record locally, stamping anonymization
// metadata, enforcing expire_days retention, and running storage-cap overflow
// curation if needed.
func (m *Manager) CaptureTask(rec TaskRecord) (TaskRecord, error) {
	m.mu.Lock()
	if strings.TrimSpace(rec.ID) == "" {
		rec.ID = m.nextIDLocked("cap")
	}
	if rec.CreatedAtMs == 0 {
		rec.CreatedAtMs = m.now().UnixMilli()
	}
	if strings.TrimSpace(rec.AnonymizationLevel) == "" {
		rec.AnonymizationLevel = m.policy.AnonymizationLevel
	}
	if rec.AnonymizationLevel == AnonymizationLocalOnlyMinimal {
		rec.LocalOnly = true
	}
	rec.ByteSize = RecordByteSize(rec)
	m.captures = append(m.captures, rec)

	if m.policy.RetentionMode == RetentionExpireDays && m.policy.RetentionDays > 0 {
		cutoff := m.now().Add(-time.Duration(m.policy.RetentionDays) * 24 * time.Hour).UnixMilli()
		kept := m.captures[:0]
		for _, c := range m.captures {
			if c.CreatedAtMs >= cutoff {
				kept = append(kept, c)
			}
		}
		m.captures = kept
	}
	if err := m.saveJSONLocked("captures.json", m.captures); err != nil {
		m.mu.Unlock()
		return rec, err
	}
	m.mu.Unlock()

	_ = m.enforceOverflow(context.Background())
	return rec, nil
}

func (m *Manager) enforceOverflow(ctx context.Context) error {
	m.mu.Lock()
	capBytes := m.storageCapBytesLocked()
	if capBytes <= 0 {
		m.mu.Unlock()
		return nil
	}
	bytesBefore := totalCaptureBytes(m.captures)
	if bytesBefore <= capBytes || len(m.captures) == 0 {
		m.mu.Unlock()
		return nil
	}
	mode := m.policy.OverflowMode
	cur := m.curator
	if cur == nil {
		cur = HeuristicCurator{}
	}
	snapshot := make([]TaskRecord, len(m.captures))
	copy(snapshot, m.captures)
	m.mu.Unlock()

	var scores []float64
	curatorUsed := "drop_oldest"
	if mode == OverflowRankByUsefulness {
		var err error
		scores, curatorUsed, err = cur.ScoreExamples(ctx, snapshot)
		if err != nil || len(scores) != len(snapshot) {
			scores, curatorUsed, _ = HeuristicCurator{}.ScoreExamples(ctx, snapshot)
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	capBytes = m.storageCapBytesLocked()
	if capBytes <= 0 {
		return nil
	}
	scoreByID := map[string]float64{}
	for i, s := range scores {
		if i < len(snapshot) {
			scoreByID[snapshot[i].ID] = s
		}
	}
	for i := range m.captures {
		if sc, ok := scoreByID[m.captures[i].ID]; ok {
			m.captures[i].UsefulnessScore = sc
		}
	}

	bytesBefore = totalCaptureBytes(m.captures)
	if bytesBefore <= capBytes {
		return nil
	}

	order := make([]int, len(m.captures))
	for i := range m.captures {
		order[i] = i
	}
	if mode == OverflowDropOldest {
		sort.Slice(order, func(a, b int) bool {
			ia, ib := order[a], order[b]
			if m.captures[ia].CreatedAtMs != m.captures[ib].CreatedAtMs {
				return m.captures[ia].CreatedAtMs < m.captures[ib].CreatedAtMs
			}
			return m.captures[ia].ID < m.captures[ib].ID
		})
	} else {
		sort.Slice(order, func(a, b int) bool {
			ia, ib := order[a], order[b]
			sa, sb := m.captures[ia].UsefulnessScore, m.captures[ib].UsefulnessScore
			if sa != sb {
				return sa < sb
			}
			return m.captures[ia].CreatedAtMs < m.captures[ib].CreatedAtMs
		})
	}

	evicted := map[int]bool{}
	curBytes := bytesBefore
	evictedCount := 0
	for _, idx := range order {
		if curBytes <= capBytes {
			break
		}
		evicted[idx] = true
		curBytes -= RecordByteSize(m.captures[idx])
		evictedCount++
	}

	kept := make([]TaskRecord, 0, len(m.captures)-evictedCount)
	for i, r := range m.captures {
		if !evicted[i] {
			kept = append(kept, r)
		}
	}
	m.captures = kept
	audit := &CurationAudit{
		TimestampMs:  m.now().UnixMilli(),
		Mode:         mode,
		CuratorUsed:  curatorUsed,
		KeptCount:    len(kept),
		EvictedCount: evictedCount,
		BytesBefore:  bytesBefore,
		BytesAfter:   totalCaptureBytes(kept),
		CapBytes:     capBytes,
	}
	m.lastCuration = audit
	_ = m.saveJSONLocked("curation_audit.json", audit)
	return m.saveJSONLocked("captures.json", m.captures)
}

// DeleteTask deletes a single stored training item by ID.
func (m *Manager) DeleteTask(id string) (PurgeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	target := strings.TrimSpace(id)
	if target == "" {
		return PurgeResult{}, errors.New("dataset_item_not_found")
	}
	idx := -1
	for i, c := range m.captures {
		if c.ID == target {
			idx = i
			break
		}
	}
	if idx < 0 {
		return PurgeResult{}, errors.New("dataset_item_not_found")
	}
	m.captures = append(m.captures[:idx], m.captures[idx+1:]...)
	if err := m.saveJSONLocked("captures.json", m.captures); err != nil {
		return PurgeResult{}, err
	}
	return PurgeResult{
		Deleted:        1,
		Remaining:      len(m.captures),
		BytesRemaining: totalCaptureBytes(m.captures),
	}, nil
}

// PurgeDatasetRange deletes stored training items matching a browser-history-style
// time range: "last_hour", "today", "last_7_days", "last_30_days",
// "older_than_days" (requires days > 0), or "all".
func (m *Manager) PurgeDatasetRange(req PurgeRangeRequest) (PurgeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	rng := strings.ToLower(strings.TrimSpace(req.Range))

	var shouldDelete func(createdAtMs int64) bool
	switch rng {
	case "all":
		deleted := len(m.captures)
		m.captures = nil
		m.manifests = nil
		_ = os.RemoveAll(filepath.Join(m.dir, "datasets"))
		if err := m.saveJSONLocked("captures.json", m.captures); err != nil {
			return PurgeResult{}, err
		}
		if err := m.saveJSONLocked("manifests.json", m.manifests); err != nil {
			return PurgeResult{}, err
		}
		return PurgeResult{Deleted: deleted, Remaining: 0, BytesRemaining: 0}, nil
	case "last_hour":
		cutoff := now.Add(-1 * time.Hour).UnixMilli()
		shouldDelete = func(ts int64) bool { return ts >= cutoff }
	case "today":
		y, mo, d := now.Date()
		startOfDay := time.Date(y, mo, d, 0, 0, 0, 0, now.Location()).UnixMilli()
		shouldDelete = func(ts int64) bool { return ts >= startOfDay }
	case "last_7_days":
		cutoff := now.Add(-7 * 24 * time.Hour).UnixMilli()
		shouldDelete = func(ts int64) bool { return ts >= cutoff }
	case "last_30_days":
		cutoff := now.Add(-30 * 24 * time.Hour).UnixMilli()
		shouldDelete = func(ts int64) bool { return ts >= cutoff }
	case "older_than_days":
		if req.Days <= 0 || req.Days > 3650 {
			return PurgeResult{}, errors.New("bad_purge_days")
		}
		cutoff := now.Add(-time.Duration(req.Days) * 24 * time.Hour).UnixMilli()
		shouldDelete = func(ts int64) bool { return ts < cutoff }
	default:
		return PurgeResult{}, errors.New("bad_purge_range")
	}

	kept := make([]TaskRecord, 0, len(m.captures))
	deleted := 0
	for _, c := range m.captures {
		if shouldDelete(c.CreatedAtMs) {
			deleted++
			continue
		}
		kept = append(kept, c)
	}
	m.captures = kept
	if err := m.saveJSONLocked("captures.json", m.captures); err != nil {
		return PurgeResult{}, err
	}
	return PurgeResult{
		Deleted:        deleted,
		Remaining:      len(m.captures),
		BytesRemaining: totalCaptureBytes(m.captures),
	}, nil
}

// DatasetOverview returns privacy-safe counts, item metadata, storage usage,
// last curation audit, and dataset manifests.
func (m *Manager) DatasetOverview() DatasetOverview {
	m.mu.Lock()
	defer m.mu.Unlock()
	opted := 0
	localOnlyCount := 0
	items := make([]DatasetItemSummary, 0, len(m.captures))
	for _, c := range m.captures {
		if c.OptedIn {
			opted++
		}
		isLocalOnly := c.LocalOnly || c.AnonymizationLevel == AnonymizationLocalOnlyMinimal
		if isLocalOnly {
			localOnlyCount++
		}
		lvl := c.AnonymizationLevel
		if lvl == "" {
			lvl = AnonymizationStrict
		}
		items = append(items, DatasetItemSummary{
			ID:                 c.ID,
			Model:              c.Model,
			Bot:                c.Bot,
			Category:           c.Category,
			AnonymizationLevel: lvl,
			LocalOnly:          isLocalOnly,
			UsefulnessScore:    c.UsefulnessScore,
			ByteSize:           RecordByteSize(c),
			OptedIn:            c.OptedIn,
			VerifiedSuccess:    c.VerifiedSuccess,
			CreatedAtMs:        c.CreatedAtMs,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].CreatedAtMs != items[j].CreatedAtMs {
			return items[i].CreatedAtMs > items[j].CreatedAtMs
		}
		return items[i].ID > items[j].ID
	})
	mans := make([]DatasetManifest, len(m.manifests))
	copy(mans, m.manifests)
	sortManifestsNewestFirst(mans)
	var latest *DatasetManifest
	if len(mans) > 0 {
		cp := mans[0]
		latest = &cp
	}
	var lastCur *CurationAudit
	if m.lastCuration != nil {
		cp := *m.lastCuration
		lastCur = &cp
	}
	return DatasetOverview{
		CapturedTotal:   len(m.captures),
		OptedInCount:    opted,
		TotalBytes:      totalCaptureBytes(m.captures),
		StorageCapBytes: m.storageCapBytesLocked(),
		LocalOnlyCount:  localOnlyCount,
		Items:           items,
		LastCuration:    lastCur,
		LatestManifest:  latest,
		Manifests:       mans,
	}
}

// ExportDataset runs the scrubber using the current policy and writes a new
// local JSONL dataset.
func (m *Manager) ExportDataset(model string) (DatasetManifest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dsID := m.nextIDLocked("ds")
	man, err := ExportCuratedDatasetWithPolicy(m.dir, dsID, model, m.policy, m.captures, m.now().UnixMilli(), 200)
	if err != nil {
		return man, err
	}
	m.manifests = append(m.manifests, man)
	if err := m.saveJSONLocked("manifests.json", m.manifests); err != nil {
		return man, err
	}
	return man, nil
}

// PurgeDataset removes all captured tasks and exported datasets locally.
func (m *Manager) PurgeDataset() error {
	_, err := m.PurgeDatasetRange(PurgeRangeRequest{Range: "all"})
	return err
}

// Preflight runs hardware, quant, and external trainer checks for a candidate run.
func (m *Manager) Preflight(req TrainRequest) PreflightResult {
	m.mu.Lock()
	pol := m.policy
	hw := m.hwProbe()
	m.mu.Unlock()
	return PreflightCheck(req, pol, hw)
}

// Runs returns all recorded training runs (newest first).
func (m *Manager) Runs() []RunRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]RunRecord, len(m.runs))
	copy(out, m.runs)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAtMs > out[j].CreatedAtMs })
	return out
}

// StartRun runs preflight checks and, if allowed and trainer is ready, executes
// the external trainer to produce a new candidate LoRA adapter. Enforces
// post-training retention (purge_after_run / expire_days) when the run completes.
func (m *Manager) StartRun(ctx context.Context, req TrainRequest, datasetID string) (RunRecord, *AdapterRecord, error) {
	m.mu.Lock()
	pol := m.policy
	hw := m.hwProbe()
	tr := m.trainer
	runID := m.nextIDLocked("run")
	nowMs := m.now().UnixMilli()
	if strings.TrimSpace(req.Model) == "" {
		m.mu.Unlock()
		return RunRecord{}, nil, errors.New("missing_model")
	}
	req.RunID = runID
	req.OutputDir = filepath.Join(m.dir, "runs", sanitizeID(runID), "adapter")
	pf := PreflightCheck(req, pol, hw)
	rec := RunRecord{
		ID:          runID,
		Model:       strings.TrimSpace(req.Model),
		DatasetID:   strings.TrimSpace(datasetID),
		BaseQuant:   strings.TrimSpace(req.BaseQuant),
		Status:      "running",
		Preflight:   pf,
		CreatedAtMs: nowMs,
	}
	if !pf.OK {
		rec.Status = "blocked"
		rec.Error = strings.Join(pf.Blockers, ", ")
		rec.CompletedAtMs = nowMs
		m.runs = append(m.runs, rec)
		_ = m.saveJSONLocked("runs.json", m.runs)
		m.mu.Unlock()
		return rec, nil, nil
	}
	// Record the run as "running" while the trainer executes, so readers such
	// as the desktop quit check can see that training is in progress.
	m.runs = append(m.runs, rec)
	_ = m.saveJSONLocked("runs.json", m.runs)
	m.mu.Unlock()

	res, err := tr.Train(ctx, req, pol)

	m.mu.Lock()
	defer m.mu.Unlock()
	// Find the run by id: the slice may have moved meanwhile.
	runIdx := -1
	for i := range m.runs {
		if m.runs[i].ID == runID {
			runIdx = i
			break
		}
	}
	finish := func(r RunRecord) {
		if runIdx >= 0 {
			m.runs[runIdx] = r
		} else {
			m.runs = append(m.runs, r)
		}
	}
	rec.CompletedAtMs = m.now().UnixMilli()
	if err != nil {
		rec.Status = "failed"
		if errors.Is(err, context.Canceled) || (ctx != nil && errors.Is(ctx.Err(), context.Canceled)) {
			rec.Status = "canceled"
		}
		rec.Error = err.Error()
		finish(rec)
		_ = m.saveJSONLocked("runs.json", m.runs)
		return rec, nil, err
	}

	anonLevel := m.policy.AnonymizationLevel
	localOnly := anonLevel == AnonymizationLocalOnlyMinimal
	if rec.DatasetID != "" {
		for _, man := range m.manifests {
			if man.DatasetID == rec.DatasetID {
				if man.AnonymizationLevel != "" {
					anonLevel = man.AnonymizationLevel
				}
				if man.LocalOnly {
					localOnly = true
				}
				break
			}
		}
	}

	ad := m.registerAdapterLocked(AdapterRecord{
		Model:              rec.Model,
		RunID:              rec.ID,
		DatasetID:          rec.DatasetID,
		BaseModelSHA256:    res.BaseModelSHA256,
		BaseQuant:          rec.BaseQuant,
		AdapterSHA256:      res.AdapterSHA256,
		AdapterPath:        res.AdapterPath,
		TrainerName:        res.TrainerName,
		TrainerVersion:     res.TrainerVersion,
		AnonymizationLevel: anonLevel,
		LocalOnly:          localOnly,
		Status:             AdapterStatusCandidate,
	})
	rec.Status = "completed"
	rec.AdapterID = ad.ID
	finish(rec)

	switch m.policy.RetentionMode {
	case RetentionPurgeAfterRun:
		kept := make([]TaskRecord, 0, len(m.captures))
		for _, c := range m.captures {
			if strings.TrimSpace(c.Model) != rec.Model {
				kept = append(kept, c)
			}
		}
		m.captures = kept
		if req.DatasetPath != "" {
			_ = os.Remove(req.DatasetPath)
		}
		if rec.DatasetID != "" {
			_ = os.RemoveAll(filepath.Join(m.dir, "datasets", sanitizeID(rec.DatasetID)))
			keptMans := make([]DatasetManifest, 0, len(m.manifests))
			for _, man := range m.manifests {
				if man.DatasetID != rec.DatasetID {
					keptMans = append(keptMans, man)
				}
			}
			m.manifests = keptMans
		}
		_ = m.saveJSONLocked("captures.json", m.captures)
		_ = m.saveJSONLocked("manifests.json", m.manifests)
	case RetentionExpireDays:
		if m.policy.RetentionDays > 0 {
			cutoff := m.now().Add(-time.Duration(m.policy.RetentionDays) * 24 * time.Hour).UnixMilli()
			kept := make([]TaskRecord, 0, len(m.captures))
			for _, c := range m.captures {
				if c.CreatedAtMs >= cutoff {
					kept = append(kept, c)
				}
			}
			m.captures = kept
			_ = m.saveJSONLocked("captures.json", m.captures)
		}
	}

	_ = m.saveJSONLocked("runs.json", m.runs)
	_ = m.saveJSONLocked("adapters.json", m.adapters)
	return rec, &ad, nil
}

func (m *Manager) registerAdapterLocked(ad AdapterRecord) AdapterRecord {
	if strings.TrimSpace(ad.ID) == "" {
		ad.ID = m.nextIDLocked("lora")
	}
	maxVer := 0
	for _, existing := range m.adapters {
		if existing.Model == ad.Model && existing.Version > maxVer {
			maxVer = existing.Version
		}
	}
	ad.Version = maxVer + 1
	nowMs := m.now().UnixMilli()
	if ad.CreatedAtMs == 0 {
		ad.CreatedAtMs = nowMs
	}
	ad.UpdatedAtMs = nowMs
	if ad.Status == "" {
		ad.Status = AdapterStatusCandidate
	}
	if ad.AnonymizationLevel == "" {
		ad.AnonymizationLevel = m.policy.AnonymizationLevel
	}
	if ad.AnonymizationLevel == AnonymizationLocalOnlyMinimal {
		ad.LocalOnly = true
	}
	m.adapters = append(m.adapters, ad)
	return ad
}

// RegisterAdapter adds a candidate adapter to the registry (and optionally
// evaluates its promotion gate immediately when metrics are supplied).
func (m *Manager) RegisterAdapter(ad AdapterRecord) (AdapterRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.TrimSpace(ad.Model) == "" {
		return AdapterRecord{}, errors.New("missing_model")
	}
	created := m.registerAdapterLocked(ad)
	if created.BaselineMetrics != nil && created.CandidateMetrics != nil {
		idx := len(m.adapters) - 1
		m.applyGateLocked(idx, *created.BaselineMetrics, *created.CandidateMetrics)
		created = m.adapters[idx]
	}
	if err := m.saveJSONLocked("adapters.json", m.adapters); err != nil {
		return created, err
	}
	if err := m.saveJSONLocked("active.json", m.active); err != nil {
		return created, err
	}
	return created, nil
}

// ApplyGateOutcome records Benchmark Lab + Honesty Battery A/B results for an
// adapter and applies the user activation mode (manual_review vs auto_promote_on_pass).
func (m *Manager) ApplyGateOutcome(adapterID string, baseline, candidate MetricSnapshot) (AdapterRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.findAdapterIdxLocked(adapterID)
	if idx < 0 {
		return AdapterRecord{}, errors.New("adapter_not_found")
	}
	m.applyGateLocked(idx, baseline, candidate)
	if err := m.saveJSONLocked("adapters.json", m.adapters); err != nil {
		return m.adapters[idx], err
	}
	if err := m.saveJSONLocked("active.json", m.active); err != nil {
		return m.adapters[idx], err
	}
	return m.adapters[idx], nil
}

func (m *Manager) applyGateLocked(idx int, baseline, candidate MetricSnapshot) {
	ad := &m.adapters[idx]
	bCopy := baseline
	cCopy := candidate
	ad.BaselineMetrics = &bCopy
	ad.CandidateMetrics = &cCopy
	passed, reason, summary := EvaluatePromotionGate(baseline, candidate)
	ad.GatePassed = passed
	ad.GateReason = reason
	ad.PlainEnglishSummary = summary
	ad.UpdatedAtMs = m.now().UnixMilli()

	if !passed {
		ad.Status = AdapterStatusRejected
		return
	}
	if m.policy.ActivationMode == ActivationModeAutoPromote {
		m.activateAdapterLocked(idx)
		return
	}
	ad.Status = AdapterStatusAwaitingReview
}

func (m *Manager) activateAdapterLocked(idx int) {
	ad := &m.adapters[idx]
	prevID := m.active[ad.Model]
	if prevID != "" && prevID != ad.ID {
		if prevIdx := m.findAdapterIdxLocked(prevID); prevIdx >= 0 {
			m.adapters[prevIdx].Status = AdapterStatusRolledBack
			m.adapters[prevIdx].UpdatedAtMs = m.now().UnixMilli()
		}
		ad.PreviousActiveID = prevID
	}
	ad.Status = AdapterStatusActive
	ad.UpdatedAtMs = m.now().UnixMilli()
	m.active[ad.Model] = ad.ID
}

// Promote activates a gate-passed adapter (awaiting_review or rolled_back).
func (m *Manager) Promote(adapterID string) (AdapterRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.findAdapterIdxLocked(adapterID)
	if idx < 0 {
		return AdapterRecord{}, errors.New("adapter_not_found")
	}
	ad := m.adapters[idx]
	if !ad.GatePassed {
		return ad, errors.New("gate_not_passed")
	}
	if ad.Status == AdapterStatusRejected {
		return ad, errors.New("adapter_rejected")
	}
	m.activateAdapterLocked(idx)
	if err := m.saveJSONLocked("adapters.json", m.adapters); err != nil {
		return m.adapters[idx], err
	}
	if err := m.saveJSONLocked("active.json", m.active); err != nil {
		return m.adapters[idx], err
	}
	return m.adapters[idx], nil
}

// Rollback deactivates an active adapter and restores its previous active
// adapter (or plain base model if there was no earlier adapter).
func (m *Manager) Rollback(adapterID string) (AdapterRecord, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.findAdapterIdxLocked(adapterID)
	if idx < 0 {
		return AdapterRecord{}, "", errors.New("adapter_not_found")
	}
	ad := &m.adapters[idx]
	if ad.Status != AdapterStatusActive {
		return *ad, m.active[ad.Model], errors.New("adapter_not_active")
	}
	ad.Status = AdapterStatusRolledBack
	ad.UpdatedAtMs = m.now().UnixMilli()
	restoredID := ""
	if ad.PreviousActiveID != "" {
		if prevIdx := m.findAdapterIdxLocked(ad.PreviousActiveID); prevIdx >= 0 {
			m.adapters[prevIdx].Status = AdapterStatusActive
			m.adapters[prevIdx].UpdatedAtMs = m.now().UnixMilli()
			m.active[ad.Model] = ad.PreviousActiveID
			restoredID = ad.PreviousActiveID
		} else {
			delete(m.active, ad.Model)
		}
	} else {
		delete(m.active, ad.Model)
	}
	if err := m.saveJSONLocked("adapters.json", m.adapters); err != nil {
		return *ad, restoredID, err
	}
	if err := m.saveJSONLocked("active.json", m.active); err != nil {
		return *ad, restoredID, err
	}
	return *ad, restoredID, nil
}

// Adapters returns all registered adapters (newest first) and active map.
func (m *Manager) Adapters() ([]AdapterRecord, map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]AdapterRecord, len(m.adapters))
	copy(out, m.adapters)
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAtMs != out[j].CreatedAtMs {
			return out[i].CreatedAtMs > out[j].CreatedAtMs
		}
		return out[i].Version > out[j].Version
	})
	act := make(map[string]string, len(m.active))
	for k, v := range m.active {
		act[k] = v
	}
	return out, act
}

// Compare returns the side-by-side comparison payload for adapterID.
func (m *Manager) Compare(adapterID string) (ComparisonPayload, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.findAdapterIdxLocked(adapterID)
	if idx < 0 {
		return ComparisonPayload{}, errors.New("adapter_not_found")
	}
	return BuildComparison(m.adapters[idx], m.policy.ActivationMode), nil
}

// ExportCommunityBundle builds a clean local release bundle (model card,
// benchmark card JSON, adapter metadata; zero raw prompts/PII) for a passing,
// non-local-only adapter.
func (m *Manager) ExportCommunityBundle(adapterID string) (CommunityBundle, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.findAdapterIdxLocked(adapterID)
	if idx < 0 {
		return CommunityBundle{}, errors.New("adapter_not_found")
	}
	return GenerateCommunityBundle(m.dir, m.adapters[idx], m.now().UnixMilli())
}

func (m *Manager) findAdapterIdxLocked(id string) int {
	for i := range m.adapters {
		if m.adapters[i].ID == id {
			return i
		}
	}
	return -1
}

// ---------------------------------------------------------------------------
// Private 0700/0600 filesystem helpers with symlink refusal
// ---------------------------------------------------------------------------

func sanitizeID(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "item"
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "item"
	}
	return b.String()
}

func ensurePrivateDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlink_refused")
		}
		if !fi.IsDir() {
			return errors.New("not_a_directory")
		}
		return os.Chmod(dir, 0o700)
	}
	return os.MkdirAll(dir, 0o700)
}

func writePrivateFileAtomic(path string, data []byte) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlink_refused")
		}
	}
	dir := filepath.Dir(path)
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if fi, err := os.Lstat(tmp); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("symlink_refused")
	}
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readPrivateJSON(path string, out any) bool {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}
