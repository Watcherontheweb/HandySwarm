package collector

import (
	"math"
	"sort"
	"strings"
)

// QueryOptions tunes a model or card summary query.
type QueryOptions struct {
	// IncludeLowN includes buckets backed by fewer than MinBatches distinct
	// batches. Only the local operator CLI may set this; public HTTP queries
	// are always Sybil-gated.
	IncludeLowN bool
	// CardCount, when > 0, restricts a card summary to that card count.
	CardCount int
	// TopN bounds ranked lists (default 10).
	TopN int
}

// MetricSummary is the published summary of one metric or score dimension.
type MetricSummary struct {
	Count         uint64  `json:"count"`
	Mean          float64 `json:"mean"`
	Median        float64 `json:"median"`
	P10           float64 `json:"p10"`
	P90           float64 `json:"p90"`
	Min           float64 `json:"min"`
	Max           float64 `json:"max"`
	TrimmedMedian float64 `json:"trimmed_median"`
	TrimmedCount  int     `json:"trimmed_count"`
}

// GroupSummary is one ranked group (a card for a model, or a model for a card).
type GroupSummary struct {
	CardModel string                    `json:"card_model,omitempty"`
	CardCount int                       `json:"card_count,omitempty"`
	ModelID   string                    `json:"model_id,omitempty"`
	Quant     string                    `json:"quant,omitempty"`
	Batches   uint64                    `json:"batches"`
	Samples   uint64                    `json:"samples"`
	SharePct  float64                   `json:"share_pct"`
	Metrics   map[string]*MetricSummary `json:"metrics"`
	Scores    map[string]*MetricSummary `json:"scores"`
	LowN      bool                      `json:"low_n,omitempty"`
}

// SetupSummary is one working setup with its full resolved parameters.
type SetupSummary struct {
	SetupProfileID string        `json:"setup_profile_id,omitempty"`
	Setup          *SetupProfile `json:"setup,omitempty"`
	Backend        string        `json:"backend,omitempty"`
	BackendVersion string        `json:"backend_version,omitempty"`
	Quant          string        `json:"quant,omitempty"`
	CardModel      string        `json:"card_model,omitempty"`
	CardCount      int           `json:"card_count,omitempty"`
	Batches        uint64        `json:"batches"`
	Samples        uint64        `json:"samples"`
	SharePct       float64       `json:"share_pct"`
}

// MonthSummary is one coarse monthly trend point.
type MonthSummary struct {
	Month       string             `json:"month"`
	Samples     uint64             `json:"samples"`
	Batches     uint64             `json:"batches"`
	MeanDecode  *float64           `json:"mean_decode_tok_s,omitempty"`
	MeanPrefill *float64           `json:"mean_prefill_tok_s,omitempty"`
	MeanScores  map[string]float64 `json:"mean_scores,omitempty"`
}

// ModelSummary answers "most common card used to run model X" with speeds,
// setups, quant breakdown and trends.
type ModelSummary struct {
	ModelID      string                    `json:"model_id"`
	IncludeLowN  bool                      `json:"include_low_n"`
	Buckets      int                       `json:"buckets"`
	TotalBatches uint64                    `json:"total_batches"`
	TotalSamples uint64                    `json:"total_samples"`
	Metrics      map[string]*MetricSummary `json:"metrics"`
	Scores       map[string]*MetricSummary `json:"scores"`
	Cards        []GroupSummary            `json:"cards"`
	Quants       []GroupSummary            `json:"quants"`
	TopSetups    []SetupSummary            `json:"top_setups"`
	MonthlyTrend []MonthSummary            `json:"monthly_trend"`
}

// CardSummary answers which models and quants run on a card.
type CardSummary struct {
	CardModel    string                    `json:"card_model"`
	CardCount    int                       `json:"card_count,omitempty"`
	IncludeLowN  bool                      `json:"include_low_n"`
	Buckets      int                       `json:"buckets"`
	TotalBatches uint64                    `json:"total_batches"`
	TotalSamples uint64                    `json:"total_samples"`
	Metrics      map[string]*MetricSummary `json:"metrics"`
	Scores       map[string]*MetricSummary `json:"scores"`
	Models       []GroupSummary            `json:"models"`
	TopSetups    []SetupSummary            `json:"top_setups"`
	MonthlyTrend []MonthSummary            `json:"monthly_trend"`
}

// metricAcc merges MetricStats across buckets (count-weighted mean, pooled reservoir).
type metricAcc struct {
	count    uint64
	meanSum  float64
	min, max float64
	sample   []float64
}

func (a *metricAcc) add(m *MetricStats) {
	if m == nil || m.Count == 0 {
		return
	}
	if a.count == 0 {
		a.min, a.max = m.Min, m.Max
	}
	a.count += m.Count
	a.meanSum += m.Mean * float64(m.Count)
	if m.Min < a.min {
		a.min = m.Min
	}
	if m.Max > a.max {
		a.max = m.Max
	}
	a.sample = append(a.sample, m.Sample...)
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	pos := p * float64(len(sorted)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return sorted[lo]
	}
	frac := pos - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}

func round4(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*10000) / 10000
}

func (a *metricAcc) summary() *MetricSummary {
	if a == nil || a.count == 0 {
		return nil
	}
	s := append([]float64(nil), a.sample...)
	sort.Float64s(s)
	kept, _ := dropOutliers(s)
	return &MetricSummary{
		Count:         a.count,
		Mean:          round4(a.meanSum / float64(a.count)),
		Median:        round4(Median(s)),
		P10:           round4(percentile(s, 0.10)),
		P90:           round4(percentile(s, 0.90)),
		Min:           round4(a.min),
		Max:           round4(a.max),
		TrimmedMedian: round4(Median(kept)),
		TrimmedCount:  len(kept),
	}
}

type groupAcc struct {
	card      string
	cardCount int
	model     string
	quant     string
	batchAcc  distinctBatchAcc
	samples   uint64
	metrics   map[string]*metricAcc
	scores    map[string]*metricAcc
}

func addMetric(dst map[string]*metricAcc, name string, m *MetricStats) {
	if m == nil || m.Count == 0 {
		return
	}
	a := dst[name]
	if a == nil {
		a = &metricAcc{}
		dst[name] = a
	}
	a.add(m)
}

func addBucket(metrics, scores map[string]*metricAcc, b *BucketRecord) {
	addMetric(metrics, "value", b.valueStats())
	for _, n := range coreMetricNames {
		addMetric(metrics, n, b.Metrics[n])
	}
	for n, m := range b.Scores {
		addMetric(scores, n, m)
	}
}

func summarize(acc map[string]*metricAcc) map[string]*MetricSummary {
	out := map[string]*MetricSummary{}
	for k, a := range acc {
		if s := a.summary(); s != nil {
			out[k] = s
		}
	}
	return out
}

type monthAcc struct {
	samples, batches      uint64
	decodeSum, prefillSum float64
	decodeN, prefillN     uint64
	scoreSum              map[string]float64
	scoreN                map[string]uint64
}

func addMonth(dst map[string]*monthAcc, b *BucketRecord) {
	for m, mr := range b.Monthly {
		a := dst[m]
		if a == nil {
			a = &monthAcc{scoreSum: map[string]float64{}, scoreN: map[string]uint64{}}
			dst[m] = a
		}
		a.samples += mr.Count
		a.batches += mr.Batches
		a.decodeSum += mr.DecodeSum
		a.decodeN += mr.DecodeN
		a.prefillSum += mr.PrefillSum
		a.prefillN += mr.PrefillN
		for k, v := range mr.ScoreSum {
			a.scoreSum[k] += v
			a.scoreN[k] += mr.ScoreN[k]
		}
	}
}

func monthSeries(dst map[string]*monthAcc) []MonthSummary {
	keys := make([]string, 0, len(dst))
	for k := range dst {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]MonthSummary, 0, len(keys))
	for _, k := range keys {
		a := dst[k]
		ms := MonthSummary{Month: k, Samples: a.samples, Batches: a.batches}
		if a.decodeN > 0 {
			v := round4(a.decodeSum / float64(a.decodeN))
			ms.MeanDecode = &v
		}
		if a.prefillN > 0 {
			v := round4(a.prefillSum / float64(a.prefillN))
			ms.MeanPrefill = &v
		}
		if len(a.scoreSum) > 0 {
			ms.MeanScores = map[string]float64{}
			for k, v := range a.scoreSum {
				if a.scoreN[k] > 0 {
					ms.MeanScores[k] = round4(v / float64(a.scoreN[k]))
				}
			}
		}
		out = append(out, ms)
	}
	return out
}

func topN(opts QueryOptions) int {
	if opts.TopN > 0 {
		return opts.TopN
	}
	return 10
}

func rankGroups(groups map[string]*groupAcc, total uint64, n int) []GroupSummary {
	out := make([]GroupSummary, 0, len(groups))
	for _, g := range groups {
		bc := g.batchAcc.count()
		gs := GroupSummary{
			CardModel: g.card, CardCount: g.cardCount, ModelID: g.model, Quant: g.quant,
			Batches: bc, Samples: g.samples,
			Metrics: summarize(g.metrics), Scores: summarize(g.scores),
			LowN: bc < uint64(MinBatches),
		}
		if total > 0 {
			gs.SharePct = round4(100 * float64(bc) / float64(total))
		}
		out = append(out, gs)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Batches != out[j].Batches {
			return out[i].Batches > out[j].Batches
		}
		if out[i].Samples != out[j].Samples {
			return out[i].Samples > out[j].Samples
		}
		a := out[i].CardModel + out[i].ModelID + out[i].Quant
		b := out[j].CardModel + out[j].ModelID + out[j].Quant
		if a != b {
			return a < b
		}
		return out[i].CardCount < out[j].CardCount
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (s *Store) setupsFor(buckets []*BucketRecord, total uint64, n int) []SetupSummary {
	type sa struct {
		b        *BucketRecord
		batchAcc distinctBatchAcc
		samples  uint64
	}
	m := map[string]*sa{}
	for _, b := range buckets {
		k := b.SetupProfileID + "|" + b.Backend + "|" + b.BackendVersion + "|" + b.Quant + "|" + b.CardModel
		a := m[k]
		if a == nil {
			a = &sa{b: b, batchAcc: newDistinctBatchAcc()}
			m[k] = a
		}
		a.batchAcc.add(b)
		a.samples += b.Count
	}
	out := make([]SetupSummary, 0, len(m))
	for _, a := range m {
		bc := a.batchAcc.count()
		ss := SetupSummary{
			SetupProfileID: a.b.SetupProfileID, Backend: a.b.Backend, BackendVersion: a.b.BackendVersion,
			Quant: a.b.Quant, CardModel: a.b.CardModel, CardCount: a.b.CardCount,
			Batches: bc, Samples: a.samples,
		}
		if p, ok := s.setups[a.b.SetupProfileID]; ok && a.b.SetupProfileID != "" {
			cp := p
			ss.Setup = &cp
		}
		if total > 0 {
			ss.SharePct = round4(100 * float64(bc) / float64(total))
		}
		out = append(out, ss)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Batches != out[j].Batches {
			return out[i].Batches > out[j].Batches
		}
		if out[i].Samples != out[j].Samples {
			return out[i].Samples > out[j].Samples
		}
		return out[i].SetupProfileID+out[i].Backend < out[j].SetupProfileID+out[j].Backend
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func eligible(b *BucketRecord, opts QueryOptions) bool {
	return opts.IncludeLowN || b.BatchCount >= uint64(MinBatches)
}

// QueryModel returns the model summary for modelID (case-insensitive).
func (s *Store) QueryModel(modelID string, opts QueryOptions) ModelSummary {
	want := strings.ToLower(strings.TrimSpace(modelID))
	s.mu.RLock()
	defer s.mu.RUnlock()

	res := ModelSummary{ModelID: strings.TrimSpace(modelID), IncludeLowN: opts.IncludeLowN}
	metrics := map[string]*metricAcc{}
	scores := map[string]*metricAcc{}
	cards := map[string]*groupAcc{}
	quants := map[string]*groupAcc{}
	months := map[string]*monthAcc{}
	totalBatches := newDistinctBatchAcc()
	var picked []*BucketRecord

	for _, b := range s.buckets {
		if b.ModelID == "" || strings.ToLower(b.ModelID) != want || !eligible(b, opts) {
			continue
		}
		picked = append(picked, b)
		res.Buckets++
		totalBatches.add(b)
		res.TotalSamples += b.Count
		addBucket(metrics, scores, b)
		addMonth(months, b)

		ck := b.CardModel + "|" + string(rune(b.CardCount))
		g := cards[ck]
		if g == nil {
			g = &groupAcc{card: b.CardModel, cardCount: b.CardCount, batchAcc: newDistinctBatchAcc(), metrics: map[string]*metricAcc{}, scores: map[string]*metricAcc{}}
			cards[ck] = g
		}
		g.batchAcc.add(b)
		g.samples += b.Count
		addBucket(g.metrics, g.scores, b)

		q := quants[b.Quant]
		if q == nil {
			q = &groupAcc{quant: b.Quant, batchAcc: newDistinctBatchAcc(), metrics: map[string]*metricAcc{}, scores: map[string]*metricAcc{}}
			quants[b.Quant] = q
		}
		q.batchAcc.add(b)
		q.samples += b.Count
		addBucket(q.metrics, q.scores, b)
	}
	res.TotalBatches = totalBatches.count()
	n := topN(opts)
	res.Metrics = summarize(metrics)
	res.Scores = summarize(scores)
	res.Cards = rankGroups(cards, res.TotalBatches, n)
	res.Quants = rankGroups(quants, res.TotalBatches, n)
	res.TopSetups = s.setupsFor(picked, res.TotalBatches, n)
	res.MonthlyTrend = monthSeries(months)
	return res
}

// QueryCard returns the card summary for cardModel (case-insensitive),
// optionally restricted to opts.CardCount.
func (s *Store) QueryCard(cardModel string, opts QueryOptions) CardSummary {
	want := strings.ToLower(strings.TrimSpace(cardModel))
	s.mu.RLock()
	defer s.mu.RUnlock()

	res := CardSummary{CardModel: strings.TrimSpace(cardModel), CardCount: opts.CardCount, IncludeLowN: opts.IncludeLowN}
	metrics := map[string]*metricAcc{}
	scores := map[string]*metricAcc{}
	models := map[string]*groupAcc{}
	months := map[string]*monthAcc{}
	totalBatches := newDistinctBatchAcc()
	var picked []*BucketRecord

	for _, b := range s.buckets {
		if b.CardModel == "" || strings.ToLower(b.CardModel) != want || !eligible(b, opts) {
			continue
		}
		if opts.CardCount > 0 && b.CardCount != opts.CardCount {
			continue
		}
		picked = append(picked, b)
		res.Buckets++
		totalBatches.add(b)
		res.TotalSamples += b.Count
		addBucket(metrics, scores, b)
		addMonth(months, b)

		mk := b.ModelID + "|" + b.Quant
		g := models[mk]
		if g == nil {
			g = &groupAcc{model: b.ModelID, quant: b.Quant, batchAcc: newDistinctBatchAcc(), metrics: map[string]*metricAcc{}, scores: map[string]*metricAcc{}}
			models[mk] = g
		}
		g.batchAcc.add(b)
		g.samples += b.Count
		addBucket(g.metrics, g.scores, b)
	}
	res.TotalBatches = totalBatches.count()
	n := topN(opts)
	res.Metrics = summarize(metrics)
	res.Scores = summarize(scores)
	res.Models = rankGroups(models, res.TotalBatches, n)
	res.TopSetups = s.setupsFor(picked, res.TotalBatches, n)
	res.MonthlyTrend = monthSeries(months)
	return res
}
