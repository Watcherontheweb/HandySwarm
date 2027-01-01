package collector

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func f64(v float64) *float64 { return &v }
func iptr(v int) *int        { return &v }
func bptr(v bool) *bool      { return &v }

func richRow(day, model, quant, card string, cards int, decode float64, setup *SetupProfile, scores map[string]float64) Row {
	return Row{
		SuiteVersion: "suite-2", Category: "coding", Subtype: "patch", HardwareClass: "mem-24g",
		Day: day, Value: 0.8,
		ModelID: model, Quant: quant, CardModel: card, CardCount: cards,
		VRAMTotalGB: 12 * cards, RAMTierGB: 64, CPUArch: "x86_64", OSFamily: "linux",
		Backend: "llama.cpp", BackendVersion: "b13465", Setup: setup,
		DecodeTokS: f64(decode), PrefillTokS: f64(decode * 10), TTFTMs: f64(250),
		VRAMUsedMiB: f64(11000), RAMUsedMiB: f64(8000),
		Scores: scores,
	}
}

func richBatch(id, day string, rows []Row) Batch {
	return Batch{BatchID: id, SubmittedDay: day, CategoryListVersion: "cats-1", Rows: rows}
}

func repeat(r Row, n int) []Row {
	out := make([]Row, n)
	for i := range out {
		out[i] = r
	}
	return out
}

func decodeErr(t *testing.T, raw string) error {
	t.Helper()
	_, err := DecodeBatch([]byte(raw))
	if err != nil {
		return err
	}
	var b Batch
	_ = json.Unmarshal([]byte(raw), &b)
	return ValidateBatch(b)
}

func TestRich_OptionalFieldsDecodeAndLegacyStillWorks(t *testing.T) {
	raw := `{"batch_id":"r1","submitted_day":"2026-12-18","category_list_version":"cats-1","rows":[
	{"suite_version":"suite-2","category":"coding","subtype":"patch","hardware_class":"mem-24g","day":"2026-12-18","value":0.8,
	 "model_id":"qwen4-35b-a3b","quant":"IQ4_XS","card_model":"RTX-3060-12GB","card_count":2,"vram_total_gb":24,"ram_tier_gb":64,
	 "cpu_arch":"x86_64","os_family":"linux","backend":"llama.cpp","backend_version":"b13465",
	 "setup":{"context_len":32768,"kv_quant":"q8_0","flash_attn":true,"mtp_draft_tokens":2,"gpu_layers":99,"batch_size":2048,"ubatch_size":512,"spec_type":"draft-mtp","moe_cache_mib":4096,"threads_tier":"t8","np_slots":2,"extra_flags":["--moe-cache-fit"]},
	 "decode_tok_s":71.5,"prefill_tok_s":900,"ttft_ms":210,"vram_used_mib":21000,"ram_used_mib":9000,
	 "quality_score":0.9,"honesty_score":0.95,
	 "scores":{"coding":0.88,"tool_calling":0.8,"instruction_following":0.91,"reasoning":0.77,"long_context":0.7,"abstention":0.85,"sycophancy_resistance":0.9,"math":0.8,"writing":0.86,"safety_calibration":0.93,"future_dimension_2030":0.5}},
	{"suite_version":"suite-2","category":"coding","subtype":"patch","hardware_class":"mem-24g","day":"2026-12-18","value":0.8},
	{"suite_version":"suite-2","category":"coding","subtype":"patch","hardware_class":"mem-24g","day":"2026-12-18","value":0.8},
	{"suite_version":"suite-2","category":"coding","subtype":"patch","hardware_class":"mem-24g","day":"2026-12-18","value":0.8},
	{"suite_version":"suite-2","category":"coding","subtype":"patch","hardware_class":"mem-24g","day":"2026-12-18","value":0.8}]}`
	b, err := DecodeBatch([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeBatch rich: %v", err)
	}
	if err := ValidateBatch(b); err != nil {
		t.Fatalf("ValidateBatch rich: %v", err)
	}
	if b.Rows[0].ModelID != "qwen4-35b-a3b" || b.Rows[0].Setup == nil || *b.Rows[0].Setup.ContextLen != 32768 {
		t.Fatalf("rich fields not decoded: %+v", b.Rows[0])
	}
	sc := RowScores(b.Rows[0])
	if len(sc) != 13 || sc["quality"] != 0.9 || sc["honesty"] != 0.95 || sc["tool_calling"] != 0.8 {
		t.Fatalf("scores not folded: %v", sc)
	}
	if b.Rows[1].ModelID != "" || b.Rows[1].Setup != nil {
		t.Fatal("legacy row gained rich fields")
	}
}

func TestRich_RejectsForbiddenAndUnknownInsideSetupAndScores(t *testing.T) {
	mk := func(extra string) string {
		return `{"batch_id":"r2","submitted_day":"2026-12-18","category_list_version":"cats-1","rows":[
		{"suite_version":"s","category":"c","subtype":"t","hardware_class":"h","day":"2026-12-18","value":1,` + extra + `},
		{"suite_version":"s","category":"c","subtype":"t","hardware_class":"h","day":"2026-12-18","value":1},
		{"suite_version":"s","category":"c","subtype":"t","hardware_class":"h","day":"2026-12-18","value":1},
		{"suite_version":"s","category":"c","subtype":"t","hardware_class":"h","day":"2026-12-18","value":1},
		{"suite_version":"s","category":"c","subtype":"t","hardware_class":"h","day":"2026-12-18","value":1}]}`
	}
	cases := []struct {
		name, extra string
		want        error
	}{
		{"setup hostname", `"setup":{"hostname":"x"}`, ErrForbiddenField},
		{"setup ip", `"setup":{"ip":"192.0.2.9"}`, ErrForbiddenField},
		{"setup path", `"setup":{"path":"/x"}`, ErrForbiddenField},
		{"setup unknown", `"setup":{"tensor_split":"1"}`, ErrUnknownField},
		{"scores forbidden", `"scores":{"serial":1}`, ErrForbiddenField},
		{"scores bad name", `"scores":{"Bad-Name":1}`, ErrBadTelemetry},
		{"row unknown", `"gpu_uuid":"x"`, ErrUnknownField},
		{"row device_id", `"device_id":"x"`, ErrForbiddenField},
		{"model path", `"model_id":"/srv/models/x.gguf"`, ErrBadTelemetry},
		{"extra flag path", `"setup":{"extra_flags":["/tmp/x"]}`, ErrBadTelemetry},
		{"bad cpu", `"cpu_arch":"sparc"`, ErrBadTelemetry},
		{"negative speed", `"decode_tok_s":-1`, ErrBadTelemetry},
	}
	for _, c := range cases {
		err := decodeErr(t, mk(c.extra))
		if !errors.Is(err, c.want) {
			t.Errorf("%s: err=%v, want %v", c.name, err, c.want)
		}
	}
}

func TestRich_SetupDedupMultiMetricAndMonthly(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	setupA := &SetupProfile{ContextLen: iptr(32768), KVQuant: "q8_0", FlashAttn: bptr(true), ExtraFlags: []string{"--moe-cache-fit"}}
	setupB := &SetupProfile{ContextLen: iptr(8192), KVQuant: "f16"}

	// 6 batches on card RTX-3060 x2 with setup A, across two months.
	for i := 0; i < 6; i++ {
		day := "2026-11-10"
		if i >= 3 {
			day = "2026-12-10"
		}
		rows := repeat(richRow(day, "model-x", "IQ4_XS", "RTX-3060-12GB", 2, 70+float64(i), setupA,
			map[string]float64{"coding": 0.8, "tool_calling": 0.7, "honesty": 0.9, "reasoning": 0.75}), 5)
		if _, err := s.Ingest(richBatch(fmt.Sprintf("a-%d", i), day, rows)); err != nil {
			t.Fatalf("ingest a-%d: %v", i, err)
		}
	}
	// 2 batches on a single RTX-4090 with setup B.
	for i := 0; i < 2; i++ {
		rows := repeat(richRow("2026-12-12", "model-x", "Q4_K_M", "RTX-4090-24GB", 1, 120, setupB,
			map[string]float64{"coding": 0.85}), 5)
		if _, err := s.Ingest(richBatch(fmt.Sprintf("b-%d", i), "2026-12-12", rows)); err != nil {
			t.Fatalf("ingest b-%d: %v", i, err)
		}
	}
	// 5 legacy batches without rich fields.
	for i := 0; i < 5; i++ {
		if _, err := s.Ingest(makeTestBatch(fmt.Sprintf("l-%d", i), "2026-12-13", "mem-8g", "chat", "qa", []float64{0.5, 0.5, 0.5, 0.5, 0.5})); err != nil {
			t.Fatalf("legacy ingest: %v", err)
		}
	}

	if got := s.SetupProfileCount(); got != 2 {
		t.Fatalf("setup profiles=%d, want 2 (deduplicated)", got)
	}
	if got := s.BucketCount(); got != 3 {
		t.Fatalf("buckets=%d, want 3", got)
	}
	for _, b := range s.buckets {
		if b.CardModel == "RTX-3060-12GB" {
			if b.BatchCount != 6 || b.Metrics["decode_tok_s"].Count != 30 {
				t.Fatalf("3060 bucket batches=%d decode n=%d", b.BatchCount, b.Metrics["decode_tok_s"].Count)
			}
			if len(b.Scores) != 4 {
				t.Fatalf("score dims=%d, want 4", len(b.Scores))
			}
			if len(b.Monthly) != 2 || b.Monthly["2026-11"].Batches != 3 || b.Monthly["2026-12"].Batches != 3 {
				t.Fatalf("monthly rollup wrong: %+v", b.Monthly)
			}
			if b.FirstDay != "2026-11-10" || b.LastDay != "2026-12-10" {
				t.Fatalf("first/last day %s %s", b.FirstDay, b.LastDay)
			}
		}
	}

	// Model query: public (Sybil-gated) hides the 2-batch 4090 bucket.
	ms := s.QueryModel("model-x", QueryOptions{})
	if len(ms.Cards) != 1 || ms.Cards[0].CardModel != "RTX-3060-12GB" || ms.Cards[0].CardCount != 2 {
		t.Fatalf("most common card: %+v", ms.Cards)
	}
	if d := ms.Cards[0].Metrics["decode_tok_s"]; d == nil || d.Mean < 70 || d.Mean > 75 || d.Median == 0 {
		t.Fatalf("decode summary: %+v", d)
	}
	for _, dim := range []string{"coding", "tool_calling", "honesty", "reasoning"} {
		if ms.Scores[dim] == nil {
			t.Fatalf("model summary missing score dimension %s", dim)
		}
	}
	if len(ms.TopSetups) == 0 || ms.TopSetups[0].Setup == nil || *ms.TopSetups[0].Setup.ContextLen != 32768 {
		t.Fatalf("top setup not resolved: %+v", ms.TopSetups)
	}
	if len(ms.MonthlyTrend) != 2 || ms.MonthlyTrend[0].Month != "2026-11" || ms.MonthlyTrend[0].MeanScores["coding"] == 0 {
		t.Fatalf("monthly trend: %+v", ms.MonthlyTrend)
	}

	// Operator CLI mode includes low-n buckets.
	all := s.QueryModel("MODEL-X", QueryOptions{IncludeLowN: true})
	if len(all.Cards) != 2 {
		t.Fatalf("include-low-n cards=%d, want 2", len(all.Cards))
	}

	cs := s.QueryCard("RTX-4090-24GB", QueryOptions{IncludeLowN: true, CardCount: 1})
	if len(cs.Models) != 1 || cs.Models[0].ModelID != "model-x" || cs.Models[0].Quant != "Q4_K_M" {
		t.Fatalf("card summary: %+v", cs.Models)
	}
	if cs.Metrics["decode_tok_s"] == nil || cs.Metrics["prefill_tok_s"] == nil {
		t.Fatalf("card speeds missing: %+v", cs.Metrics)
	}

	// Reload keeps rich state.
	dir := s.dir
	re, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if re.BucketCount() != 3 || re.SetupProfileCount() != 2 {
		t.Fatalf("reload buckets=%d setups=%d", re.BucketCount(), re.SetupProfileCount())
	}
}

func TestRich_HTTPStatsSybilGatedAndNoIPLeak(t *testing.T) {
	s, _ := OpenStore("")
	for i := 0; i < 5; i++ {
		rows := repeat(richRow("2026-12-10", "model-y", "MXFP4", "RTX-3060-12GB", 2, 30, nil, map[string]float64{"honesty": 0.9, "writing": 0.8}), 5)
		_, _ = s.Ingest(richBatch(fmt.Sprintf("y-%d", i), "2026-12-10", rows))
	}
	rows := repeat(richRow("2026-12-10", "model-y", "MXFP4", "RARE-CARD", 1, 30, nil, nil), 5)
	_, _ = s.Ingest(richBatch("rare", "2026-12-10", rows))

	srv := NewServer(s, nil, nil)
	h := srv.Handler()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/stats/model?model=model-y", nil)
	req.RemoteAddr = "192.0.2.44:1234"
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("stats status %d", rec.Code)
	}
	var ms ModelSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &ms); err != nil {
		t.Fatal(err)
	}
	if len(ms.Cards) != 1 || ms.Cards[0].CardModel != "RTX-3060-12GB" {
		t.Fatalf("public stats not Sybil-gated: %+v", ms.Cards)
	}
	if ms.Scores["writing"] == nil || ms.Scores["honesty"] == nil {
		t.Fatalf("scores missing: %+v", ms.Scores)
	}
	if strings.Contains(rec.Body.String(), "192.0.2.44") {
		t.Fatal("stats leaked IP")
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/stats/card?card=RTX-3060-12GB&count=2", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "model-y") {
		t.Fatalf("card stats %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/stats/model", nil))
	if rec.Code != 400 {
		t.Fatalf("missing model status %d", rec.Code)
	}
}

func TestRich_MeasureFootprint(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenStore(dir)
	setups := []*SetupProfile{
		{ContextLen: iptr(32768), KVQuant: "q8_0", FlashAttn: bptr(true), MTPDraftTokens: iptr(2), GPULayers: iptr(99), BatchSize: iptr(2048), UBatchSize: iptr(512), SpecType: "draft-mtp", MoECacheMiB: iptr(4096), ThreadsTier: "t8", NPSlots: iptr(2), ExtraFlags: []string{"--moe-cache-fit"}},
		{ContextLen: iptr(8192), KVQuant: "f16", FlashAttn: bptr(false)},
		{ContextLen: iptr(131072), KVQuant: "q4_0", FlashAttn: bptr(true)},
	}
	cards := []string{"RTX-3060-12GB", "RTX-4090-24GB", "RTX-A6000-48GB", "RX-7900-XTX"}
	models := []string{"qwen4-35b-a3b", "nemochonk-nano", "model-c", "model-d", "model-e"}
	dims := []string{"quality", "honesty", "coding", "tool_calling", "instruction_following", "reasoning", "long_context", "abstention", "sycophancy_resistance", "math", "writing", "safety_calibration"}
	months := []string{"2026-07", "2026-08", "2026-09", "2026-10", "2026-11", "2026-12"}
	const target = 500
	made := 0
	batch := 0
	for made < target {
		rows := []Row{}
		for j := 0; j < 10 && made < target; j++ {
			idx := made
			card := cards[idx%len(cards)]
			model := models[(idx/len(cards))%len(models)]
			quant := []string{"IQ4_XS", "IQ2_M", "Q4_K_M", "MXFP4", "Q5_K_M", "Q6_K", "Q8_0"}[(idx/4)%7]
			setup := setups[(idx/3)%len(setups)]
			cat := fmt.Sprintf("cat-%d", idx%5)
			for m, mo := range months {
				sc := map[string]float64{}
				for d, name := range dims {
					sc[name] = 0.5 + 0.01*float64((d+m+idx)%40)
				}
				r := richRow(mo+"-15", model, quant, card, 1+(idx%2), 40+float64(idx%30)+0.37*float64(m), setup, sc)
				r.Category = cat
				r.Subtype = fmt.Sprintf("sub-%d", idx)
				for k := 0; k < 14; k++ {
					rows = append(rows, r)
				}
			}
			made++
		}
		batch++
		b := richBatch(fmt.Sprintf("fp-%d", batch), "2026-12-18", rows)
		if _, err := s.Ingest(b); err != nil {
			t.Fatalf("ingest: %v", err)
		}
	}
	st := s.Stats()
	per := float64(st.DiskBytes) / float64(st.Buckets)
	t.Logf("rich footprint: buckets=%d setups=%d disk_bytes=%d bytes_per_bucket=%.0f proj_10k=%.1fMB proj_50k=%.1fMB proj_250k=%.1fMB",
		st.Buckets, st.SetupProfiles, st.DiskBytes, per, per*10000/(1<<20), per*50000/(1<<20), per*250000/(1<<20))
	if st.Buckets < target {
		t.Fatalf("buckets=%d want >=%d", st.Buckets, target)
	}
}
