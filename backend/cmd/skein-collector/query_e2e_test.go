package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"skeinworks/shim/internal/collector"
)

func TestE2E_RichQueryCLIAndHTTPStats(t *testing.T) {
	stateDir := t.TempDir()
	store, err := collector.OpenStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	f := func(v float64) *float64 { return &v }
	ctx := 32768
	setup := &collector.SetupProfile{ContextLen: &ctx, KVQuant: "q8_0", ExtraFlags: []string{"--moe-cache-fit"}}
	mk := func(card string, cards int, decode float64) []collector.Row {
		rows := make([]collector.Row, 6)
		for i := range rows {
			rows[i] = collector.Row{
				SuiteVersion: "suite-2", Category: "coding", Subtype: "patch", HardwareClass: "mem-24g",
				Day: "2026-12-18", Value: 0.8, ModelID: "qwen4-35b-a3b", Quant: "IQ4_XS",
				CardModel: card, CardCount: cards, Backend: "llama.cpp", BackendVersion: "b13465", Setup: setup,
				DecodeTokS: f(decode), PrefillTokS: f(decode * 9),
				Scores: map[string]float64{"honesty": 0.9, "coding": 0.85, "tool_calling": 0.8, "reasoning": 0.75},
			}
		}
		return rows
	}
	n := 0
	for _, spec := range []struct {
		card  string
		cards int
		count int
		dec   float64
	}{{"RTX-3060-12GB", 2, 7, 68}, {"RTX-4090-24GB", 1, 5, 140}, {"RTX-A6000-48GB", 1, 2, 95}} {
		for i := 0; i < spec.count; i++ {
			n++
			if _, err := store.Ingest(collector.Batch{BatchID: fmt.Sprintf("q-%d", n), SubmittedDay: "2026-12-18", CategoryListVersion: "cats-1", Rows: mk(spec.card, spec.cards, spec.dec)}); err != nil {
				t.Fatal(err)
			}
		}
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"query", "-state", stateDir, "-model", "qwen4-35b-a3b"}, &stdout, &stderr); code != 0 {
		t.Fatalf("query exit %d: %s", code, stderr.String())
	}
	var ms collector.ModelSummary
	if err := json.Unmarshal(stdout.Bytes(), &ms); err != nil {
		t.Fatal(err)
	}
	if len(ms.Cards) != 2 || ms.Cards[0].CardModel != "RTX-3060-12GB" || ms.Cards[0].CardCount != 2 {
		t.Fatalf("public-gated ranking: %+v", ms.Cards)
	}
	if ms.Cards[0].Metrics["decode_tok_s"].Mean != 68 {
		t.Fatalf("decode mean %+v", ms.Cards[0].Metrics["decode_tok_s"])
	}
	for _, d := range []string{"honesty", "coding", "tool_calling", "reasoning"} {
		if ms.Scores[d] == nil {
			t.Fatalf("missing score dim %s", d)
		}
	}
	if len(ms.TopSetups) == 0 || ms.TopSetups[0].Setup == nil || *ms.TopSetups[0].Setup.ContextLen != 32768 {
		t.Fatalf("setup not resolved %+v", ms.TopSetups)
	}

	stdout.Reset()
	if code := run([]string{"query", "-state", stateDir, "-model", "qwen4-35b-a3b", "--include-low-n"}, &stdout, &stderr); code != 0 {
		t.Fatalf("query low-n exit %d: %s", code, stderr.String())
	}
	_ = json.Unmarshal(stdout.Bytes(), &ms)
	if len(ms.Cards) != 3 {
		t.Fatalf("include-low-n cards=%d want 3", len(ms.Cards))
	}

	stdout.Reset()
	if code := run([]string{"query", "-state", stateDir, "-card", "RTX-3060-12GB", "-card-count", "2"}, &stdout, &stderr); code != 0 {
		t.Fatalf("card query exit %d: %s", code, stderr.String())
	}
	var cs collector.CardSummary
	_ = json.Unmarshal(stdout.Bytes(), &cs)
	if len(cs.Models) != 1 || cs.Models[0].ModelID != "qwen4-35b-a3b" || cs.Metrics["prefill_tok_s"] == nil {
		t.Fatalf("card summary %+v", cs)
	}
	if strings.Contains(stdout.String(), "batch_id") {
		t.Fatal("query output leaked batch ids")
	}
}
