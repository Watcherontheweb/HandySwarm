package community

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestG10ScoreTags_TagsPresent(t *testing.T) {
	rows := []ScoreRow{
		{Category: "code", Subtype: "refactor", Score: 4.2},
		{Category: "writing", Subtype: "summary", Score: 3.1},
	}
	tagged, err := TagScores(rows)
	if err != nil {
		t.Fatalf("TagScores: %v", err)
	}
	if len(tagged) != 2 {
		t.Fatalf("TagScores returned %d rows, want 2", len(tagged))
	}
	if tagged[0].Category != "code" || tagged[0].Subtype != "refactor" || tagged[0].Score != 4.2 {
		t.Fatalf("row 0 tags wrong: %+v", tagged[0])
	}
	if tagged[1].Category != "writing" || tagged[1].Subtype != "summary" || tagged[1].Score != 3.1 {
		t.Fatalf("row 1 tags wrong: %+v", tagged[1])
	}
}

func TestG10ScoreTags_StyleSeparate(t *testing.T) {
	rows := []ScoreRow{
		{Category: "code", Subtype: "refactor", Score: 4.2, StyleFit: &StyleFit{Judge: 0.8, RealWorld: 0.6}},
	}
	tagged, err := TagScores(rows)
	if err != nil {
		t.Fatalf("TagScores: %v", err)
	}
	if tagged[0].StyleFit == nil {
		t.Fatal("style figures were dropped from the tagged row")
	}
	if tagged[0].StyleFit.Judge != 0.8 || tagged[0].StyleFit.RealWorld != 0.6 {
		t.Fatalf("style figures wrong: %+v", tagged[0].StyleFit)
	}
	if tagged[0].Category != "code" || tagged[0].Subtype != "refactor" || tagged[0].Score != 4.2 {
		t.Fatal("style figures changed the tags or the score")
	}
	rows[0].StyleFit.Judge = 0.1
	if tagged[0].StyleFit.Judge != 0.8 {
		t.Fatal("tagged row shares the style figure with the source row")
	}
}

func TestG10ScoreTags_OutgoingDrop(t *testing.T) {
	tagged := []TaggedScore{
		{Category: "code", Subtype: "refactor", Score: 4.2, StyleFit: &StyleFit{Judge: 0.8, RealWorld: 0.6}},
		{Category: "writing", Subtype: "summary", Score: 3.1},
	}
	batch, err := BuildOutgoingBatch("suite-1", "cats-1", tagged)
	if err != nil {
		t.Fatalf("BuildOutgoingBatch: %v", err)
	}
	if len(batch.Scores) != 2 {
		t.Fatalf("batch carries %d scores, want 2", len(batch.Scores))
	}
	if batch.Scores[0].Category != "code" || batch.Scores[0].Subtype != "refactor" || batch.Scores[0].Score != 4.2 {
		t.Fatalf("batch score 0 wrong: %+v", batch.Scores[0])
	}
	raw, err := json.Marshal(batch)
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}
	lower := strings.ToLower(string(raw))
	for _, bad := range []string{"style", "judge", "real"} {
		if strings.Contains(lower, bad) {
			t.Fatalf("outgoing batch carries style figure %q: %s", bad, raw)
		}
	}
}

func TestG10ScoreTags_EmptyCategoryRefused(t *testing.T) {
	_, err := TagScores([]ScoreRow{{Category: "", Subtype: "refactor", Score: 1}})
	if !errors.Is(err, ErrEmptyCategory) {
		t.Fatalf("TagScores err = %v, want ErrEmptyCategory", err)
	}
}

func TestG10ScoreTags_OutgoingEmptyCategoryRefused(t *testing.T) {
	_, err := BuildOutgoingBatch("suite-1", "cats-1", []TaggedScore{{Category: "", Subtype: "refactor", Score: 1}})
	if !errors.Is(err, ErrEmptyCategory) {
		t.Fatalf("BuildOutgoingBatch err = %v, want ErrEmptyCategory", err)
	}
}

func TestG10ScoreTags_StyleNotSharedByDefault(t *testing.T) {
	if StyleShared() {
		t.Fatal("style figures are shared, but proposed default O19 does not share them")
	}
}

func TestG10ScoreTags_IncomingStyleSeparate(t *testing.T) {
	raw := []byte(`[{"category":"code","subtype":"refactor","score":4.2,"style_fit":{"judge":0.8,"real_world":0.6}}]`)
	in, err := ParseIncomingScores(raw)
	if err != nil {
		t.Fatalf("ParseIncomingScores: %v", err)
	}
	if len(in) != 1 {
		t.Fatalf("parsed %d rows, want 1", len(in))
	}
	if in[0].Category != "code" || in[0].Subtype != "refactor" || in[0].Score != 4.2 {
		t.Fatalf("incoming row 0 wrong: %+v", in[0])
	}
	if in[0].StyleFit == nil || in[0].StyleFit.Judge != 0.8 || in[0].StyleFit.RealWorld != 0.6 {
		t.Fatalf("incoming style figures wrong: %+v", in[0].StyleFit)
	}
	tagged, err := TagScores([]ScoreRow{in[0].Row()})
	if err != nil {
		t.Fatalf("TagScores: %v", err)
	}
	if tagged[0].Category != "code" || tagged[0].Subtype != "refactor" {
		t.Fatal("incoming style figures changed the tags")
	}
	if tagged[0].StyleFit == nil {
		t.Fatal("incoming style figures were lost")
	}
}

func TestG10ScoreTags_IncomingUnknownFieldRefused(t *testing.T) {
	raw := []byte(`[{"category":"code","subtype":"refactor","score":4.2,"owner":"node-a"}]`)
	if _, err := ParseIncomingScores(raw); err == nil {
		t.Fatal("ParseIncomingScores accepted an unknown field")
	}
}

func TestG10ScoreTags_IncomingStyleNeverReachesBatch(t *testing.T) {
	raw := []byte(`[{"category":"code","subtype":"refactor","score":4.2,"style_fit":{"judge":0.8,"real_world":0.6}}]`)
	in, err := ParseIncomingScores(raw)
	if err != nil {
		t.Fatalf("ParseIncomingScores: %v", err)
	}
	rows := make([]ScoreRow, 0, len(in))
	for _, s := range in {
		rows = append(rows, s.Row())
	}
	tagged, err := TagScores(rows)
	if err != nil {
		t.Fatalf("TagScores: %v", err)
	}
	batch, err := BuildOutgoingBatch("suite-1", "cats-1", tagged)
	if err != nil {
		t.Fatalf("BuildOutgoingBatch: %v", err)
	}
	out, err := json.Marshal(batch)
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}
	lower := strings.ToLower(string(out))
	for _, bad := range []string{"style", "judge", "real"} {
		if strings.Contains(lower, bad) {
			t.Fatalf("incoming style figure %q reached the batch: %s", bad, out)
		}
	}
}
