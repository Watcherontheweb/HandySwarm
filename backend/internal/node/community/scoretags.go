package community

import (
	"bytes"
	"encoding/json"
	"errors"
)

// ErrEmptyCategory refuses a shared score row that carries no category tag.
// Default deny: a score without a category is never tagged or shared.
var ErrEmptyCategory = errors.New("community: a shared score needs a category tag")

// StyleFit holds style-fit figures. Style figures are kept apart from
// correctness: they never change a score's category or subtype tags, and
// under the proposed default O19 they are not shared, so the outgoing
// builder drops them. Incoming files may carry them as separate fields.
type StyleFit struct {
	Judge     float64 `json:"judge"`
	RealWorld float64 `json:"real_world"`
}

// ScoreRow is one shared score as it arrives, with its category and subtype
// tags and optional style-fit figures carried as separate fields.
type ScoreRow struct {
	Category string
	Subtype  string
	Score    float64
	StyleFit *StyleFit
}

// TaggedScore is a shared score with its category and subtype tags attached.
// StyleFit is a separate field and is never part of correctness.
type TaggedScore struct {
	Category string
	Subtype  string
	Score    float64
	StyleFit *StyleFit
}

// TagScores attaches the category and subtype tags to each shared score and
// keeps any style-fit figures as separate fields. Style figures never change
// the tags or the score. A row with no category is refused.
//
// The next Gate 10 slice wires this into the node's share path; until then
// it is reachable from this package's tests and callers.
func TagScores(rows []ScoreRow) ([]TaggedScore, error) {
	out := make([]TaggedScore, 0, len(rows))
	for _, r := range rows {
		if r.Category == "" {
			return nil, ErrEmptyCategory
		}
		out = append(out, TaggedScore{
			Category: r.Category,
			Subtype:  r.Subtype,
			Score:    r.Score,
			StyleFit: cloneStyleFit(r.StyleFit),
		})
	}
	return out, nil
}

func cloneStyleFit(s *StyleFit) *StyleFit {
	if s == nil {
		return nil
	}
	c := *s
	return &c
}

// StyleShared reports whether style-fit figures are shared. Under the
// proposed default O19 they are not, so the outgoing builder drops them.
func StyleShared() bool { return false }

// OutgoingScore is a score as it leaves the node: tags and score only.
// Style-fit figures are dropped and never reach the batch.
type OutgoingScore struct {
	Category string  `json:"category"`
	Subtype  string  `json:"subtype"`
	Score    float64 `json:"score"`
}

// OutgoingBatch is the shared batch. It carries no style-fit fields at all.
type OutgoingBatch struct {
	SuiteVersion        string          `json:"suite_version"`
	CategoryListVersion string          `json:"category_list_version"`
	Scores              []OutgoingScore `json:"scores"`
}

// BuildOutgoingBatch drops every style-fit figure from the tagged rows: the
// outgoing batch carries category and subtype tags and the score only.
func BuildOutgoingBatch(suiteVersion, categoryListVersion string, tagged []TaggedScore) (OutgoingBatch, error) {
	scores := make([]OutgoingScore, 0, len(tagged))
	for _, t := range tagged {
		if t.Category == "" {
			return OutgoingBatch{}, ErrEmptyCategory
		}
		scores = append(scores, OutgoingScore{
			Category: t.Category,
			Subtype:  t.Subtype,
			Score:    t.Score,
		})
	}
	return OutgoingBatch{
		SuiteVersion:        suiteVersion,
		CategoryListVersion: categoryListVersion,
		Scores:              scores,
	}, nil
}

// IncomingScore is a score row as carried by an incoming file. Style-fit
// figures are separate fields, shown apart from correctness; they never
// change the category or subtype tags.
type IncomingScore struct {
	Category string    `json:"category"`
	Subtype  string    `json:"subtype"`
	Score    float64   `json:"score"`
	StyleFit *StyleFit `json:"style_fit,omitempty"`
}

// Row returns the incoming score as a ScoreRow for tagging.
func (i IncomingScore) Row() ScoreRow {
	return ScoreRow{
		Category: i.Category,
		Subtype:  i.Subtype,
		Score:    i.Score,
		StyleFit: cloneStyleFit(i.StyleFit),
	}
}

// ParseIncomingScores parses an incoming file of scores. Unknown fields are
// refused (default deny); style-fit figures are accepted only as the separate
// style_fit field.
func ParseIncomingScores(raw []byte) ([]IncomingScore, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var out []IncomingScore
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}
