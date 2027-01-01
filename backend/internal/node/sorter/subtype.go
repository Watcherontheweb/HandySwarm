package sorter

import (
	"bytes"
	"encoding/json"
	"errors"
	"sync"
)

// MaxSubtypeOutputBytes is the largest raw model output RefineSubtype accepts.
const MaxSubtypeOutputBytes = 60

// Source values carried by SubtypeRefineResult.
const (
	SubtypeSourceModel = "model"
	SubtypeSourceNone  = "none"
)

// ErrUnknownSubtypeCategory is returned when the category is not in the tree.
var ErrUnknownSubtypeCategory = errors.New("sorter: unknown subtype category")

// SubtypeTree is a versioned subtype tree: category -> subtypes.
type SubtypeTree struct {
	Version  string
	Subtypes map[string][]string
}

// SubtypeRefineResult is the outcome of validating a model-proposed subtype.
// Subtype is set only when the proposal is a subtype of the category in this
// tree version. Proposed carries the raw candidate even when it is not in the
// tree, as a candidate for the next list version. Version always carries the
// tree version. Source is "none" whenever no subtype is used, including a
// refused category.
type SubtypeRefineResult struct {
	Category string
	Subtype  string
	Proposed string
	Source   string
	Version  string
}

// RefineSubtype validates the raw output of a reasoning model against the tree.
// The output must be a single JSON string of at most MaxSubtypeOutputBytes
// bytes; anything else yields Source "none" and no subtype. A subtype that is
// not in the tree for the category is never used as Subtype; it is returned
// only as Proposed. An unknown category is refused with
// ErrUnknownSubtypeCategory and a result that carries no subtype and no
// proposal.
func RefineSubtype(tree SubtypeTree, category, modelOutput string) (SubtypeRefineResult, error) {
	if _, ok := tree.Subtypes[category]; !ok {
		return SubtypeRefineResult{
			Category: category,
			Source:   SubtypeSourceNone,
			Version:  tree.Version,
		}, ErrUnknownSubtypeCategory
	}
	res := SubtypeRefineResult{Category: category, Source: SubtypeSourceNone, Version: tree.Version}
	if len(modelOutput) > MaxSubtypeOutputBytes {
		return res, nil
	}
	s, ok := subtypeJSONString(modelOutput)
	if !ok {
		return res, nil
	}
	res.Source = SubtypeSourceModel
	res.Proposed = s
	for _, sub := range tree.Subtypes[category] {
		if sub == s {
			res.Subtype = s
			break
		}
	}
	return res, nil
}

// subtypeJSONString reports whether modelOutput is exactly one JSON string and
// returns its value. JSON null, numbers, objects, arrays and bare words are
// refused.
func subtypeJSONString(modelOutput string) (string, bool) {
	var raw json.RawMessage
	if err := json.Unmarshal([]byte(modelOutput), &raw); err != nil {
		return "", false
	}
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

// SubtypeCounts keeps per-subtype sample counts. It is safe for concurrent use.
type SubtypeCounts struct {
	mu sync.Mutex
	n  map[string]int
}

// NewSubtypeCounts returns an empty SubtypeCounts.
func NewSubtypeCounts() *SubtypeCounts { return &SubtypeCounts{n: map[string]int{}} }

func subtypeCountKey(category, subtype string) string { return category + "\x00" + subtype }

// Add records one local result for the subtype.
func (c *SubtypeCounts) Add(category, subtype string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	c.n[subtypeCountKey(category, subtype)]++
}

// Count returns how many local results were recorded for the subtype.
func (c *SubtypeCounts) Count(category, subtype string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[subtypeCountKey(category, subtype)]
}

// UseSubtype is true only when the count is at least min. The proposed default
// for routing O14 is min 20 local results per subtype; below that, routing uses
// the broad category.
func (c *SubtypeCounts) UseSubtype(category, subtype string, min int) bool {
	return c.Count(category, subtype) >= min
}
