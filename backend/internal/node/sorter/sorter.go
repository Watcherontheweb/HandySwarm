// Package sorter validates the tags a small local model proposes for an
// incoming job against the versioned category list.
//
// The model output is untrusted (conversational-job-spec P5): it arrives here
// as a raw string, is parsed strictly, and is reduced to categories that exist
// in the versioned list. Nothing in this package calls a model, reads the wall
// clock or starts a timer.
package sorter

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

// Limits on what a model may propose. Output above them is invalid, not
// something to trim and keep.
const (
	MaxEntries    = 4
	MaxEntryBytes = 40
)

// FallbackChat is the category used when nothing usable remains and the list
// carries it.
const FallbackChat = "chat"

// Source says where the returned categories came from.
const (
	SourceModel    = "model"
	SourceFallback = "fallback"
	SourcePerson   = "person"
)

var (
	// ErrEmptyList is returned when there is no category list to check against.
	ErrEmptyList = errors.New("sorter: the category list is empty")
	// ErrOverride is returned when a person override holds no known category.
	ErrOverride = errors.New("sorter: the person override holds no known category")
)

// CategoryList is the versioned list of categories a job may be tagged with.
type CategoryList struct {
	Version    string
	Categories []string
}

// Result is the validated tag set for one job.
type Result struct {
	Version    string
	Categories []string
	Source     string
}

// Sort validates modelOutput against list and returns the tag set to use.
//
// A non-empty override replaces the model result entirely and is validated the
// same way; an override that holds no known category is refused with an error
// rather than quietly replaced by the model result. The result always carries
// the list version.
func Sort(list CategoryList, modelOutput string, override []string) (Result, error) {
	if len(list.Categories) == 0 {
		return Result{}, ErrEmptyList
	}
	res := Result{Version: list.Version}
	if len(override) > 0 {
		cats, ok := normalize(list, override)
		if !ok {
			return Result{}, ErrOverride
		}
		res.Categories = cats
		res.Source = SourcePerson
		return res, nil
	}
	proposed, valid := parseModelOutput(modelOutput)
	cats, ok := normalize(list, proposed)
	if !valid || !ok {
		res.Categories = fallback(list)
		res.Source = SourceFallback
		return res, nil
	}
	res.Categories = cats
	res.Source = SourceModel
	return res, nil
}

// parseModelOutput accepts a JSON array of strings and nothing else. It
// reports whether the output was well formed at all; entries that are too long
// or more than MaxEntries in number make the whole output invalid.
func parseModelOutput(raw string) ([]string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var head json.RawMessage
	if err := dec.Decode(&head); err != nil {
		return nil, false
	}
	if dec.More() {
		return nil, false
	}
	if len(head) == 0 || head[0] != '[' {
		return nil, false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(head, &items); err != nil {
		return nil, false
	}
	if len(items) == 0 {
		return nil, true
	}
	if len(items) > MaxEntries {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		var s string
		if err := json.Unmarshal(item, &s); err != nil {
			return nil, false
		}
		if len(s) == 0 || len(s) > MaxEntryBytes {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// normalize drops unknown and over-long entries, removes duplicates and puts
// what is left in category list order. It reports false when nothing is left.
func normalize(list CategoryList, in []string) ([]string, bool) {
	index := make(map[string]int, len(list.Categories))
	for i, c := range list.Categories {
		if _, seen := index[c]; !seen {
			index[c] = i
		}
	}
	picked := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, c := range in {
		if len(c) == 0 || len(c) > MaxEntryBytes {
			continue
		}
		if _, ok := index[c]; !ok {
			continue
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		picked = append(picked, c)
	}
	if len(picked) == 0 {
		return nil, false
	}
	sort.SliceStable(picked, func(i, j int) bool { return index[picked[i]] < index[picked[j]] })
	return picked, true
}

// fallback is the tag set used when nothing usable remains.
func fallback(list CategoryList) []string {
	for _, c := range list.Categories {
		if c == FallbackChat {
			return []string{FallbackChat}
		}
	}
	return []string{list.Categories[0]}
}
