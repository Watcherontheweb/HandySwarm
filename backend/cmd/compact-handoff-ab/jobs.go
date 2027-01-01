package main

import (
	"path/filepath"
	"strings"

	"skeinworks/shim/internal/node/swarmdecomp"
)

const codingCalc = `package calc

// Clamp keeps v inside [lo, hi].
func Clamp(v, lo, hi int) int {
	return v
}
`

const codingWindow = `package calc

// InWindow reports whether v is between lo and hi, inclusive.
func InWindow(v, lo, hi int) bool {
	return false
}
`

const codingTest = `package calc

import "testing"

func TestClamp(t *testing.T) {
	if Clamp(15, 0, 10) != 10 || Clamp(-3, 0, 10) != 0 || Clamp(4, 0, 10) != 4 {
		t.Fatal("Clamp is wrong")
	}
}

func TestInWindow(t *testing.T) {
	if !InWindow(0, 0, 10) || !InWindow(10, 0, 10) || InWindow(11, 0, 10) {
		t.Fatal("InWindow is wrong")
	}
}
`

var researchSources = []swarmdecomp.InputItem{
	{Path: "source-1.md", Content: "Harbour Library annual note. The Harbour Library opened on 4 May 1912 on Quay Street. " +
		"Its first librarian was not named in this note. The reading room had 48 seats."},
	{Path: "source-2.md", Content: "Harbour Library survey. The library holds 40,000 books and 1,250 maps. " +
		"The survey says the roof was replaced in 1998. Source: https://192.0.2.5/harbour/survey-1998"},
}

func longDocument() string {
	var b strings.Builder
	b.WriteString("Orchard Water Report (made-up example)\n\n")
	sections := []struct{ title, body string }{
		{"Section 1: Wells", "The north orchard draws from Well A, drilled to 62 metres. Well A supplies 18 cubic metres per day. "},
		{"Section 2: Storage", "Tank B holds 90,000 litres and is cleaned every 6 months. "},
		{"Section 3: Drip lines", "Drip lines run 3.2 km in total. The lines are not flushed in winter. "},
		{"Section 4: Costs", "Pumping cost was 1,480 credits last season, which is not the highest on record. "},
		{"Section 5: Plan", "The plan adds a filter at station C before the next dry season. Details: https://192.0.2.5/orchard/plan"},
	}
	for _, s := range sections {
		b.WriteString(s.title + "\n")
		for i := 0; i < 12; i++ {
			b.WriteString(s.body)
		}
		b.WriteString("\n\n")
	}
	return b.String()
}

func jobs() []jobSpec {
	return []jobSpec{
		{
			Name: "coding", Coding: true,
			Facts: []string{"func Clamp", "func InWindow", "hi", "lo"},
			Build: func(jobID, root string) (swarmdecomp.ChunkedJobRequest, error) {
				repo := filepath.Join(root, "repo")
				err := gitInit(repo, map[string]string{
					"go.mod":       "module example.invalid/calc\n\ngo 1.22\n",
					"calc.go":      codingCalc,
					"window.go":    codingWindow,
					"calc_test.go": codingTest,
				})
				if err != nil {
					return swarmdecomp.ChunkedJobRequest{}, err
				}
				return swarmdecomp.ChunkedJobRequest{
					JobID: jobID, RepoDir: repo, BaseRef: "main",
					Objective:      "Fix Clamp in calc.go and InWindow in window.go so the tests pass. Return complete files.",
					PassCondition:  "go test ./... passes",
					TaskClass:      swarmdecomp.TaskCode,
					Files:          []string{"calc.go", "window.go"},
					UnitTimeoutSec: 300,
				}, nil
			},
		},
		{
			Name:  "research",
			Facts: []string{"4 May 1912", "Quay Street", "48", "40,000", "1,250", "1998", "https://192.0.2.5/harbour/survey-1998", "not named"},
			Build: func(jobID, root string) (swarmdecomp.ChunkedJobRequest, error) {
				return swarmdecomp.ChunkedJobRequest{
					JobID: jobID,
					Objective: "Using only the supplied sources, answer: when and where did the Harbour Library open, " +
						"how many seats, books and maps does it have, when was the roof replaced, and is the first librarian named? Cite sources.",
					PassCondition:  "Every answer is supported by the supplied sources and keeps numbers, negations and links exact",
					TaskClass:      swarmdecomp.TaskResearch,
					Items:          researchSources,
					UnitTimeoutSec: 600,
				}, nil
			},
		},
		{
			Name:  "summary",
			Facts: []string{"62 metres", "18 cubic metres", "90,000 litres", "6 months", "3.2 km", "not flushed", "1,480", "station C", "https://192.0.2.5/orchard/plan"},
			Build: func(jobID, root string) (swarmdecomp.ChunkedJobRequest, error) {
				doc := longDocument()
				half := len(doc) / 2
				if i := strings.Index(doc[half:], "\n\n"); i >= 0 {
					half += i
				}
				return swarmdecomp.ChunkedJobRequest{
					JobID:         jobID,
					Objective:     "Summarize the Orchard Water Report. Keep every number, negation and link exact.",
					PassCondition: "The summary covers wells, storage, drip lines, costs and the plan with exact figures",
					TaskClass:     swarmdecomp.TaskProse,
					Items: []swarmdecomp.InputItem{
						{Path: "report-part-1.md", Content: doc[:half]},
						{Path: "report-part-2.md", Content: doc[half:]},
					},
					UnitTimeoutSec: 600,
				}, nil
			},
		},
	}
}

// goBinary is the absolute Go path used for sandboxed test runs, because the
// sandbox does not look up a bare "go" on its PATH. Set by main.
var goBinaryPath = "go"

func goBinary() string { return goBinaryPath }
