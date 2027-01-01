package main

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"
)

// startFakeModels starts a fake OpenAI-compatible server on a free local port.
// It imitates a planner, workers and a checker well enough to exercise the
// harness. Its timing is simulated (about 4 ms per output word), so dry-run
// timings say nothing about real models.
func startFakeModels() string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fail(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var sys, usr string
		for _, m := range req.Messages {
			if m.Role == "system" {
				sys = m.Content
			} else {
				usr += m.Content
			}
		}
		content, reasoning := fakeAnswer(sys, usr)
		words := len(strings.Fields(content))
		rwords := len(strings.Fields(reasoning))
		time.Sleep(time.Duration(words+rwords) * 4 * time.Millisecond)
		resp := map[string]any{
			"model": req.Model,
			"choices": []map[string]any{{
				"message":       map[string]any{"content": content, "reasoning_content": reasoning},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{
				"prompt_tokens":             len(strings.Fields(sys)) + len(strings.Fields(usr)),
				"completion_tokens":         words + rwords,
				"completion_tokens_details": map[string]any{"reasoning_tokens": rwords},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	go func() { _ = http.Serve(ln, mux) }()
	return "http://" + ln.Addr().String()
}

func fakeAnswer(sys, usr string) (string, string) {
	switch {
	case strings.Contains(sys, "decomposition planner"):
		return fakePlan(usr), ""
	case strings.Contains(sys, "independent"):
		return `{"verdict": "approved", "reason": "The combined result keeps the required facts."}`, "checking"
	case strings.Contains(sys, "<<<FILE:"):
		return fakeCoding(usr), "reading the unit and planning the edit"
	default:
		compact := strings.Contains(sys, "Handoff style: compact")
		return fakeProse(usr, compact), "reading the sources and picking the facts"
	}
}

func fakePlan(usr string) string {
	var paths []string
	for _, line := range strings.Split(usr, "\n") {
		if strings.HasPrefix(line, "- path=") {
			p := strings.TrimPrefix(line, "- path=")
			if i := strings.IndexByte(p, ' '); i >= 0 {
				p = p[:i]
			}
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		paths = []string{"unknown"}
	}
	type unit struct {
		ID             string   `json:"id"`
		Title          string   `json:"title"`
		TargetWorkerID string   `json:"target_worker_id"`
		ItemPaths      []string `json:"item_paths"`
	}
	var units []unit
	for i, p := range paths {
		w := "worker-a"
		if i%2 == 1 {
			w = "worker-b"
		}
		units = append(units, unit{ID: "unit-" + string(rune('1'+i)), Title: p, TargetWorkerID: w, ItemPaths: []string{p}})
	}
	b, _ := json.Marshal(map[string]any{
		"coordination_mode": "parallel",
		"stitch_rule":       "strict_boundary",
		"shared_contract":   "Keep numbers, names, negations and links exact.",
		"units":             units,
	})
	return string(b)
}

func fakeCoding(usr string) string {
	if strings.Contains(usr, "AllowedPaths: window.go") || (strings.Contains(usr, "window.go") && !strings.Contains(usr, "AllowedPaths: calc.go")) {
		return "<<<FILE: window.go>>>\npackage calc\n\n// InWindow reports whether v is between lo and hi, inclusive.\nfunc InWindow(v, lo, hi int) bool {\n\treturn v >= lo && v <= hi\n}\n<<<END_FILE>>>"
	}
	return "<<<FILE: calc.go>>>\npackage calc\n\n// Clamp keeps v inside [lo, hi].\nfunc Clamp(v, lo, hi int) int {\n\tif v < lo {\n\t\treturn lo\n\t}\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn v\n}\n<<<END_FILE>>>"
}

func fakeProse(usr string, compact bool) string {
	var facts string
	switch {
	case strings.Contains(usr, "Harbour Library"):
		if strings.Contains(usr, "source-2.md") && !strings.Contains(usr, "4 May 1912") {
			facts = "The library holds 40,000 books and 1,250 maps. The roof was replaced in 1998. Source: https://192.0.2.5/harbour/survey-1998"
		} else if strings.Contains(usr, "4 May 1912") && strings.Contains(usr, "40,000") {
			facts = "The Harbour Library opened on 4 May 1912 on Quay Street; its first librarian was not named. The reading room had 48 seats. It holds 40,000 books and 1,250 maps. The roof was replaced in 1998. Source: https://192.0.2.5/harbour/survey-1998"
		} else {
			facts = "The Harbour Library opened on 4 May 1912 on Quay Street; its first librarian was not named. The reading room had 48 seats."
		}
	case strings.Contains(usr, "Orchard Water Report"):
		facts = ""
		for _, f := range []string{"Well A, drilled to 62 metres", "supplies 18 cubic metres per day", "Tank B holds 90,000 litres and is cleaned every 6 months", "Drip lines run 3.2 km in total", "The lines are not flushed in winter", "Pumping cost was 1,480 credits", "a filter at station C", "https://192.0.2.5/orchard/plan"} {
			key := f
			if strings.Contains(usr, key) {
				facts += f + ". "
			}
		}
		if facts == "" {
			facts = "No matching section found."
		}
	default:
		facts = "No facts."
	}
	if compact {
		return "RESULT: " + facts + "\nEVIDENCE: supplied sources\nRISKS: none\nOPEN QUESTIONS: none"
	}
	return "Here is the result for this part of the job. After reading the supplied material carefully, " +
		"I found the following, and I have written it out in full sentences so that the next reader can follow it easily. " +
		facts + " I did not find anything that would change this answer, and there are no open questions from my side."
}
