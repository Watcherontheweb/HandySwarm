package swarmdecomp

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// UnitResult holds one worker's output and execution metadata for a WorkUnit.
type UnitResult struct {
	UnitID       string                 `json:"unit_id"`
	Content      string                 `json:"content"`
	FinishReason string                 `json:"finish_reason,omitempty"`
	Retries      int                    `json:"retries,omitempty"`
	Verification []VerificationEvidence `json:"verification,omitempty"`
}

// DetectionReport summarizes deterministic quality anomalies observed across
// real worker outputs during recombination.
type DetectionReport struct {
	Truncations    int      `json:"truncations"`
	SeamMismatches int      `json:"seam_mismatches"`
	Contradictions int      `json:"contradictions"`
	TotalRetries   int      `json:"total_retries"`
	Findings       []string `json:"findings,omitempty"`
}

var (
	goMethodRe   = regexp.MustCompile(`^func\s+\(([^)]*)\)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	declSymbolRe = regexp.MustCompile(`^(?:func\s+|def\s+|async\s+def\s+|class\s+|pub\s+(?:async\s+)?fn\s+|fn\s+|export\s+(?:async\s+)?function\s+|function\s+)([A-Za-z_][A-Za-z0-9_]*)`)
	mdHeadingRe  = regexp.MustCompile(`^(#{1,6})\s+(.+?)\s*$`)
	backtickRe   = regexp.MustCompile("`([A-Za-z_][A-Za-z0-9_.-]{2,})`")
)

// InspectOutputs deterministically checks real worker outputs for truncations,
// seam mismatches, and cross-chunk duplicates/contradictions, returning both a
// detailed DetectionReport and a ready-to-record OutcomeSignal.
func InspectOutputs(
	plan DecompositionPlan,
	swarmProfile string,
	results []UnitResult,
	userOverrides int,
	revisionRate float64,
) (DetectionReport, OutcomeSignal) {
	byID := make(map[string]UnitResult, len(results))
	for _, r := range results {
		byID[r.UnitID] = r
	}

	var rep DetectionReport
	seenDecls := make(map[string]string)
	seenHeadings := make(map[string]string)
	expectedTableCols := -1

	requiredSymbols := extractContractSymbols(plan.SharedContract)
	matchedSymbols := make(map[string]bool, len(requiredSymbols))

	var prevUnit *WorkUnit
	var prevContent string

	for idx := range plan.Units {
		u := &plan.Units[idx]
		res, ok := byID[u.ID]
		if !ok {
			rep.SeamMismatches++
			rep.Findings = append(rep.Findings, fmt.Sprintf("missing output for unit %s", u.ID))
			continue
		}
		if res.Retries > 0 {
			rep.TotalRetries += res.Retries
		}

		if reason := detectTruncation(res, plan.TaskClass); reason != "" {
			rep.Truncations++
			rep.Findings = append(rep.Findings, fmt.Sprintf("unit %s truncated: %s", u.ID, reason))
		}

		if prevUnit != nil && sharesAnyPath(prevUnit.ItemPaths, u.ItemPaths) {
			if seamErr := detectSeamMismatch(prevContent, res.Content, plan.TaskClass); seamErr != "" {
				rep.SeamMismatches++
				rep.Findings = append(rep.Findings, fmt.Sprintf("seam %s->%s: %s", prevUnit.ID, u.ID, seamErr))
			}
		}

		lines := strings.Split(res.Content, "\n")
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if plan.TaskClass == TaskCode || plan.TaskClass == TaskMixed {
				var sym string
				if gm := goMethodRe.FindStringSubmatch(trimmed); len(gm) == 3 {
					recvFields := strings.Fields(gm[1])
					recvType := gm[1]
					if len(recvFields) >= 2 {
						recvType = recvFields[len(recvFields)-1]
					}
					sym = "(" + recvType + ")." + gm[2]
				} else if m := declSymbolRe.FindStringSubmatch(trimmed); len(m) == 2 {
					sym = m[1]
				}
				if sym != "" {
					if first, exists := seenDecls[sym]; exists && first != u.ID {
						rep.Contradictions++
						rep.Findings = append(rep.Findings, fmt.Sprintf("duplicate declaration %q in %s and %s", sym, first, u.ID))
					} else {
						seenDecls[sym] = u.ID
					}
				}
			}
			if plan.TaskClass == TaskProse || plan.TaskClass == TaskResearch || plan.TaskClass == TaskMixed {
				if m := mdHeadingRe.FindStringSubmatch(trimmed); len(m) == 3 {
					key := m[1] + " " + strings.ToLower(m[2])
					if first, exists := seenHeadings[key]; exists && first != u.ID {
						rep.Contradictions++
						rep.Findings = append(rep.Findings, fmt.Sprintf("duplicate heading %q in %s and %s", m[2], first, u.ID))
					} else {
						seenHeadings[key] = u.ID
					}
				}
			}
		}

		if plan.TaskClass == TaskTable {
			cols := detectTableColumnCount(res.Content)
			if cols > 0 {
				if expectedTableCols < 0 {
					expectedTableCols = cols
				} else if cols != expectedTableCols {
					rep.Contradictions++
					rep.Findings = append(rep.Findings, fmt.Sprintf("table schema drift in %s: %d cols vs expected %d", u.ID, cols, expectedTableCols))
				}
			}
		}

		for _, sym := range requiredSymbols {
			if strings.Contains(res.Content, sym) {
				matchedSymbols[sym] = true
			}
		}

		prevUnit = u
		prevContent = res.Content
	}

	if len(plan.Units) > 1 {
		for _, sym := range requiredSymbols {
			if !matchedSymbols[sym] {
				rep.SeamMismatches++
				rep.Findings = append(rep.Findings, fmt.Sprintf("contract symbol %q missing from combined outputs", sym))
			}
		}
	}

	if userOverrides < 0 {
		userOverrides = 0
	}
	if revisionRate < 0 {
		revisionRate = 0
	}
	if revisionRate > 1.0 {
		revisionRate = 1.0
	}

	clean := rep.Truncations == 0 && rep.SeamMismatches == 0 && rep.Contradictions == 0 &&
		rep.TotalRetries == 0 && userOverrides == 0 && revisionRate < 0.35

	sig := OutcomeSignal{
		RunID:            plan.JobID,
		Timestamp:        time.Now().UTC(),
		TaskClass:        plan.TaskClass,
		SwarmProfile:     swarmProfile,
		UnitCount:        len(plan.Units),
		SeamMismatches:   rep.SeamMismatches,
		Contradictions:   rep.Contradictions,
		Truncations:      rep.Truncations,
		Retries:          rep.TotalRetries,
		RevisionRate:     revisionRate,
		UserOverrides:    userOverrides,
		CompletedCleanly: clean,
	}
	return rep, sig
}

func detectTruncation(res UnitResult, tc TaskClass) string {
	if strings.EqualFold(strings.TrimSpace(res.FinishReason), "length") {
		return "finish_reason=length"
	}
	trimmed := strings.TrimSpace(res.Content)
	if trimmed == "" {
		return "empty_output"
	}
	fences := 0
	for _, line := range strings.Split(trimmed, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fences++
		}
	}
	if fences%2 != 0 {
		return "unclosed_code_fence"
	}
	if tc == TaskCode || tc == TaskMixed {
		if !bracesBalanced(trimmed) {
			return "unbalanced_code_delimiters"
		}
		lines := strings.Split(trimmed, "\n")
		lastLine := strings.TrimSpace(lines[len(lines)-1])
		if strings.HasSuffix(lastLine, ":") && (strings.HasPrefix(lastLine, "def ") || strings.HasPrefix(lastLine, "class ") ||
			strings.HasPrefix(lastLine, "if ") || strings.HasPrefix(lastLine, "for ") || strings.HasPrefix(lastLine, "while ") ||
			strings.HasPrefix(lastLine, "elif ") || lastLine == "else:" || lastLine == "try:" || strings.HasPrefix(lastLine, "except")) {
			return "unterminated_indented_block"
		}
	}
	if strings.HasSuffix(trimmed, "[cut]") {
		return "abrupt_cut_marker"
	}
	return ""
}

func bracesBalanced(s string) bool {
	curly, paren, square := 0, 0, 0
	inStr := byte(0)
	inLineComment := false
	inBlockComment := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inLineComment {
			if ch == '\n' {
				inLineComment = false
			}
			continue
		}
		if inBlockComment {
			if ch == '*' && i+1 < len(s) && s[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if inStr != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' && inStr != '`' {
				escaped = true
				continue
			}
			if ch == inStr {
				inStr = 0
			}
			continue
		}
		if ch == '/' && i+1 < len(s) && s[i+1] == '/' {
			inLineComment = true
			i++
			continue
		}
		if ch == '/' && i+1 < len(s) && s[i+1] == '*' {
			inBlockComment = true
			i++
			continue
		}
		if ch == '#' && (i == 0 || s[i-1] == '\n' || s[i-1] == ' ' || s[i-1] == '\t') {
			inLineComment = true
			continue
		}
		switch ch {
		case '"', '\'', '`':
			inStr = ch
		case '{':
			curly++
		case '}':
			curly--
		case '(':
			paren++
		case ')':
			paren--
		case '[':
			square++
		case ']':
			square--
		}
		if curly < 0 || paren < 0 || square < 0 {
			return false
		}
	}
	return curly == 0 && paren == 0 && square == 0 && inStr == 0
}

func detectSeamMismatch(prevContent, nextContent string, tc TaskClass) string {
	nextTrim := strings.TrimLeft(nextContent, "\r\n")
	if nextTrim == "" {
		return "empty_adjacent_chunk"
	}
	if tc == TaskCode || tc == TaskMixed {
		firstLine := strings.TrimSpace(strings.SplitN(nextTrim, "\n", 2)[0])
		if firstLine == "}" || firstLine == "})" || firstLine == "};" {
			return "dangling_closing_brace_at_chunk_start"
		}
	}
	prevTrim := strings.TrimRight(prevContent, " \t\r\n")
	if prevTrim != "" && (strings.HasSuffix(prevTrim, ",") || strings.HasSuffix(prevTrim, "(")) &&
		(tc == TaskProse || tc == TaskResearch) {
		return "previous_chunk_ended_mid_clause"
	}
	return ""
}

func detectTableColumnCount(content string) int {
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "|") && strings.HasSuffix(t, "|") {
			return strings.Count(t, "|") - 1
		}
		if strings.Contains(t, ",") {
			return strings.Count(t, ",") + 1
		}
		if strings.Contains(t, "\t") {
			return strings.Count(t, "\t") + 1
		}
		break
	}
	return 0
}

func extractContractSymbols(contract string) []string {
	matches := backtickRe.FindAllStringSubmatch(contract, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if _, dup := seen[m[1]]; !dup {
			seen[m[1]] = struct{}{}
			out = append(out, m[1])
		}
	}
	return out
}

func sharesAnyPath(a, b []string) bool {
	for _, pa := range a {
		for _, pb := range b {
			if pa == pb {
				return true
			}
		}
	}
	return false
}

// RecombineAndInspect stitches unit outputs according to plan.StitchRule while
// running live outcome detectors to produce both a DetectionReport and an
// OutcomeSignal for the self-refining Refiner.
func RecombineAndInspect(
	plan DecompositionPlan,
	swarmProfile string,
	results []UnitResult,
	userOverrides int,
	revisionRate float64,
) (string, DetectionReport, OutcomeSignal, error) {
	byUnit := make(map[string]UnitResult, len(results))
	outputs := make(map[string]string, len(results))
	for _, r := range results {
		byUnit[r.UnitID] = r
		outputs[r.UnitID] = r.Content
	}
	for _, u := range plan.Units {
		res := byUnit[u.ID]
		if len(u.VerificationCriteria) > 0 || len(res.Verification) > 0 {
			if _, vErr := VerifyUnitCompletion(u, res, len(u.VerificationCriteria) > 0); vErr != nil {
				return "", DetectionReport{}, OutcomeSignal{}, vErr
			}
		}
	}
	merged, err := Recombine(plan, outputs)
	if err != nil {
		return "", DetectionReport{}, OutcomeSignal{}, err
	}
	rep, sig := InspectOutputs(plan, swarmProfile, results, userOverrides, revisionRate)
	return merged, rep, sig, nil
}
