package swarmdecomp

// Slice 2 of "the chunker works for all kinds of jobs": long-document
// summaries, data processing and translation.
//
// Nothing here names a model or a machine.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	// TaskLongDoc covers summarizing or extracting from long documents.
	TaskLongDoc TaskClass = "long_doc_summary"
	// TaskTranslation covers translating documents or string bundles.
	TaskTranslation TaskClass = "translation"
)

// normalizeSlice2Kind maps slice 2 aliases. It returns "" for other kinds.
func normalizeSlice2Kind(tc TaskClass) TaskClass {
	switch strings.ToLower(strings.TrimSpace(string(tc))) {
	case "long_doc_summary", "long_doc", "long_document", "summary", "summarize", "summarization":
		return TaskLongDoc
	case "translation", "translate":
		return TaskTranslation
	case "data", "data_processing":
		return TaskTable
	}
	return ""
}

// detectSlice2KindFromObjective reads conservative slice 2 cues.
func detectSlice2KindFromObjective(objective string) TaskClass {
	o := " " + strings.ToLower(strings.TrimSpace(objective)) + " "
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(o, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("translate ", "translation", "translate the", "translate this"):
		return TaskTranslation
	case has("summarize ", "summarise ", "summary of", "summarize the", "key points of"):
		return TaskLongDoc
	case has(" csv ", "spreadsheet", "clean the data", "normalize the rows", "normalise the rows", "data table"):
		return TaskTable
	}
	return ""
}

func slice2UnitInstruction(k TaskClass) string {
	switch k {
	case TaskLongDoc:
		return "You are summarizing one window of a longer document. " +
			"Write concise bullet points of the key facts in your window only, in the document's order. " +
			"Use only facts stated in your window; do not add facts, opinions or notes about the process."
	case TaskTable:
		return "You are processing one batch of rows from a data table. " +
			"Apply the requested change to every data row in your batch and keep the header row exactly as given. " +
			"Return only the resulting table in the same comma-separated format, with the same columns, one output row per input row unless the objective says to drop rows. " +
			"Do not add commentary, code fences or totals unless asked."
	case TaskTranslation:
		return "You are translating one segment of a longer text. " +
			"Translate every sentence of your segment into the target language, keeping the same paragraph breaks and order. " +
			"Keep names, numbers, URLs and placeholders such as {name}, %s or {{count}} exactly as written. " +
			"Return only the translated segment, with no notes."
	}
	return ""
}

func slice2JoinInstruction(k TaskClass) string {
	switch k {
	case TaskLongDoc:
		return "You are combining summaries of consecutive windows of one document into one summary. " +
			"Keep the document's order, merge points repeated across overlapping windows, keep every distinct key fact, " +
			"and do not add facts that are not in the part summaries."
	}
	return ""
}

func slice2CheckerRubric(k TaskClass) string {
	switch k {
	case TaskLongDoc:
		return "This is a long-document summary job. Check that the summary covers the main points of the source in order, " +
			"does not invent facts, and does not repeat the same point several times."
	case TaskTable:
		return "This is a data processing job. Check that the output table keeps the requested columns, that every input row is accounted for, " +
			"and that the requested change was applied correctly to the rows."
	case TaskTranslation:
		return "This is a translation job. Check that the translation is in the requested target language, keeps the meaning of the source, " +
			"leaves no source sentences untranslated, and keeps names, numbers and placeholders unchanged."
	}
	return ""
}

// splitParagraphWindows splits text into n windows at paragraph boundaries,
// with the last paragraph of each window repeated at the start of the next.
func splitParagraphWindows(text string, n int) []string {
	var paras []string
	for _, p := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n\n") {
		if strings.TrimSpace(p) != "" {
			paras = append(paras, strings.TrimSpace(p))
		}
	}
	if n < 2 || len(paras) < n {
		return []string{text}
	}
	per := (len(paras) + n - 1) / n
	var out []string
	for start := 0; start < len(paras); start += per {
		end := start + per
		if end > len(paras) {
			end = len(paras)
		}
		from := start
		if start > 0 {
			from = start - 1 // one overlapping paragraph
		}
		out = append(out, strings.Join(paras[from:end], "\n\n"))
	}
	return out
}

// splitCSVBatches splits CSV text into n batches of rows, each repeating the header.
func splitCSVBatches(text string, n int) []string {
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) < 3 || n < 2 {
		return []string{text}
	}
	header, rows := lines[0], lines[1:]
	if n > len(rows) {
		n = len(rows)
	}
	per := (len(rows) + n - 1) / n
	var out []string
	for start := 0; start < len(rows); start += per {
		end := start + per
		if end > len(rows) {
			end = len(rows)
		}
		out = append(out, header+"\n"+strings.Join(rows[start:end], "\n"))
	}
	return out
}

// splitOrderedSegments splits text into n ordered segments at paragraph boundaries.
func splitOrderedSegments(text string, n int) []string {
	var paras []string
	for _, p := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n\n") {
		if strings.TrimSpace(p) != "" {
			paras = append(paras, strings.TrimSpace(p))
		}
	}
	if n < 2 || len(paras) < n {
		return []string{text}
	}
	per := (len(paras) + n - 1) / n
	var out []string
	for start := 0; start < len(paras); start += per {
		end := start + per
		if end > len(paras) {
			end = len(paras)
		}
		out = append(out, strings.Join(paras[start:end], "\n\n"))
	}
	return out
}

// slice2WorkerPool returns non-checker workers for spreading parts.
func slice2WorkerPool(ws []Worker) []Worker {
	return nonCheckerWorkers(ws)
}

// splitSlice2Plan replaces a single-part plan for a slice 2 kind with
// parallel parts spread over the available non-checker workers. Plans that
// already have several parts are kept.
func splitSlice2Plan(plan *DecompositionPlan, items []InputItem, ws []Worker, kind TaskClass) []string {
	if plan == nil || len(plan.Units) != 1 || len(items) == 0 {
		return nil
	}
	pool := slice2WorkerPool(ws)
	if len(pool) < 2 {
		return nil
	}
	n := len(pool)
	var full strings.Builder
	for i, it := range items {
		if i > 0 {
			full.WriteString("\n\n")
		}
		full.WriteString(strings.TrimSpace(it.Content))
	}
	var pieces []string
	var what string
	switch kind {
	case TaskLongDoc:
		pieces = splitParagraphWindows(full.String(), n)
		what = "overlapping windows"
	case TaskTable:
		pieces = splitCSVBatches(full.String(), n)
		what = "row batches"
	case TaskTranslation:
		pieces = splitOrderedSegments(full.String(), n)
		what = "ordered segments"
	default:
		return nil
	}
	if len(pieces) < 2 {
		return nil
	}
	base := plan.Units[0]
	var units []WorkUnit
	for i, p := range pieces {
		u := base
		u.ID = fmt.Sprintf("part-%d", i+1)
		u.Title = fmt.Sprintf("%s (%s %d/%d)", base.Title, strings.TrimSuffix(what, "s"), i+1, len(pieces))
		u.Payload = p
		u.PayloadTokens = EstimateTokens(p, kind)
		u.DependsOn = nil
		u.Worktree = nil
		u.TargetWorkerID = pool[i%len(pool)].ID
		units = append(units, u)
	}
	plan.Units = units
	plan.CoordinationMode = CoordParallel
	return []string{fmt.Sprintf("the input was split into %d %s for parallel work", len(pieces), what)}
}

// csvLines returns non-empty trimmed lines.
func csvLines(s string) []string {
	var out []string
	for _, l := range strings.Split(unwrapFileBlocks(s), "\n") {
		l = strings.TrimSpace(strings.Trim(strings.TrimSpace(l), "`"))
		if l != "" && !strings.HasPrefix(l, "```") {
			out = append(out, l)
		}
	}
	return out
}

// joinDataParts unions processed CSV batches deterministically, keeping one header.
func joinDataParts(plan DecompositionPlan, results map[string]UnitResult) string {
	var parts []string
	for _, u := range plan.Units {
		if res, ok := results[u.ID]; ok {
			parts = append(parts, strings.Join(csvLines(res.Content), "\n"))
		}
	}
	return stitchTableUnion(parts)
}

// dataRowAccounting checks that output rows account for every input row.
// It returns a note; ok is false when rows are missing or extra.
func dataRowAccounting(items []InputItem, parts map[string]UnitResult, joined string) (string, bool) {
	inRows := 0
	header := ""
	for _, it := range items {
		ls := csvLines(it.Content)
		if len(ls) == 0 {
			continue
		}
		if header == "" {
			header = ls[0]
		}
		inRows += len(ls) - 1
	}
	out := csvLines(joined)
	outRows := 0
	if len(out) > 0 {
		outRows = len(out) - 1
	}
	cols := 0
	if header != "" {
		cols = strings.Count(header, ",") + 1
	}
	badCols := 0
	for _, l := range out {
		if cols > 0 && strings.Count(l, ",")+1 != cols {
			badCols++
		}
	}
	note := fmt.Sprintf("DATA CHECK: input rows %d, output rows %d", inRows, outRows)
	ok := inRows == outRows && badCols == 0
	if badCols > 0 {
		note += fmt.Sprintf("; %d output lines do not have %d columns", badCols, cols)
	}
	if ok {
		note += "; every input row is accounted for and the column count matches"
	} else if inRows != outRows {
		note += "; row counts differ"
	}
	return note, ok
}

// joinTranslationParts stitches translated segments in plan order.
func joinTranslationParts(plan DecompositionPlan, results map[string]UnitResult) string {
	var parts []string
	for _, u := range plan.Units {
		if res, ok := results[u.ID]; ok {
			parts = append(parts, strings.TrimSpace(unwrapFileBlocks(res.Content)))
		}
	}
	return strings.Join(parts, "\n\n")
}

var placeholderRe = regexp.MustCompile(`\{\{[^{}]+\}\}|\{[A-Za-z0-9_]+\}|%[sdvq]`) // {name} {{count}} %s

var numberRe = regexp.MustCompile(`\d+(?:[.:]\d+)*`)

// translationParityCheck checks that placeholders and numbers in the source
// survive in the translation.
func translationParityCheck(items []InputItem, translated string) (string, bool) {
	var src strings.Builder
	for _, it := range items {
		src.WriteString(it.Content)
		src.WriteString("\n")
	}
	count := func(re *regexp.Regexp, s string) map[string]int {
		m := map[string]int{}
		for _, x := range re.FindAllString(s, -1) {
			m[x]++
		}
		return m
	}
	var missing []string
	for _, re := range []*regexp.Regexp{placeholderRe, numberRe} {
		want := count(re, src.String())
		got := count(re, translated)
		for k, n := range want {
			if got[k] < n {
				missing = append(missing, k)
			}
		}
	}
	sort.Strings(missing)
	if len(missing) == 0 {
		return "TRANSLATION CHECK: all placeholders and numbers from the source are present in the translation", true
	}
	return "TRANSLATION CHECK: missing from the translation: " + strings.Join(missing, ", "), false
}

// slice2KindFor returns the slice 2 kind of a job, or "" for other kinds.
// The user's stated kind wins; otherwise the detected plan kind is used.
// Plain "table" jobs keep their existing behavior unless the objective asks
// for data processing.
func slice2KindFor(stated TaskClass, req ChunkedJobRequest, plan *DecompositionPlan) TaskClass {
	if k := normalizeSlice2Kind(stated); k != "" {
		return k
	}
	if stated != "" {
		return ""
	}
	if detectSlice2KindFromObjective(req.Objective) == TaskTable {
		return TaskTable
	}
	if plan != nil {
		if k := NormalizeTaskClass(plan.TaskClass); k == TaskLongDoc || k == TaskTranslation {
			return k
		}
	}
	return ""
}
