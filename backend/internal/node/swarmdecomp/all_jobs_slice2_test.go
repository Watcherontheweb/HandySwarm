package swarmdecomp

import (
	"context"
	"strings"
	"testing"
)

// Made-up content only.

func TestSlice2KindsDetectedAndSplit(t *testing.T) {
	if got := NormalizeTaskClass("translation"); got != TaskTranslation {
		t.Fatalf("translation alias = %s", got)
	}
	if got := NormalizeTaskClass("long_doc_summary"); got != TaskLongDoc {
		t.Fatalf("long doc alias = %s", got)
	}
	if got := NormalizeTaskClass("data_processing"); got != TaskTable {
		t.Fatalf("data alias = %s", got)
	}
	if got := DetectTaskClassFromObjective("Please translate the welcome leaflet into Spanish"); got != TaskTranslation {
		t.Fatalf("translate cue = %s", got)
	}
	if got := DetectTaskClassFromObjective("Summarize the attached minutes for the board"); got != TaskLongDoc {
		t.Fatalf("summarize cue = %s", got)
	}

	doc := "Para one about the orchard.\n\nPara two about the bees.\n\nPara three about the well.\n\nPara four about the fence."
	w := splitParagraphWindows(doc, 2)
	if len(w) != 2 || !strings.Contains(w[1], "Para two") {
		t.Fatalf("windows lack overlap or count: %v", w)
	}
	csv := "id,name\n1,a\n2,b\n3,c\n4,d"
	b := splitCSVBatches(csv, 2)
	if len(b) != 2 || !strings.HasPrefix(b[1], "id,name\n") {
		t.Fatalf("csv batches wrong: %v", b)
	}
	seg := splitOrderedSegments(doc, 2)
	if len(seg) != 2 || strings.Contains(seg[1], "Para two") {
		t.Fatalf("segments should not overlap: %v", seg)
	}
}

func TestDataRowAccountingAndTranslationParity(t *testing.T) {
	items := []InputItem{{Path: "rows.csv", Content: "id,name\n1,a\n2,b\n3,c"}}
	if note, ok := dataRowAccounting(items, nil, "id,name\n1,A\n2,B\n3,C"); !ok {
		t.Fatalf("expected accounting ok: %s", note)
	}
	if note, ok := dataRowAccounting(items, nil, "id,name\n1,A\n2,B"); ok {
		t.Fatalf("expected missing row detected: %s", note)
	}
	src := []InputItem{{Path: "leaflet.txt", Content: "Welcome {name}, room 12 opens at 9."}}
	if note, ok := translationParityCheck(src, "Bienvenido {name}, la sala 12 abre a las 9."); !ok {
		t.Fatalf("expected parity ok: %s", note)
	}
	if note, ok := translationParityCheck(src, "Bienvenido, la sala abre a las 9."); ok || !strings.Contains(note, "{name}") {
		t.Fatalf("expected missing placeholder: %s", note)
	}
}

func TestSlice2DataJobSplitsAndJoinsDeterministically(t *testing.T) {
	wa := ajWorker("worker-a", "host-a", "family-alpha", 32768)
	wb := ajWorker("worker-b", "host-b", "family-alpha", 32768)
	ck := ajWorker("checker", "host-c", "family-beta", 32768)
	ck.Role = RoleChecker
	csv := "id,name\n1,a\n2,b\n3,c\n4,d"
	items := []InputItem{{Path: "rows.csv", Content: csv}}
	planner := ajPlan(TaskTable, []WorkUnit{
		{ID: "all", Title: "Uppercase names", TargetWorkerID: wa.ID, ItemPaths: []string{"rows.csv"}, Payload: csv, PayloadTokens: 20, SharedContract: "csv", ContractTokens: 5},
	}, CoordParallel)
	disp := &stubDispatcher{fn: func(_ context.Context, req UnitDispatchRequest) (UnitDispatchResult, error) {
		if req.Role == RoleChecker {
			return UnitDispatchResult{Content: "{\"verdict\":\"approved\",\"reason\":\"rows ok\"}", FinishReason: "stop"}, nil
		}
		if req.UnitID == "join" {
			t.Errorf("data parts should be joined in Go, not by a model")
		}
		payload := req.Prompt[strings.Index(req.Prompt, "InputPayload:"):]
		var out []string
		for _, l := range strings.Split(payload, "\n")[1:] {
			l = strings.TrimSpace(l)
			if l == "" {
				continue
			}
			if strings.HasPrefix(l, "id,") {
				out = append(out, l)
			} else if p := strings.SplitN(l, ",", 2); len(p) == 2 {
				out = append(out, p[0]+","+strings.ToUpper(p[1]))
			}
		}
		return UnitDispatchResult{Content: strings.Join(out, "\n"), FinishReason: "stop"}, nil
	}}
	fin := ajRun(t, planner, disp, []Worker{wa, wb, ck}, ChunkedJobRequest{
		JobID: "data-1", Objective: "Uppercase the name column", PassCondition: "All rows present",
		TaskClass: "data_processing", Items: items, ForceDecompose: true,
	})
	if len(fin.Units) != 2 {
		t.Fatalf("expected 2 row batches, got %d notices %v status %s err %s plan %+v", len(fin.Units), fin.Notices, fin.Status, fin.Error, fin.Plan)
	}
	if !strings.Contains(fin.UserView, "1,A") || !strings.Contains(fin.UserView, "4,D") || strings.Count(fin.UserView, "id,name") != 1 {
		t.Fatalf("data join wrong: %q", fin.UserView)
	}
	if !strings.Contains(fin.UserView, "DATA CHECK: input rows 4, output rows 4") {
		t.Fatalf("row accounting missing: %q", fin.UserView)
	}
	if fin.Status != JobStatusCompleted {
		t.Fatalf("status %s err %s", fin.Status, fin.Error)
	}
}
