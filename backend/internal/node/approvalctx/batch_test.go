package approvalctx

import (
	"errors"
	"testing"
)

func batchSynthAsk(id, task, kind, tool, scope string, tier Tier, risk BatchRisk) BatchAsk {
	return BatchAsk{ID: id, Task: task, Kind: kind, Tool: tool, Scope: scope, Tier: tier, Risk: risk}
}

func batchSynthAsks() []BatchAsk {
	return []BatchAsk{
		batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow),
		batchSynthAsk("ask-2", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskMedium),
		batchSynthAsk("ask-3", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow),
	}
}

func TestG3Batch_SimilarAsksGrouped(t *testing.T) {
	batches, err := BatchGroup(batchSynthAsks())
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	if len(batches) != 1 {
		t.Fatalf("want one batch, got %d", len(batches))
	}
	if len(batches[0].Items) != 3 {
		t.Fatalf("want three items, got %d", len(batches[0].Items))
	}
	if !batches[0].Batchable() {
		t.Fatal("a batch of ordinary asks must be batchable")
	}
	if batches[0].Task != "task-1" || batches[0].Kind != "tool_call" ||
		batches[0].Tool != "read_file" || batches[0].Scope != "workspace-a" {
		t.Fatal("the batch does not name the kind, tool and scope it groups")
	}
}

func TestG3Batch_DifferentScopeNotGrouped(t *testing.T) {
	asks := []BatchAsk{
		batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow),
		batchSynthAsk("ask-2", "task-1", "tool_call", "read_file", "workspace-b", Tier(0), BatchRiskLow),
	}
	batches, err := BatchGroup(asks)
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	if len(batches) != 2 {
		t.Fatalf("want two batches, got %d", len(batches))
	}
	for _, b := range batches {
		if len(b.Items) != 1 {
			t.Fatalf("want one item per batch, got %d", len(b.Items))
		}
	}
}

func TestG3Batch_HardGateAlone(t *testing.T) {
	asks := append([]BatchAsk{
		batchSynthAsk("ask-hard", "task-1", "tool_call", "read_file", "workspace-a", TierHardGate, BatchRiskHigh),
	}, batchSynthAsks()...)
	batches, err := BatchGroup(asks)
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	if len(batches) != 2 {
		t.Fatalf("want two batches, got %d", len(batches))
	}
	hard := batches[0]
	if !hard.Solo() {
		t.Fatalf("the hard gate must be alone, got %d items", len(hard.Items))
	}
	if hard.Items[0].ID != "ask-hard" {
		t.Fatalf("the hard gate batch holds %q", hard.Items[0].ID)
	}
	if hard.Batchable() {
		t.Fatal("a hard gate batch must not be batchable")
	}
	if len(batches[1].Items) != 3 {
		t.Fatalf("the ordinary asks must still group, got %d", len(batches[1].Items))
	}
	for _, b := range batches {
		for _, it := range b.Items {
			if it.HardGate() && len(b.Items) != 1 {
				t.Fatal("a hard gate was batched with other asks")
			}
		}
	}
}

func TestG3Batch_DifferentTasksNotGrouped(t *testing.T) {
	asks := []BatchAsk{
		batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow),
		batchSynthAsk("ask-2", "task-2", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow),
	}
	batches, err := BatchGroup(asks)
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	if len(batches) != 2 {
		t.Fatalf("asks from two tasks must not share a batch, got %d", len(batches))
	}
	if batches[0].Task == batches[1].Task {
		t.Fatal("two batches name the same task")
	}
}

func TestG3Batch_PerItemRecords(t *testing.T) {
	board := NewBatchBoard()
	for _, a := range batchSynthAsks() {
		if err := board.Add(a); err != nil {
			t.Fatalf("add refused: %v", err)
		}
	}
	batches, err := board.Batches()
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	recs, err := board.Decide(batches[0].ID, BatchChoice{
		Decision:  BatchDecisionApproveAll,
		Principal: "owner-1",
	})
	if err != nil {
		t.Fatalf("decide refused: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("want one record per item, got %d", len(recs))
	}
	seen := map[string]bool{}
	for _, r := range recs {
		if seen[r.AskID] {
			t.Fatalf("item %q recorded twice", r.AskID)
		}
		seen[r.AskID] = true
		if r.Decision != BatchDecisionApproveAll || r.Principal != "owner-1" {
			t.Fatal("a record does not carry the decision and the principal")
		}
		if r.BatchID == "" || r.Task == "" {
			t.Fatal("a record does not name its batch and task")
		}
	}
	if len(board.Records()) != 3 {
		t.Fatalf("the board kept %d records", len(board.Records()))
	}
}

func TestG3Batch_HighestRiskShown(t *testing.T) {
	asks := []BatchAsk{
		batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow),
		batchSynthAsk("ask-2", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskSensitive),
		batchSynthAsk("ask-3", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskMedium),
	}
	batches, err := BatchGroup(asks)
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	if len(batches) != 1 {
		t.Fatalf("want one batch, got %d", len(batches))
	}
	if batches[0].Risk != BatchRiskSensitive {
		t.Fatalf("the batch shows risk %q, want sensitive", batches[0].Risk)
	}
	head, ok := batches[0].Highest()
	if !ok {
		t.Fatal("the batch has no highest item")
	}
	if head.Risk != BatchRiskSensitive {
		t.Fatal("the first item is not the highest risk item")
	}
	for i := 1; i < len(batches[0].Items); i++ {
		if batches[0].Items[i-1].Risk < batches[0].Items[i].Risk {
			t.Fatal("items are not shown highest risk first")
		}
	}
}

func TestG3Batch_ApproveSelectedRecordsOnlySelected(t *testing.T) {
	board := NewBatchBoard()
	for _, a := range batchSynthAsks() {
		if err := board.Add(a); err != nil {
			t.Fatalf("add refused: %v", err)
		}
	}
	batches, err := board.Batches()
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	recs, err := board.Decide(batches[0].ID, BatchChoice{
		Decision:  BatchDecisionApproveSelect,
		Selected:  []string{"ask-2"},
		Principal: "owner-1",
	})
	if err != nil {
		t.Fatalf("decide refused: %v", err)
	}
	if len(recs) != 1 || recs[0].AskID != "ask-2" {
		t.Fatalf("want only ask-2 recorded, got %v", recs)
	}
	if len(board.Pending()) != 2 {
		t.Fatalf("the board still holds %d pending asks", len(board.Pending()))
	}
}

func TestG3Batch_DenyRecordsEveryItem(t *testing.T) {
	board := NewBatchBoard()
	for _, a := range batchSynthAsks() {
		if err := board.Add(a); err != nil {
			t.Fatalf("add refused: %v", err)
		}
	}
	batches, err := board.Batches()
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	recs, err := board.Decide(batches[0].ID, BatchChoice{
		Decision:  BatchDecisionDeny,
		Principal: "owner-1",
	})
	if err != nil {
		t.Fatalf("deny refused: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("want three records, got %d", len(recs))
	}
	for _, r := range recs {
		if r.Decision != BatchDecisionDeny {
			t.Fatal("a record does not carry the deny")
		}
	}
	if len(board.Pending()) != 0 {
		t.Fatalf("the board still holds %d pending asks", len(board.Pending()))
	}
}

func TestG3Batch_SignedSensitiveApproves(t *testing.T) {
	asks := []BatchAsk{
		batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskSensitive),
		batchSynthAsk("ask-2", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskSensitive),
	}
	batches, err := BatchGroup(asks)
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	recs, err := BatchDecide(batches[0], BatchChoice{
		Decision:  BatchDecisionApproveAll,
		Principal: "owner-1",
		Signed:    true,
	})
	if err != nil {
		t.Fatalf("a signed approve-all was refused: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("want two records, got %d", len(recs))
	}
	for _, r := range recs {
		if !r.Signed {
			t.Fatal("a record does not carry the signature flag")
		}
	}
}

func TestG3Batch_DenyNeedsNoSignatureOnSensitive(t *testing.T) {
	asks := []BatchAsk{
		batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskSensitive),
	}
	batches, err := BatchGroup(asks)
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	if _, err := BatchDecide(batches[0], BatchChoice{Decision: BatchDecisionDeny, Principal: "owner-1"}); err != nil {
		t.Fatalf("deny was refused: %v", err)
	}
}

func TestG3Batch_SameBatchFalseAcrossTasks(t *testing.T) {
	a := batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow)
	b := batchSynthAsk("ask-2", "task-2", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow)
	if BatchSame(a, b) {
		t.Fatal("asks from different tasks were called batchable together")
	}
}

func TestG3Batch_SameBatchFalseForHardGate(t *testing.T) {
	a := batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", TierHardGate, BatchRiskHigh)
	b := batchSynthAsk("ask-2", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow)
	if BatchSame(a, b) {
		t.Fatal("a hard gate was called batchable with an ordinary ask")
	}
	if BatchSame(a, a) {
		t.Fatal("a hard gate was called batchable with itself")
	}
}

func TestG3Batch_EmptyInputYieldsNoBatches(t *testing.T) {
	batches, err := BatchGroup(nil)
	if err != nil {
		t.Fatalf("group refused an empty list: %v", err)
	}
	if len(batches) != 0 {
		t.Fatalf("want no batches, got %d", len(batches))
	}
}

func TestG3Batch_RefusesIncompleteAsk(t *testing.T) {
	asks := batchSynthAsks()
	asks[1].Tool = ""
	if _, err := BatchGroup(asks); !errors.Is(err, ErrBatchIncomplete) {
		t.Fatalf("want ErrBatchIncomplete, got %v", err)
	}
}

func TestG3Batch_RefusesDuplicateID(t *testing.T) {
	asks := batchSynthAsks()
	asks[2].ID = "ask-1"
	if _, err := BatchGroup(asks); !errors.Is(err, ErrBatchDuplicate) {
		t.Fatalf("want ErrBatchDuplicate, got %v", err)
	}
}

func TestG3Batch_BoardRefusesIncompleteAsk(t *testing.T) {
	board := NewBatchBoard()
	if err := board.Add(BatchAsk{ID: "ask-1", Task: "task-1"}); !errors.Is(err, ErrBatchIncomplete) {
		t.Fatalf("want ErrBatchIncomplete, got %v", err)
	}
	if len(board.Pending()) != 0 {
		t.Fatal("an incomplete ask was queued")
	}
}

func TestG3Batch_BoardRefusesDuplicateID(t *testing.T) {
	board := NewBatchBoard()
	if err := board.Add(batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow)); err != nil {
		t.Fatalf("add refused: %v", err)
	}
	err := board.Add(batchSynthAsk("ask-1", "task-1", "tool_call", "write_file", "workspace-a", Tier(0), BatchRiskLow))
	if !errors.Is(err, ErrBatchDuplicate) {
		t.Fatalf("want ErrBatchDuplicate, got %v", err)
	}
}

func TestG3Batch_RefusesCrossTaskMerge(t *testing.T) {
	asks := []BatchAsk{
		batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow),
		batchSynthAsk("ask-2", "task-2", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow),
	}
	batches, err := BatchGroup(asks)
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	if _, err := BatchMerge(batches[0], batches[1]); !errors.Is(err, ErrBatchCrossTask) {
		t.Fatalf("want ErrBatchCrossTask, got %v", err)
	}
}

func TestG3Batch_RefusesMismatchedMerge(t *testing.T) {
	asks := []BatchAsk{
		batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow),
		batchSynthAsk("ask-2", "task-1", "tool_call", "read_file", "workspace-b", Tier(0), BatchRiskLow),
	}
	batches, err := BatchGroup(asks)
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	if _, err := BatchMerge(batches[0], batches[1]); !errors.Is(err, ErrBatchMismatch) {
		t.Fatalf("want ErrBatchMismatch, got %v", err)
	}
}

func TestG3Batch_RefusesHardGateMerge(t *testing.T) {
	asks := []BatchAsk{
		batchSynthAsk("ask-hard", "task-1", "tool_call", "read_file", "workspace-a", TierHardGate, BatchRiskHigh),
		batchSynthAsk("ask-2", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow),
	}
	batches, err := BatchGroup(asks)
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	if _, err := BatchMerge(batches[0], batches[1]); !errors.Is(err, ErrBatchHardGate) {
		t.Fatalf("want ErrBatchHardGate, got %v", err)
	}
}

func TestG3Batch_MergeJoinsSameKind(t *testing.T) {
	asks := []BatchAsk{
		batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow),
		batchSynthAsk("ask-2", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskHigh),
	}
	batches, err := BatchGroup(asks)
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	joined, err := BatchMerge(batches[0], batches[0])
	if err != nil {
		t.Fatalf("merge refused: %v", err)
	}
	if joined.Risk != BatchRiskHigh {
		t.Fatalf("the merged batch shows %q, want high", joined.Risk)
	}
}

func TestG3Batch_RefusesApproveAllOnHardGate(t *testing.T) {
	asks := []BatchAsk{
		batchSynthAsk("ask-hard", "task-1", "tool_call", "read_file", "workspace-a", TierHardGate, BatchRiskHigh),
	}
	batches, err := BatchGroup(asks)
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	_, err = BatchDecide(batches[0], BatchChoice{Decision: BatchDecisionApproveAll, Principal: "owner-1", Signed: true})
	if !errors.Is(err, ErrBatchNotBatchable) {
		t.Fatalf("want ErrBatchNotBatchable, got %v", err)
	}
}

func TestG3Batch_RefusesUnknownSelection(t *testing.T) {
	batches, err := BatchGroup(batchSynthAsks())
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	_, err = BatchDecide(batches[0], BatchChoice{
		Decision:  BatchDecisionApproveSelect,
		Selected:  []string{"ask-9"},
		Principal: "owner-1",
	})
	if !errors.Is(err, ErrBatchUnknownSelection) {
		t.Fatalf("want ErrBatchUnknownSelection, got %v", err)
	}
}

func TestG3Batch_RefusesEmptySelection(t *testing.T) {
	batches, err := BatchGroup(batchSynthAsks())
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	_, err = BatchDecide(batches[0], BatchChoice{
		Decision:  BatchDecisionApproveSelect,
		Principal: "owner-1",
	})
	if !errors.Is(err, ErrBatchEmptySelection) {
		t.Fatalf("want ErrBatchEmptySelection, got %v", err)
	}
}

func TestG3Batch_RefusesMissingPrincipal(t *testing.T) {
	batches, err := BatchGroup(batchSynthAsks())
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	_, err = BatchDecide(batches[0], BatchChoice{Decision: BatchDecisionDeny})
	if !errors.Is(err, ErrBatchNoPrincipal) {
		t.Fatalf("want ErrBatchNoPrincipal, got %v", err)
	}
}

func TestG3Batch_RefusesUnsignedSensitive(t *testing.T) {
	asks := []BatchAsk{
		batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskSensitive),
	}
	batches, err := BatchGroup(asks)
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	_, err = BatchDecide(batches[0], BatchChoice{Decision: BatchDecisionApproveAll, Principal: "owner-1"})
	if !errors.Is(err, ErrBatchSignatureRequired) {
		t.Fatalf("want ErrBatchSignatureRequired, got %v", err)
	}
	_, err = BatchDecide(batches[0], BatchChoice{
		Decision:  BatchDecisionApproveSelect,
		Selected:  []string{"ask-1"},
		Principal: "owner-1",
	})
	if !errors.Is(err, ErrBatchSignatureRequired) {
		t.Fatalf("want ErrBatchSignatureRequired for approve-selected, got %v", err)
	}
}

func TestG3Batch_RefusesUnknownDecision(t *testing.T) {
	batches, err := BatchGroup(batchSynthAsks())
	if err != nil {
		t.Fatalf("group refused: %v", err)
	}
	_, err = BatchDecide(batches[0], BatchChoice{Decision: BatchDecision("approve_soon"), Principal: "owner-1"})
	if !errors.Is(err, ErrBatchUnknownDecision) {
		t.Fatalf("want ErrBatchUnknownDecision, got %v", err)
	}
	if BatchKnownDecision(BatchDecision("approve_soon")) {
		t.Fatal("an unknown decision is called known")
	}
}

func TestG3Batch_RefusesEmptyBatch(t *testing.T) {
	if _, err := BatchDecide(BatchListing{}, BatchChoice{Decision: BatchDecisionDeny, Principal: "owner-1"}); !errors.Is(err, ErrBatchEmpty) {
		t.Fatalf("want ErrBatchEmpty, got %v", err)
	}
	if _, err := BatchMerge(BatchListing{}, BatchListing{}); !errors.Is(err, ErrBatchEmpty) {
		t.Fatalf("want ErrBatchEmpty from merge, got %v", err)
	}
}

func TestG3Batch_RefusesUnknownBatch(t *testing.T) {
	board := NewBatchBoard()
	if err := board.Add(batchSynthAsk("ask-1", "task-1", "tool_call", "read_file", "workspace-a", Tier(0), BatchRiskLow)); err != nil {
		t.Fatalf("add refused: %v", err)
	}
	_, err := board.Decide("batch-nope", BatchChoice{Decision: BatchDecisionDeny, Principal: "owner-1"})
	if !errors.Is(err, ErrBatchUnknownID) {
		t.Fatalf("want ErrBatchUnknownID, got %v", err)
	}
	if len(board.Records()) != 0 {
		t.Fatal("a refused decision still recorded something")
	}
}
