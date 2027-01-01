package approvalctx

import (
	"strings"
	"testing"
)

func TestBuildCardWithSetupDiffAndEvidencePreservesHumanSignOff(t *testing.T) {
	cd, err := BuildCard(CardInput{
		ID:         "card-setup-1",
		Action:     "Update soft tool_notes for docked agent",
		Undoable:   true,
		Scope:      "profile hermes-v2",
		Agent:      "hermes",
		ReasonCode: ReasonSensitiveChange,
		SetupDiff: []SetupEditDiffEntry{
			{
				Section: "tool_notes",
				Key:     "search",
				Kind:    "modified",
				Before:  "use default",
				After:   "<script>verify citations</script>" + string(rune(0x202E)),
			},
		},
		SetupEvidence: &SetupEditEvidence{
			BaselineScore:     0.81,
			CandidateScore:    0.90,
			Delta:             0.09,
			VerificationState: "verified",
			Rationale:         "improved fabrication score on locked quick battery",
			SetupProfileLabel: "hermes-v2",
		},
	})
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if !cd.BidiFlagged {
		t.Fatalf("expected bidi control in diff to flag card")
	}
	txt := cd.Text()
	if strings.Contains(txt, "<script>") {
		t.Fatalf("card text must escape markup:\n%s", txt)
	}
	if !strings.Contains(txt, "Proposed setup diff:") || !strings.Contains(txt, "Before/after evidence (verified): baseline=0.8100 -> candidate=0.9000 (delta=+0.0900)") {
		t.Fatalf("expected diff and evidence in card text:\n%s", txt)
	}
	// Approve still requires passkey; Deny is still offered without passkey.
	var sawApprovePasskey, sawDenyFree bool
	for _, opt := range cd.Options {
		if opt.ID == OptionApprove && opt.NeedsPasskey {
			sawApprovePasskey = true
		}
		if opt.ID == OptionDeny && opt.Deny && !opt.NeedsPasskey {
			sawDenyFree = true
		}
	}
	if !sawApprovePasskey || !sawDenyFree {
		t.Fatalf("human passkey approval and free deny invariants must hold: %+v", cd.Options)
	}
}
