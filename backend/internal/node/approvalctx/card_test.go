package approvalctx

import (
	"strings"
	"testing"
)

func g12CardSampleInput() CardInput {
	return CardInput{
		ID:         "card-1",
		Action:     "send a message to room-1",
		Undoable:   false,
		Scope:      "room-1",
		Agent:      "agent-1",
		ReasonCode: ReasonScopeWidened,
	}
}

func g12CardFindOption(t *testing.T, c Card, id string) CardOption {
	t.Helper()
	for _, o := range c.Options {
		if o.ID == id {
			return o
		}
	}
	t.Fatalf("option %q is missing from the card", id)
	return CardOption{}
}

func TestG12Card_UndoableTemplate(t *testing.T) {
	in := g12CardSampleInput()
	in.Undoable = true
	card, err := BuildCard(in)
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if !strings.Contains(card.What, "send a message to room-1") {
		t.Fatalf("what sentence does not say what will happen: %q", card.What)
	}
	if !strings.Contains(card.What, "can be undone") {
		t.Fatalf("undoable card does not say it can be undone: %q", card.What)
	}
	if strings.Contains(card.What, "cannot be undone") {
		t.Fatalf("undoable card says it cannot be undone: %q", card.What)
	}
}

func TestG12Card_NotUndoableTemplate(t *testing.T) {
	in := g12CardSampleInput()
	in.Undoable = false
	card, err := BuildCard(in)
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if !strings.Contains(card.What, "cannot be undone") {
		t.Fatalf("not-undoable card does not say it cannot be undone: %q", card.What)
	}
	if strings.Contains(card.What, "can undo this") {
		t.Fatalf("not-undoable card offers an undo: %q", card.What)
	}
}

func TestG12Card_DenyAlwaysOfferedNoPasskey(t *testing.T) {
	card, err := BuildCard(g12CardSampleInput())
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	deny := g12CardFindOption(t, card, OptionDeny)
	if !deny.Deny {
		t.Fatal("deny option is not marked as deny")
	}
	if deny.NeedsPasskey {
		t.Fatal("deny must not need a passkey")
	}
	if !strings.Contains(card.Text(), "Deny") {
		t.Fatal("deny is not shown in the card text")
	}
	if !strings.Contains(card.Text(), "no passkey needed") {
		t.Fatalf("deny does not say it needs no passkey: %q", card.Text())
	}
}

func TestG12Card_ApproveNeedsPasskey(t *testing.T) {
	in := g12CardSampleInput()
	in.TaskID = "task-1"
	card, err := BuildCard(in)
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	for _, id := range []string{OptionApprove, OptionDirection} {
		o := g12CardFindOption(t, card, id)
		if !o.NeedsPasskey {
			t.Fatalf("option %q must need a passkey", id)
		}
	}
}

func TestG12Card_EscapesAgentText(t *testing.T) {
	in := g12CardSampleInput()
	in.Action = "run <script>alert(1)</script> and & more"
	card, err := BuildCard(in)
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if strings.Contains(card.What, "<script>") {
		t.Fatalf("raw markup leaked into the card: %q", card.What)
	}
	if !strings.Contains(card.What, "&lt;script&gt;") {
		t.Fatalf("markup was not escaped: %q", card.What)
	}
	if !strings.Contains(card.What, "&amp;") {
		t.Fatalf("ampersand was not escaped: %q", card.What)
	}
}

func TestG12Card_BidiFlagged(t *testing.T) {
	in := g12CardSampleInput()
	in.ModelReason = "safe \u202e reversed text"
	card, err := BuildCard(in)
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if !card.BidiFlagged {
		t.Fatal("card with a bidi control is not flagged")
	}
	text := card.Text()
	if strings.Contains(text, "\u202e") {
		t.Fatal("raw bidi control leaked into the card text")
	}
	if !strings.Contains(text, BidiMarker) {
		t.Fatalf("bidi control was not shown as a marker: %q", text)
	}
}

func TestG12Card_NoBidiFlagWhenClean(t *testing.T) {
	card, err := BuildCard(g12CardSampleInput())
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if card.BidiFlagged {
		t.Fatal("clean card is flagged for bidi controls")
	}
	if strings.Contains(card.Text(), BidiMarker) {
		t.Fatalf("clean card shows a bidi marker: %q", card.Text())
	}
}

func TestG12Card_ModelReasonEscaped(t *testing.T) {
	in := g12CardSampleInput()
	in.ModelReason = "the model says <b>trust me</b>"
	card, err := BuildCard(in)
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if strings.Contains(card.ModelReason, "<b>") {
		t.Fatalf("raw markup leaked from the model reason: %q", card.ModelReason)
	}
	if !strings.Contains(card.ModelReason, "&lt;b&gt;") {
		t.Fatalf("model reason was not escaped: %q", card.ModelReason)
	}
	if !strings.Contains(card.Text(), "Model reason:") {
		t.Fatal("model reason is not shown on the card")
	}
}

func TestG12Card_ModelReasonTruncatedWithShowAll(t *testing.T) {
	in := g12CardSampleInput()
	in.ModelReason = strings.Repeat("a", MaxAgentTextLen+50)
	card, err := BuildCard(in)
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if !card.Truncated {
		t.Fatal("long model reason was not marked truncated")
	}
	if !strings.Contains(card.ModelReason, ShowAllMarker) {
		t.Fatalf("truncated model reason has no show-all marker: %q", card.ModelReason)
	}
	if got := len([]rune(card.ModelReason)); got > MaxAgentTextLen+len([]rune(ShowAllMarker)) {
		t.Fatalf("truncated model reason is too long: %d", got)
	}
}

func TestG12Card_ShortModelReasonNotTruncated(t *testing.T) {
	in := g12CardSampleInput()
	in.ModelReason = "short reason"
	card, err := BuildCard(in)
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if card.Truncated {
		t.Fatal("short model reason was marked truncated")
	}
	if strings.Contains(card.ModelReason, ShowAllMarker) {
		t.Fatalf("short model reason shows a show-all marker: %q", card.ModelReason)
	}
}

func TestG12Card_DirectionOptionThisTaskPreselected(t *testing.T) {
	in := g12CardSampleInput()
	in.TaskID = "task-1"
	card, err := BuildCard(in)
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	o := g12CardFindOption(t, card, OptionDirection)
	if !o.HasDirection {
		t.Fatal("direction option does not show a scope choice")
	}
	if o.Direction.Kind != DirectionScopeTask {
		t.Fatalf("direction scope kind is %q, want %q", o.Direction.Kind, DirectionScopeTask)
	}
	if o.Direction.ID != "task-1" {
		t.Fatalf("direction scope id is %q, want the current task", o.Direction.ID)
	}
	if !strings.Contains(card.Text(), "this task: task-1") {
		t.Fatalf("card text does not show this task preselected: %q", card.Text())
	}
}

func TestG12Card_NoDirectionOptionWithoutTask(t *testing.T) {
	card, err := BuildCard(g12CardSampleInput())
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	for _, o := range card.Options {
		if o.HasDirection {
			t.Fatalf("direction option shown without a task: %+v", o)
		}
	}
}

func TestG12Card_JudgeVerdictShown(t *testing.T) {
	in := g12CardSampleInput()
	in.JudgeVerdict = "allow"
	in.JudgeReason = "the council saw no risk"
	card, err := BuildCard(in)
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if card.Verdict != "allow" {
		t.Fatalf("verdict is %q", card.Verdict)
	}
	if !strings.Contains(card.Text(), "Verdict: allow") {
		t.Fatalf("verdict is not shown: %q", card.Text())
	}
	if !strings.Contains(card.Text(), "the council saw no risk") {
		t.Fatalf("verdict reason is not shown: %q", card.Text())
	}
}

func TestG12Card_NoJudgeVerdictWhenNotConsulted(t *testing.T) {
	card, err := BuildCard(g12CardSampleInput())
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if card.Verdict != "" {
		t.Fatalf("verdict shown without a judge: %q", card.Verdict)
	}
	if strings.Contains(card.Text(), "Verdict:") {
		t.Fatalf("verdict line shown without a judge: %q", card.Text())
	}
}

func TestG12Card_AgentAskedShown(t *testing.T) {
	card, err := BuildCard(g12CardSampleInput())
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if card.RequestedBy != "agent-1" {
		t.Fatalf("requested-by is %q", card.RequestedBy)
	}
	if !strings.Contains(card.Text(), "Asked by: agent-1") {
		t.Fatalf("agent that asked is not shown: %q", card.Text())
	}
}

func TestG12Card_ScopeShown(t *testing.T) {
	card, err := BuildCard(g12CardSampleInput())
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if !strings.Contains(card.Text(), "Scope: room-1") {
		t.Fatalf("scope is not shown: %q", card.Text())
	}
}

func TestG12Card_ReasonCodesFixed(t *testing.T) {
	for _, code := range ReasonCodes() {
		if !KnownReasonCode(code) {
			t.Fatalf("fixed code %q is not known", code)
		}
	}
	if KnownReasonCode("made_up_by_agent") {
		t.Fatal("an invented reason code was accepted")
	}
}

func TestG12Card_UnknownReasonCodeRefused(t *testing.T) {
	in := g12CardSampleInput()
	in.ReasonCode = "made_up_by_agent"
	_, err := BuildCard(in)
	if err == nil {
		t.Fatal("unknown reason code was accepted")
	}
	if !strings.Contains(err.Error(), "fixed codes") {
		t.Fatalf("unexpected refusal: %v", err)
	}
}

func TestG12Card_EmptyReasonCodeRefused(t *testing.T) {
	in := g12CardSampleInput()
	in.ReasonCode = ""
	_, err := BuildCard(in)
	if err == nil {
		t.Fatal("empty reason code was accepted")
	}
}

func TestG12Card_EmptyAgentRefused(t *testing.T) {
	in := g12CardSampleInput()
	in.Agent = "  "
	_, err := BuildCard(in)
	if err == nil {
		t.Fatal("empty agent was accepted")
	}
}

func TestG12Card_EmptyActionRefused(t *testing.T) {
	in := g12CardSampleInput()
	in.Action = ""
	_, err := BuildCard(in)
	if err == nil {
		t.Fatal("empty action was accepted")
	}
}

func TestG12Card_EmptyScopeRefused(t *testing.T) {
	in := g12CardSampleInput()
	in.Scope = ""
	_, err := BuildCard(in)
	if err == nil {
		t.Fatal("empty scope was accepted")
	}
}

func TestG12Card_NoSecretInText(t *testing.T) {
	const secret = "synthetic-secret-token-0001"
	card, err := BuildCard(g12CardSampleInput())
	if err != nil {
		t.Fatalf("BuildCard: %v", err)
	}
	if strings.Contains(card.Text(), secret) {
		t.Fatal("card text contains a secret that was never given to it")
	}
}

func TestG12Card_ErrorDoesNotEchoAgentText(t *testing.T) {
	const secret = "synthetic-secret-token-0001"
	in := g12CardSampleInput()
	in.ReasonCode = "made_up_by_agent"
	in.ModelReason = "leak " + secret
	_, err := BuildCard(in)
	if err == nil {
		t.Fatal("unknown reason code was accepted")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("error string echoes agent-influenced content")
	}
}
