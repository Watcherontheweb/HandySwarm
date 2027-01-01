package chatloop

import (
	"context"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/engines"
)

const bt = "\""

func j(s string) string { return strings.ReplaceAll(s, "'", bt) }

func TestParseAskUser(t *testing.T) {
	a, c, err := ParseAskUser(j("{'question':' Which one? ','options':['A','B','C'],'allow_custom':true}"))
	if err != nil || a.Question != "Which one?" || len(a.Options) != 3 || !a.AllowCustom || !strings.Contains(c, "Which one?") {
		t.Fatalf("parse: %+v %q %v", a, c, err)
	}
	for _, bad := range []string{
		j("{'question':'','options':['A','B']}"),
		j("{'question':'Q','options':['A']}"),
		j("{'question':'Q','options':['1','2','3','4','5','6','7']}"),
		"not json",
	} {
		if _, _, err := ParseAskUser(bad); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
}

func askTurn(b *AskBroker) *turnRun {
	return &turnRun{l: &Loop{Ask: b}, in: TurnInput{TurnID: "job1", ConversationID: "c1", BotID: "bot", RequesterID: "alex"}}
}

func waitPending(t *testing.T, b *AskBroker, turn, call string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := b.Requester(turn, call); ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("question never became pending")
}

func askCall(id, args string) engines.ParsedToolCall {
	return engines.ParsedToolCall{ID: id, Name: ToolAskUser, Arguments: j(args)}
}

func TestAskUserAnswerReachesModel(t *testing.T) {
	b := NewAskBroker()
	tr := askTurn(b)
	done := make(chan string, 1)
	go func() {
		done <- tr.askUser(context.Background(), askCall("q1", "{'question':'Pick','options':['Red','Blue'],'allow_custom':true}"), AuditEntry{})
	}()
	waitPending(t, b, "job1", "q1")
	if who, _ := b.Requester("job1", "q1"); who != "alex" {
		t.Fatalf("requester %q", who)
	}
	var waiting bool
	for _, c := range tr.res.Calls {
		if c.Status == "waiting" && c.Tool == ToolAskUser && strings.Contains(c.Arguments, "Red") {
			waiting = true
		}
	}
	if !waiting {
		t.Fatalf("expected a waiting question record, got %+v", tr.res.Calls)
	}
	if err := b.Answer("job1", "q1", AskAnswer{Option: 5}); err == nil {
		t.Fatal("option not offered must be refused")
	}
	if err := b.Answer("job1", "q1", AskAnswer{Option: 1, By: "alex"}); err != nil {
		t.Fatal(err)
	}
	out := <-done
	if !strings.Contains(out, j("'answer':'Blue'")) {
		t.Fatalf("answer not returned: %s", out)
	}
	if err := b.Answer("job1", "q1", AskAnswer{Option: 0}); err == nil {
		t.Fatal("second answer must be refused")
	}
}

func TestAskUserCustomTypedAndDismiss(t *testing.T) {
	b := NewAskBroker()
	tr := askTurn(b)
	done := make(chan string, 1)
	go func() {
		done <- tr.askUser(context.Background(), askCall("q2", "{'question':'Pick','options':['Red','Blue']}"), AuditEntry{})
	}()
	waitPending(t, b, "job1", "q2")
	if err := b.Answer("job1", "q2", AskAnswer{Option: -1, Text: "green"}); err == nil {
		t.Fatal("typed answer must be refused when allow_custom is off")
	}
	if err := b.Answer("job1", "q2", AskAnswer{Cancel: true}); err != nil {
		t.Fatal(err)
	}
	if out := <-done; !strings.Contains(out, "dismissed") {
		t.Fatalf("dismiss: %s", out)
	}

	tr2 := askTurn(b)
	go func() {
		done <- tr2.askUser(context.Background(), askCall("q3", "{'question':'Pick','options':['Red','Blue'],'allow_custom':true}"), AuditEntry{})
	}()
	waitPending(t, b, "job1", "q3")
	if err := b.Answer("job1", "q3", AskAnswer{Option: -1, Text: " green "}); err != nil {
		t.Fatal(err)
	}
	if out := <-done; !strings.Contains(out, j("'answer':'green'")) || !strings.Contains(out, j("'typed':true")) {
		t.Fatalf("typed: %s", out)
	}
}

func TestAskUserTimeoutAndCancel(t *testing.T) {
	b := NewAskBroker()
	b.timeout = 30 * time.Millisecond
	tr := askTurn(b)
	out := tr.askUser(context.Background(), askCall("q4", "{'question':'Pick','options':['Red','Blue']}"), AuditEntry{})
	if !strings.Contains(out, "timed out") {
		t.Fatalf("timeout: %s", out)
	}
	last := tr.res.Calls[len(tr.res.Calls)-1]
	if last.Status != "expired" {
		t.Fatalf("timeout status %q", last.Status)
	}

	b2 := NewAskBroker()
	tr2 := askTurn(b2)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan string, 1)
	go func() {
		done <- tr2.askUser(ctx, askCall("q5", "{'question':'Pick','options':['Red','Blue']}"), AuditEntry{})
	}()
	waitPending(t, b2, "job1", "q5")
	cancel()
	if out := <-done; !strings.Contains(out, "canceled") {
		t.Fatalf("cancel: %s", out)
	}
}
