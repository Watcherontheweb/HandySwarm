package chatloop

import (
	"context"
	"strings"
	"testing"
)

const gitStatusOut = "On branch master\n\nChanges to be committed:\n  (use \"git rm --cached <file>...\" to unstage)\n\tnew file:   list.txt\n\nExit code: 0"

// A reply that quotes real command output must not get "nothing was done" (observed during an on-screen git run).
func TestQuotedRealOutputIsNotCalledAWrittenRequest(t *testing.T) {
	f := newFixture(
		callsReply(call("c1", ToolRunCommand, "{\"argv\":[\"git\",\"status\"]}")),
		textReply("git status printed:\n\n  (use \"git rm --cached <file>...\" to unstage)\n\tnew file:   list.txt"),
	)
	f.e.result = Result{Content: gitStatusOut, Bytes: len(gitStatusOut)}
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	if r.Notice == FakeToolCallNotice || r.Notice == FakeToolCallAfterRunNotice || r.Notice == InventedResultNotice {
		t.Fatalf("real output relabelled: notice=%q calls=%s", r.Notice, statuses(r))
	}
	if !strings.Contains(r.Text, "git rm --cached <file>") {
		t.Fatalf("reply text changed: %q", r.Text)
	}
}

// When tools ran and the bot also writes a request as text, the note never says nothing was done.
func TestWrittenRequestAfterRealRunKeepsResultsReal(t *testing.T) {
	f := newFixture(
		callsReply(call("c1", ToolRunCommand, "{\"argv\":[\"git\",\"status\"]}")),
		textReply("Done. Next:\n<tool_call>{\"name\":\"run_command\"}</tool_call>"),
	)
	f.e.result = Result{Content: gitStatusOut, Bytes: len(gitStatusOut)}
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	if r.Notice != FakeToolCallAfterRunNotice {
		t.Fatalf("notice = %q", r.Notice)
	}
}

// A written request with no tool run still gets the original note.
func TestWrittenRequestWithoutRunStillNoted(t *testing.T) {
	f := newFixture(textReply("<tool_call>{\"name\":\"read_file\"}</tool_call>"))
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	if r.Notice != FakeToolCallNotice {
		t.Fatalf("notice = %q", r.Notice)
	}
}

// A command that exits non-zero is recorded as failed with its output, never as finished with nothing.
func TestNonZeroExitIsFailedWithOutput(t *testing.T) {
	out := "fatal: your current branch 'master' does not have any commits yet\n\nExit code: 128"
	f := newFixture(
		callsReply(call("c1", ToolRunCommand, "{\"argv\":[\"git\",\"log\"]}")),
		textReply("git log failed."),
	)
	f.e.result = Result{Content: out, ExitCode: 128, Bytes: len(out)}
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	var rec *CallRecord
	for i := range r.Calls {
		if r.Calls[i].Tool == ToolRunCommand && r.Calls[i].Status != "waiting" && r.Calls[i].Status != "approved" {
			rec = &r.Calls[i]
		}
	}
	if rec == nil || rec.Status != "error" || rec.ExitCode != 128 || !strings.Contains(rec.Result, "does not have any commits") {
		t.Fatalf("calls = %+v", r.Calls)
	}
}

// A successful command keeps its output on the card too.
func TestFinishedCommandKeepsOutput(t *testing.T) {
	f := newFixture(
		callsReply(call("c1", ToolRunCommand, "{\"argv\":[\"git\",\"status\"]}")),
		textReply("ok"),
	)
	f.e.result = Result{Content: gitStatusOut, Bytes: len(gitStatusOut)}
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	found := false
	for _, c := range r.Calls {
		if c.Status == "ok" && strings.Contains(c.Result, "On branch master") {
			found = true
		}
	}
	if !found {
		t.Fatalf("calls = %+v", r.Calls)
	}
}
