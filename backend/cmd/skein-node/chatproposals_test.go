package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func chatTestProposal(content string) chatProposal {
	return chatProposal{ConversationID: "dm-1", TurnID: "job-1", BotID: "bot-1", RequesterID: "u-1", ApproverID: "u-1",
		Tool: "write_file", Canonical: `{"content":"` + content + `","path":"a.txt"}`, Digest: "digest-" + content, Preview: "Save a.txt: " + content,
		ExpiresAtMs: time.Now().Add(time.Minute).UnixMilli()}
}

func TestChatProposalBindingCoversContent(t *testing.T) {
	a, b := chatTestProposal("one"), chatTestProposal("two")
	ba, bb := chatBinding(&a), chatBinding(&b)
	if len(ba) != len(bb) {
		t.Fatal("binding shape differs")
	}
	same := true
	for i := range ba {
		if ba[i] != bb[i] {
			same = false
		}
	}
	if same {
		t.Fatal("different content produced the same signed binding")
	}
}

func TestChatProposalDecisionReachesWaiterAndIsRecorded(t *testing.T) {
	tbl := NewProposalTable(0)
	for _, outcome := range []string{ChatOutcomeApproved, ChatOutcomeDenied, ChatOutcomeWithdrawn} {
		id := "p-" + outcome
		if err := tbl.AddChat(id, chatTestProposal(outcome)); err != nil {
			t.Fatal(err)
		}
		done := make(chan chatOutcome, 1)
		go func() {
			o, _ := tbl.WaitChat(context.Background(), id)
			done <- o
		}()
		time.Sleep(20 * time.Millisecond)
		if outcome == ChatOutcomeApproved {
			a := proposalGrantAdapter{tbl}
			if !a.Use(id) {
				t.Fatal("use failed")
			}
			a.Approved(id, "u-1")
		} else {
			tbl.ResolveChat(id, outcome, "", "")
			if outcome == ChatOutcomeDenied {
				// ResolveChat records the given outcome.
			}
		}
		select {
		case o := <-done:
			if o.Outcome != outcome {
				t.Errorf("outcome = %s, want %s", o.Outcome, outcome)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: waiter not told", outcome)
		}
	}
}

func TestChatProposalExpires(t *testing.T) {
	tbl := NewProposalTable(0)
	p := chatTestProposal("x")
	p.ExpiresAtMs = time.Now().Add(50 * time.Millisecond).UnixMilli()
	if err := tbl.AddChat("p-exp", p); err != nil {
		t.Fatal(err)
	}
	o, err := tbl.WaitChat(context.Background(), "p-exp")
	if err != nil || o.Outcome != ChatOutcomeExpired {
		t.Fatalf("outcome = %+v err=%v", o, err)
	}
}

func TestChatProposalsOlderFileAndRestartWithdraws(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tool-proposals.json")
	// An older data folder: a command proposal saved before chat fields existed.
	old := `{"order":["old-1"],"entries":[{"proposal":{"ID":"old-1","Agent":"a","Tool":"run","Argv":["ls"]},"session":"s1","canon":["ls"]}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	tbl := openProposalTable(0, path)
	if _, ok := tbl.Lookup("old-1"); !ok {
		t.Fatal("older command proposal lost")
	}
	if err := tbl.AddChat("c-1", chatTestProposal("keep")); err != nil {
		t.Fatal(err)
	}
	if got := tbl.ChatOpen("dm-1"); len(got) != 1 {
		t.Fatalf("chat open = %d", len(got))
	}
	tbl2 := openProposalTable(0, path)
	if _, ok := tbl2.Lookup("old-1"); !ok {
		t.Fatal("older command proposal lost after reopen")
	}
	if n := tbl2.WithdrawChatTurns(); n != 1 {
		t.Fatalf("withdrawn = %d, want 1", n)
	}
	o, _ := tbl2.WaitChat(context.Background(), "c-1")
	if o.Outcome != ChatOutcomeWithdrawn {
		t.Fatalf("after restart outcome = %s", o.Outcome)
	}
	if _, ok := tbl2.Lookup("old-1"); !ok {
		t.Fatal("withdraw touched a command proposal")
	}
}

// A chat proposal must carry a class the approval card accepts, or the card shows no Approve or Deny button.
func TestChatProposalClassIsShownByTheCard(t *testing.T) {
	tbl := openProposalTable(0, filepath.Join(t.TempDir(), "p.json"))
	if err := tbl.AddChat("c-class", chatTestProposal("keep")); err != nil {
		t.Fatal(err)
	}
	p, ok := tbl.Lookup("c-class")
	if !ok || (p.Class != "medium" && p.Class != "high") {
		t.Fatalf("class = %q ok=%v", p.Class, ok)
	}
}
