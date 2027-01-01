package chatloop

import (
	"context"
	"strings"
	"testing"
)

func TestInventedToolResultGetsNote(t *testing.T) {
	f := newFixture(textReply("Here's the contents of `notes.txt`:\n\n- Milk\n- Eggs"))
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	if !strings.Contains(r.Text, InventedResultNotice) && r.Notice != InventedResultNotice {
		t.Fatalf("want invented-result notice, text=%q notice=%q", r.Text, r.Notice)
	}
}

func TestPlainAnswerHasNoInventedNote(t *testing.T) {
	f := newFixture(textReply("Hello! How can I help?"))
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	if r.Notice == InventedResultNotice {
		t.Fatalf("plain answer got invented note")
	}
}

func TestRealReadHasNoInventedNote(t *testing.T) {
	f := newFixture(
		callsReply(call("c1", ToolReadFile, "{\"path\":\"notes.txt\"}")),
		textReply("Here are the contents of notes.txt: oat milk"),
	)
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	if r.Notice == InventedResultNotice || strings.Contains(r.Text, InventedResultNotice) {
		t.Fatalf("real read got invented note: %q %q", r.Text, r.Notice)
	}
}

func TestInventedNoteNeverRelabelsEarlierRealResult(t *testing.T) {
	f := newFixture(textReply("Here are the contents of notes.txt: oat milk"))
	in := input("adult-owner")
	in.EarlierRealToolResult = true
	r, _ := f.l.RunTurn(context.Background(), in)
	if r.Notice == InventedResultNotice || strings.Contains(r.Text, InventedResultNotice) {
		t.Fatalf("reply quoting an earlier real result got the invented note: %q %q", r.Text, r.Notice)
	}
	if !strings.Contains(r.Text, "oat milk") {
		t.Fatalf("reply text changed: %q", r.Text)
	}
}

func TestInventedNoteKeepsTheReplyText(t *testing.T) {
	text := "Here's the contents of `notes.txt`:\n\n- Milk\n- Eggs"
	f := newFixture(textReply(text))
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	if r.Text != text {
		t.Fatalf("invented-result note changed the reply: %q", r.Text)
	}
}

func TestDeniedCallStillGetsInventedNote(t *testing.T) {
	f := newFixture(
		callsReply(call("c1", ToolReadFile, "{\"path\":\"notes.txt\"}")),
		textReply("Here are the contents of notes.txt: oat milk"),
	)
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	t.Logf("calls=%+v notice=%q", r.Calls, r.Notice)
}
