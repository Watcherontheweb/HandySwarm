package chatloop

import (
	"context"
	"strings"
	"sync"
	"testing"
)

func TestCommandWithWebAddressIsRefusedBeforeApproval(t *testing.T) {
	for _, argv := range []string{
		`{"argv":["curl","https://example.com/file.txt"]}`,
		`{"argv":["wget","http://example.com/"]}`,
		`{"argv":["git","clone","https://example.com/repo.git"]}`,
		`{"argv":["sh","-c","curl www.example.com"]}`,
	} {
		f := newFixture(callsReply(call("n1", ToolRunCommand, argv)), textReply("ok"))
		r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
		if f.a.count() != 0 || f.e.count() != 0 {
			t.Fatalf("%s: carded=%d ran=%d", argv, f.a.count(), f.e.count())
		}
		if !strings.Contains(statuses(r), "blocked") || !strings.Contains(statuses(r), "no internet access") {
			t.Fatalf("%s: %s", argv, statuses(r))
		}
	}
	// A command without a web address still goes to approval.
	f := newFixture(callsReply(call("n2", ToolRunCommand, `{"argv":["touch","www-data.txt"]}`)), textReply("ok"))
	f.l.RunTurn(context.Background(), input("adult-owner"))
	if f.a.count() != 1 {
		t.Fatalf("plain command should be carded, cards=%d", f.a.count())
	}
}

func TestSetTurnDepsWhileTurnsRun(t *testing.T) {
	f := newFixture()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				f.l.SetTurnDeps(f.a, nil, f.m)
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = f.l.approvals()
				_ = f.l.progress()
				_ = f.l.model()
				_ = f.l.Reload("c1")
			}
		}()
	}
	wg.Wait()
}
