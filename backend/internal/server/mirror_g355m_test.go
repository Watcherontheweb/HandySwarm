package server

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// G3-55m: the Gate 2 users mirror feed is retired. G3-55 and G3-55r moved set B and the messages to the node, so the
// feed client, the applier and Options.MirrorPoll have no job. These tests state that the symbols are gone and that a
// sign-in for a principal the GUI database does not know is answered as for any unknown principal. Synthetic ids only.

// g355mFeedFiles are the internal/server files that carried the mirror feed before G3-55m.
var g355mFeedFiles = []string{"mirrorfeed.go", "feedclient.go", "server.go", "peer.go", "passkeyroutes.go", "authroutes.go", "nodesocketguard.go"}

// g355mRetiredSymbols are the feed symbols G3-55m removed; none of them may appear in the files above again.
var g355mRetiredSymbols = []string{"FeedClient", "NewFeedClient", "ErrFeedBackwards", "NewApplier", "type Applier", "MirrorPoll"}

// TestG3Mirror_FeedRetired scans the files that carried the feed: the feed client, the applier and the MirrorPoll
// option no longer exist there.
func TestG3Mirror_FeedRetired(t *testing.T) {
	for _, name := range g355mFeedFiles {
		src, err := os.ReadFile(name)
		if err != nil {
			if os.IsNotExist(err) {
				continue // the file went with the feed: retired
			}
			t.Fatalf("reading %s: %v", name, err)
		}
		for _, sym := range g355mRetiredSymbols {
			if strings.Contains(string(src), sym) {
				t.Errorf("%s still mentions %q", name, sym)
			}
		}
	}
}

// TestG3Mirror_NoMirrorPollOption: Options has no MirrorPoll field any more, so no caller can ask for a catch-up.
func TestG3Mirror_NoMirrorPollOption(t *testing.T) {
	if _, ok := reflect.TypeOf(Options{}).FieldByName("MirrorPoll"); ok {
		t.Fatal("Options still has a MirrorPoll field")
	}
}

// TestG3Mirror_SigninDoesNotCatchUpThroughAFeed: a passkey sign-in whose certificate names a principal the GUI
// database does not know stays waiting, makes no session and asks the node for nothing. The lookup is not retried
// through a feed any more (G3-53/G3-55 supply the record on the node side).
func TestG3Mirror_SigninDoesNotCatchUpThroughAFeed(t *testing.T) {
	src, err := os.ReadFile("passkeyroutes.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "MirrorPoll") {
		t.Fatal("passkeyroutes.go still catches up through a feed")
	}
	p := newPKEnv(t, true, nil)
	key := pkKey(1)
	jar := p.start(key, nil)
	p.done("owner-1", key, false)
	for i := 0; i < 2; i++ {
		_, m, r := p.result(jar, "")
		if m["signed_in"] != false || m["state"] != "waiting" {
			t.Fatalf("call %d: %v", i, m)
		}
		if r.cookies[cookieSession] != nil {
			t.Fatalf("call %d: a session was made for an unknown principal", i)
		}
	}
	if b := p.begunIDs(); len(b) != 0 {
		t.Fatalf("the node was asked to begin %d sessions", len(b))
	}
}
