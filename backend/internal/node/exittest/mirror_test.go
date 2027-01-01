package exittest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// G3-55m: the Gate 2 users mirror feed is retired. G3-55 and G3-55r moved set B and the messages to the node, so the
// feed client, the applier and Options.MirrorPoll have no job and are gone from internal/server. This test states
// that; the Gate 2 exit tests that drove the feed through it are removed with it.

// g355mServerDir is internal/server, relative to this package.
var g355mServerDir = filepath.Join("..", "..", "internal", "server")

// g355mFeedFiles are the internal/server files that carried the mirror feed before G3-55m. The five that only held
// feed code (mirrorfeed.go, mirrorfeed_test.go, feedclient.go, feedclient_test.go, setb_nodepos_test.go) are gone
// for good; the rest must still exist and must no longer mention the feed.
var g355mFeedFiles = []string{"mirrorfeed.go", "feedclient.go", "server.go", "peer.go", "passkeyroutes.go", "authroutes.go", "nodesocketguard.go"}

// g355mGoneFiles are the internal/server files G3-55m deleted; the lander removes them, so they must not be back.
var g355mGoneFiles = []string{"mirrorfeed.go", "mirrorfeed_test.go", "feedclient.go", "feedclient_test.go", "setb_nodepos_test.go"}

// g355mRetiredSymbols are the feed symbols G3-55m removed; none of them may appear in the files above again.
var g355mRetiredSymbols = []string{"FeedClient", "NewFeedClient", "ErrFeedBackwards", "NewApplier", "type Applier", "MirrorPoll"}

// TestG3Mirror_FeedRetired: the mirror feed is gone from internal/server. A feed file that no longer exists is
// retired (that is the point); a feed file that still exists must not mention any feed symbol.
func TestG3Mirror_FeedRetired(t *testing.T) {
	for _, name := range g355mFeedFiles {
		src, err := os.ReadFile(filepath.Join(g355mServerDir, name))
		if err != nil {
			if os.IsNotExist(err) {
				continue // the file went with the feed: retired
			}
			t.Fatalf("reading internal/server/%s: %v", name, err)
		}
		for _, sym := range g355mRetiredSymbols {
			if strings.Contains(string(src), sym) {
				t.Errorf("internal/server/%s still mentions %q", name, sym)
			}
		}
	}
}

// TestG3Mirror_FeedFilesAreGone: the five files that only held feed code are not in internal/server any more.
func TestG3Mirror_FeedFilesAreGone(t *testing.T) {
	for _, name := range g355mGoneFiles {
		if _, err := os.Stat(filepath.Join(g355mServerDir, name)); err == nil {
			t.Errorf("internal/server/%s is still there", name)
		} else if !os.IsNotExist(err) {
			t.Fatalf("stat internal/server/%s: %v", name, err)
		}
	}
}
