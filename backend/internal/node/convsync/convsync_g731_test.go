package convsync

import (
	"net/http"
	"testing"
)

// A path with a conversation id but no sub path must be refused, not panic.
func TestG731_NoSubPathIsRefused(t *testing.T) {
	for _, p := range []string{Prefix + "conv-1", Prefix + "conv-1/"} {
		if _, _, ok := splitPath(p); ok {
			t.Fatalf("splitPath(%q) accepted a path with no sub path", p)
		}
	}
	if conv, sub, ok := splitPath(Prefix + "conv-1/heads"); !ok || conv != "conv-1" || sub != "heads" {
		t.Fatalf("splitPath on a full path = %q, %q, %v", conv, sub, ok)
	}
}

func TestG731_ServerRefusesNoSubPath(t *testing.T) {
	priv := g727Key(t)
	g727Register(t, "node-a", priv)
	dir := NewMemoryDirectory()
	dir.Set(Conversation{ID: "conv-1", Participants: []string{"owner-1"}})
	srv := g727Server(t, g727State(t), dir, NewMemoryStore(), nil)
	for _, p := range []string{Prefix + "conv-1", Prefix + "conv-1/"} {
		g727WantRefused(t, g727Do(t, srv.Handler(), http.MethodGet, p, "node-a"))
	}
}
