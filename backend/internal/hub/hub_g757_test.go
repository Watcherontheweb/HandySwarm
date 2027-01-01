package hub

import (
	"fmt"
	"sync"
	"testing"
)

// readFrame pulls the next queued frame without blocking; it reports whether one was queued.
func readFrame(t *testing.T, c *Client) ([]byte, bool) {
	t.Helper()
	select {
	case f := <-c.Send:
		return f, true
	default:
		return nil, false
	}
}

// isClosed reports whether the client's Done channel has been closed.
func isClosed(c *Client) bool {
	select {
	case <-c.Done:
		return true
	default:
		return false
	}
}

// newClient registers a client and consumes the READY frame Register always queues, so later
// readFrame calls see only frames produced by Publish.
func newClient(t *testing.T, h *Hub, userID, session string) *Client {
	t.Helper()
	c := h.Register(userID, session, []byte("ready"))
	f, ok := readFrame(t, c)
	if !ok || string(f) != "ready" {
		t.Fatalf("Register did not queue the first frame for %s: got %q ok=%v", userID, f, ok)
	}
	if isClosed(c) {
		t.Fatalf("a freshly registered client %s must not be closed", userID)
	}
	if c.Overflowed() {
		t.Fatalf("a freshly registered client %s must not be flagged overflowed", userID)
	}
	if c.UserID != userID || c.Session != session {
		t.Fatalf("client identity not set: user=%q session=%q", c.UserID, c.Session)
	}
	return c
}

func TestG3Hub_RegisterQueuesFirstFrame(t *testing.T) {
	h := New()
	c := h.Register("owner-1", "sess-a", []byte("ready"))

	f, ok := readFrame(t, c)
	if !ok || string(f) != "ready" {
		t.Fatalf("Register did not queue the first frame: got %q ok=%v", f, ok)
	}
	if h.Count() != 1 {
		t.Fatalf("Count = %d, want 1", h.Count())
	}
	if isClosed(c) {
		t.Fatal("a freshly registered client must not be closed")
	}
	if c.Overflowed() {
		t.Fatal("a freshly registered client must not be flagged overflowed")
	}
	if c.UserID != "owner-1" || c.Session != "sess-a" {
		t.Fatalf("client identity not set: user=%q session=%q", c.UserID, c.Session)
	}
}

func TestG3Hub_PublishNilAudienceReachesEveryone(t *testing.T) {
	h := New()
	a := newClient(t, h, "owner-1", "sess-a")
	b := newClient(t, h, "adult-1", "sess-b")

	h.Publish([]byte("frame"), nil)

	for _, c := range []*Client{a, b} {
		f, ok := readFrame(t, c)
		if !ok || string(f) != "frame" {
			t.Fatalf("client %s did not receive the frame with a nil audience", c.UserID)
		}
	}
	if h.Count() != 2 {
		t.Fatalf("Count = %d, want 2", h.Count())
	}
}

func TestG3Hub_PublishAudienceFiltersByUser(t *testing.T) {
	h := New()
	owner := newClient(t, h, "owner-1", "sess-a")
	adult := newClient(t, h, "adult-1", "sess-b")

	h.Publish([]byte("secret"), map[string]bool{"owner-1": true})

	f, ok := readFrame(t, owner)
	if !ok || string(f) != "secret" {
		t.Fatal("audience member did not receive the frame")
	}
	if _, ok := readFrame(t, adult); ok {
		t.Fatal("non-audience client received the frame")
	}
	if h.Count() != 2 {
		t.Fatalf("Count = %d after an audience publish, want 2", h.Count())
	}
}

func TestG3Hub_PublishAudienceFalseValueExcludes(t *testing.T) {
	h := New()
	c := newClient(t, h, "owner-1", "sess-a")

	h.Publish([]byte("frame"), map[string]bool{"owner-1": false})

	if _, ok := readFrame(t, c); ok {
		t.Fatal("a false audience entry must exclude the user")
	}
	if h.Count() != 1 {
		t.Fatalf("Count = %d after an excluded publish, want 1", h.Count())
	}
}

func TestG3Hub_PublishEmptyAudienceReachesNobody(t *testing.T) {
	h := New()
	c := newClient(t, h, "owner-1", "sess-a")

	h.Publish([]byte("frame"), map[string]bool{})

	if _, ok := readFrame(t, c); ok {
		t.Fatal("an empty audience map must exclude every user")
	}
	if h.Count() != 1 {
		t.Fatalf("Count = %d after an empty-audience publish, want 1", h.Count())
	}
}

func TestG3Hub_PublishFullBufferDropsClientAndFlagsOverflow(t *testing.T) {
	h := New()
	c := h.Register("owner-1", "sess-a", []byte("first")) // 1 of 256 slots used

	// Fill the remaining 255 slots so the next Publish cannot queue.
	for i := 0; i < 255; i++ {
		h.Publish([]byte("fill"), nil)
	}
	if h.Count() != 1 {
		t.Fatalf("Count = %d while the buffer is filling, want 1", h.Count())
	}

	h.Publish([]byte("overflow"), nil)

	if !isClosed(c) {
		t.Fatal("a client dropped for a full buffer must be closed")
	}
	if !c.Overflowed() {
		t.Fatal("a client dropped for a full buffer must report Overflowed")
	}
	if h.Count() != 0 {
		t.Fatalf("Count = %d after the drop, want 0", h.Count())
	}

	// A later Publish must not resurrect or panic on the dropped client.
	h.Publish([]byte("after"), nil)
	if h.Count() != 0 {
		t.Fatalf("Count = %d after a publish post-drop, want 0", h.Count())
	}
}

func TestG3Hub_PublishFullBufferDropsOnlyTheSlowClient(t *testing.T) {
	h := New()
	slow := h.Register("owner-1", "sess-a", []byte("first")) // 1 of 256 slots used
	fast := newClient(t, h, "adult-1", "sess-b")             // 0 of 256 slots used

	// Fill only the slow client's buffer, so the fast client keeps room for the overflow frame.
	onlySlow := map[string]bool{"owner-1": true}
	for i := 0; i < 255; i++ {
		h.Publish([]byte("fill"), onlySlow)
	}
	if h.Count() != 2 {
		t.Fatalf("Count = %d while the slow buffer is filling, want 2", h.Count())
	}

	h.Publish([]byte("overflow"), nil)

	if !isClosed(slow) || !slow.Overflowed() {
		t.Fatal("the client with the full buffer must be closed and flagged overflowed")
	}
	if isClosed(fast) {
		t.Fatal("a client with room in its buffer must not be dropped")
	}
	if f, ok := readFrame(t, fast); !ok || string(f) != "overflow" {
		t.Fatalf("the healthy client did not receive the overflow frame: got %q ok=%v", f, ok)
	}
	if h.Count() != 1 {
		t.Fatalf("Count = %d after dropping only the slow client, want 1", h.Count())
	}
}

func TestG3Hub_UnregisterRemovesAndCloses(t *testing.T) {
	h := New()
	c := newClient(t, h, "owner-1", "sess-a")

	h.Unregister(c)

	if !isClosed(c) {
		t.Fatal("Unregister must close the client")
	}
	if h.Count() != 0 {
		t.Fatalf("Count = %d after Unregister, want 0", h.Count())
	}

	// Unregistering twice must be safe and stay consistent.
	h.Unregister(c)
	if h.Count() != 0 {
		t.Fatalf("Count = %d after a second Unregister, want 0", h.Count())
	}
}

func TestG3Hub_UnregisterLeavesOtherClients(t *testing.T) {
	h := New()
	a := newClient(t, h, "owner-1", "sess-a")
	b := newClient(t, h, "adult-1", "sess-b")

	h.Unregister(a)

	if !isClosed(a) {
		t.Fatal("Unregister must close the named client")
	}
	if isClosed(b) {
		t.Fatal("Unregister must not close another client")
	}
	h.Publish([]byte("frame"), nil)
	if f, ok := readFrame(t, b); !ok || string(f) != "frame" {
		t.Fatalf("the remaining client did not receive the frame: got %q ok=%v", f, ok)
	}
	if h.Count() != 1 {
		t.Fatalf("Count = %d after one Unregister, want 1", h.Count())
	}
}

func TestG3Hub_CloseSessionClosesOnlyMatchingSession(t *testing.T) {
	h := New()
	a := newClient(t, h, "owner-1", "sess-a")
	b := newClient(t, h, "owner-1", "sess-b")

	h.CloseSession("sess-a")

	if !isClosed(a) {
		t.Fatal("CloseSession must close the matching session's client")
	}
	if isClosed(b) {
		t.Fatal("CloseSession must not close a different session's client")
	}
	if h.Count() != 1 {
		t.Fatalf("Count = %d after CloseSession, want 1", h.Count())
	}

	// The surviving client still receives frames.
	h.Publish([]byte("frame"), nil)
	if f, ok := readFrame(t, b); !ok || string(f) != "frame" {
		t.Fatalf("the surviving client did not receive the frame: got %q ok=%v", f, ok)
	}
}

func TestG3Hub_CloseSessionUnknownIsNoOp(t *testing.T) {
	h := New()
	c := newClient(t, h, "owner-1", "sess-a")

	h.CloseSession("sess-none")

	if isClosed(c) {
		t.Fatal("CloseSession with an unknown session must not close anyone")
	}
	if h.Count() != 1 {
		t.Fatalf("Count = %d after an unknown CloseSession, want 1", h.Count())
	}
}

func TestG3Hub_CloseAllClosesEveryone(t *testing.T) {
	h := New()
	a := newClient(t, h, "owner-1", "sess-a")
	b := newClient(t, h, "adult-1", "sess-b")

	h.CloseAll()

	if !isClosed(a) || !isClosed(b) {
		t.Fatal("CloseAll must close every client")
	}
	if h.Count() != 0 {
		t.Fatalf("Count = %d after CloseAll, want 0", h.Count())
	}

	// Publish after CloseAll delivers to nobody and does not panic.
	h.Publish([]byte("frame"), nil)
	if _, ok := readFrame(t, a); ok {
		t.Fatal("a closed client must not receive frames")
	}
	if _, ok := readFrame(t, b); ok {
		t.Fatal("a closed client must not receive frames")
	}
}

func TestG3Hub_CloseAllOnEmptyHubIsNoOp(t *testing.T) {
	h := New()

	h.CloseAll()

	if h.Count() != 0 {
		t.Fatalf("Count = %d after CloseAll on an empty hub, want 0", h.Count())
	}
}

func TestG3Hub_OverflowedFalseForNormalTraffic(t *testing.T) {
	h := New()
	c := newClient(t, h, "owner-1", "sess-a")

	for i := 0; i < 10; i++ {
		h.Publish([]byte("frame"), nil)
	}
	for i := 0; i < 10; i++ {
		if _, ok := readFrame(t, c); !ok {
			t.Fatalf("frame %d missing for a healthy client", i)
		}
	}

	if c.Overflowed() {
		t.Fatal("Overflowed must stay false for a client that never overflowed")
	}
	if isClosed(c) {
		t.Fatal("a healthy client must not be closed")
	}
	if h.Count() != 1 {
		t.Fatalf("Count = %d for a healthy client, want 1", h.Count())
	}
}

func TestG3Hub_ConcurrentRegisterPublishClose(t *testing.T) {
	h := New()
	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			user := fmt.Sprintf("user-%d", n)
			session := fmt.Sprintf("sess-%d", n)
			c := h.Register(user, session, []byte("ready"))
			for j := 0; j < 20; j++ {
				h.Publish([]byte("frame"), map[string]bool{user: true})
			}
			h.CloseSession(session)
			h.Unregister(c)
		}(i)
	}
	wg.Wait()

	if h.Count() != 0 {
		t.Fatalf("Count = %d after every worker finished, want 0", h.Count())
	}
}
