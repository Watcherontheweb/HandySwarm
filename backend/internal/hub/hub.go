// Package hub fans gateway frames out to connected WebSocket clients, filtered per user.
package hub

import (
	"skeinworks/shim/internal/modelname"

	"sync"
)

// Client is one connected socket.
type Client struct {
	UserID  string
	Session string // session id hash, so logout can close its sockets
	Send    chan []byte
	once    sync.Once
	Done    chan struct{}

	overflowed bool // set when Publish drops the client for a full send buffer; distinct from a session end
}

func (c *Client) close() { c.once.Do(func() { close(c.Done) }) }

// Overflowed reports whether the client was dropped because its send buffer filled up. The gateway turns that into
// close code 4001 "resync" so the browser reconnects and reloads. Safe to read once Done is closed: the flag is
// written before the Done close that the reader waits on.
func (c *Client) Overflowed() bool { return c.overflowed }

// Hub is safe for concurrent use. Publish never blocks: a client whose buffer is full is dropped (it reconnects and
// gets a fresh READY), so one slow browser can't stall the server.
type Hub struct {
	mu      sync.Mutex
	clients map[*Client]struct{}
}

func New() *Hub { return &Hub{clients: map[*Client]struct{}{}} }

// Register adds a client with first queued as its first frame.
func (h *Hub) Register(userID, session string, first []byte) *Client {
	c := &Client{UserID: userID, Session: session, Send: make(chan []byte, 256), Done: make(chan struct{})}
	c.Send <- first
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()
	return c
}

func (h *Hub) Unregister(c *Client) {
	h.mu.Lock()
	delete(h.clients, c)
	h.mu.Unlock()
	c.close()
}

// Publish sends frame to every client whose user is in audience (nil audience = everyone).
func (h *Hub) Publish(frame []byte, audience map[string]bool) {
	frame = modelname.ScrubBytes(frame)
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		if audience != nil && !audience[c.UserID] {
			continue
		}
		select {
		case c.Send <- frame:
		default:
			c.overflowed = true // the gateway closes this socket with 4001 "resync", not "session ended"
			delete(h.clients, c)
			c.close()
		}
	}
}

// CloseSession disconnects every socket opened with a session (logout, re-login).
func (h *Hub) CloseSession(session string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		if c.Session == session {
			delete(h.clients, c)
			c.close()
		}
	}
}

// CloseAll disconnects everyone (shutdown).
func (h *Hub) CloseAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		delete(h.clients, c)
		c.close()
	}
}

// Count reports connected clients (tests).
func (h *Hub) Count() int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.clients) }
