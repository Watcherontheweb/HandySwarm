package server

import (
	"context"
	"fmt"
	"sync"
)

// memSetBNode is the shared fake node of the server tests (G3-55r). It stands in for the node's set B and
// conversation-log endpoints with plain memory: no socket, no database, nothing written to the GUI store. Tests that
// need the node to be silent or to ask for a signature set the fields.
type memSetBNode struct {
	mu         sync.Mutex
	workspaces []SetBWorkspace
	msgs       map[string][]SetBMessage
	sends      int
	failAll    error
	signing    *SigningRequired
}

func newMemSetBNode() *memSetBNode {
	return &memSetBNode{msgs: map[string][]SetBMessage{}}
}

func (f *memSetBNode) Workspaces(context.Context) ([]SetBWorkspace, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAll != nil {
		return nil, f.failAll
	}
	return append([]SetBWorkspace(nil), f.workspaces...), nil
}

func (f *memSetBNode) Messages(_ context.Context, conversation string, after int64) ([]SetBMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAll != nil {
		return nil, f.failAll
	}
	var out []SetBMessage
	for i, m := range f.msgs[conversation] {
		if int64(i+1) > after {
			out = append(out, m)
		}
	}
	return out, nil
}

func (f *memSetBNode) SendMessage(_ context.Context, conversation, content string) (SetBMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sends++
	if f.failAll != nil {
		return SetBMessage{}, f.failAll
	}
	if f.signing != nil {
		return SetBMessage{}, f.signing
	}
	n := len(f.msgs[conversation]) + 1
	m := SetBMessage{ID: fmt.Sprintf("fake-%s-%d", conversation, n), ConversationID: conversation, AuthorID: "fake-author", Content: content, CreatedAtMs: int64(n)}
	f.msgs[conversation] = append(f.msgs[conversation], m)
	return m, nil
}

// wireFakeNode gives s a fresh fake node and no archive, and returns the fake.
func wireFakeNode(s *Server) *memSetBNode {
	f := newMemSetBNode()
	SetBSource(s, f, nil)
	return f
}
