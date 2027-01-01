package exittest3

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/authsync"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/netsim"
)

// asleepIDs is the synthetic three-node set this topic is specified over.
var asleepIDs = []string{"node-a", "node-b", "node-c"}

// asleepSender delivers a pushed entry to a member unless that member is
// asleep, in which case the delivery is queued for its wake.
type asleepSender struct {
	net *netsim.Net

	mu      sync.Mutex
	queued  map[string][]string
	deliver map[string][]string
}

func newAsleepSender(n *netsim.Net) *asleepSender {
	return &asleepSender{net: n, queued: map[string][]string{}, deliver: map[string][]string{}}
}

func (s *asleepSender) SendEntry(_ context.Context, member string, e entry.Entry) error {
	h, err := entry.Hash(e)
	if err != nil {
		return err
	}
	nd, err := s.net.Node(member)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if nd.Sleeping() {
		s.queued[member] = append(s.queued[member], h)
		return nil
	}
	s.deliver[member] = append(s.deliver[member], h)
	return nil
}

// deliverWake hands the sleeper everything queued for it, as a catch-up pull on
// wake would.
func (s *asleepSender) deliverWake(member string) ([]string, error) {
	nd, err := s.net.Node(member)
	if err != nil {
		return nil, err
	}
	if nd.Sleeping() {
		return nil, fmt.Errorf("member %s is still asleep", member)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]string(nil), s.queued[member]...)
	s.queued[member] = nil
	s.deliver[member] = append(s.deliver[member], out...)
	return out, nil
}

func (s *asleepSender) delivered(member string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.deliver[member]...)
}

func (s *asleepSender) pending(member string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queued[member])
}

// asleepCoverage acknowledges a member only once its delivery list covers the
// entry: a member acknowledges through a checkpoint that covers what it stored
// and folded, never through a notice.
type asleepCoverage struct {
	sender *asleepSender
}

func (c asleepCoverage) Covers(member, entryHash string) (bool, error) {
	for _, h := range c.sender.delivered(member) {
		if h == entryHash {
			return true, nil
		}
	}
	return false, nil
}

// asleepEntry builds a revocation-class entry with a synthetic body.
func asleepEntry(t *testing.T, kind, id string) entry.Entry {
	t.Helper()
	body, err := json.Marshal(map[string]string{"credential": id})
	if err != nil {
		t.Fatalf("body: %v", err)
	}
	e := entry.Entry{
		V:         1,
		Kind:      kind,
		Household: "household-test",
		Signer:    entry.Signer{Kind: entry.SignerCredential, ID: "owner-1"},
		Body:      body,
	}
	if _, err := entry.Hash(e); err != nil {
		t.Fatalf("hash: %v", err)
	}
	return e
}

// TestG3Exit_OneOfThreeAsleep is the specification for this topic: with one of
// three nodes asleep, admissions and revocations still proceed on the awake two
// and are reported done on their majority acknowledgement, clock confirmation
// still works on the awake nodes, and the sleeper catches up on wake. Arrival
// order is shuffled and the whole run is repeated, so a rebuild gives the same
// answer.
func TestG3Exit_OneOfThreeAsleep(t *testing.T) {
	netsim.ThreeNode(t, func(n *netsim.Net) {
		runs := 0
		for _, seed := range []int64{1, 2, 3} {
			run := func() {
				runs++
				sender := newAsleepSender(n)
				pusher := authsync.NewPusher(asleepIDs, sender, asleepCoverage{sender: sender})

				// node-c is asleep: nothing reaches it.
				if err := n.Sleep("node-c"); err != nil {
					t.Fatalf("sleep node-c: %v", err)
				}
				nd, err := n.Node("node-c")
				if err != nil {
					t.Fatalf("node node-c: %v", err)
				}
				if !nd.Sleeping() {
					t.Fatal("node-c is not asleep")
				}

				// Clock confirmation still works on the awake two while the
				// third is asleep: their checkpoint sequence numbers advance.
				for _, id := range []string{"node-a", "node-b"} {
					n.Clocks().Advance(id, 1000)
					first, err := n.Checkpoint(id, fmt.Sprintf("asleep-%d-%d-first", seed, runs))
					if err != nil {
						t.Fatalf("checkpoint %s: %v", id, err)
					}
					second, err := n.Checkpoint(id, fmt.Sprintf("asleep-%d-%d-second", seed, runs))
					if err != nil {
						t.Fatalf("checkpoint %s: %v", id, err)
					}
					if second.Seq <= first.Seq {
						t.Fatalf("checkpoint sequence of %s did not advance: %d then %d", id, first.Seq, second.Seq)
					}
				}

				// Admissions and revocations travel to every member; the
				// sleeper's copies queue for its wake.
				revs := []entry.Entry{
					asleepEntry(t, "credential.revoke", "cred-1"),
					asleepEntry(t, "session.revoke", "sess-1"),
					asleepEntry(t, "grant.revoke", "grant-1"),
				}
				order := append([]string(nil), asleepIDs...)
				sort.Slice(order, func(i, j int) bool {
					return seed+int64(order[i][5]) < seed+int64(order[j][5])
				})
				for i, e := range revs {
					members := append([]string(nil), order...)
					if i%2 == 1 {
						cut := len(order) - 1 - i%len(order)
						members = append([]string(nil), order[cut:]...)
						members = append(members, order[:cut]...)
					}
					res, err := pusher.PushRevocation(context.Background(), members, e)
					if err != nil {
						t.Fatalf("push revocation: %v", err)
					}
					if len(res.Sent) != len(members) {
						t.Fatalf("revocation reached %d of %d members", len(res.Sent), len(members))
					}
				}

				// The sleeper received nothing while it slept.
				if got := len(nd.Received()); got != 0 {
					t.Fatalf("the sleeping node received %d items", got)
				}
				if sender.pending("node-c") != len(revs) {
					t.Fatalf("the sleeper has %d queued revocations, want %d", sender.pending("node-c"), len(revs))
				}

				// The awake two are a majority of the full set, so the
				// revocations are reported done without waiting for the
				// sleeper.
				for _, e := range revs {
					prog, err := pusher.Progress(context.Background(), asleepIDs, e)
					if err != nil {
						t.Fatalf("progress: %v", err)
					}
					if !prog.Done {
						t.Fatalf("revocation is not done on the awake majority: %+v", prog)
					}
					if prog.AckedCount != 2 {
						t.Fatalf("revocation acked by %d members, want 2", prog.AckedCount)
					}
				}

				// On wake the sleeper catches up, and then all three ack.
				if err := n.Wake("node-c"); err != nil {
					t.Fatalf("wake node-c: %v", err)
				}
				caught, err := sender.deliverWake("node-c")
				if err != nil {
					t.Fatalf("catch up: %v", err)
				}
				if len(caught) != len(revs) {
					t.Fatalf("the sleeper caught up %d entries, want %d", len(caught), len(revs))
				}
				for _, e := range revs {
					prog, err := pusher.Progress(context.Background(), asleepIDs, e)
					if err != nil {
						t.Fatalf("progress: %v", err)
					}
					if !prog.Done || prog.AckedCount != 3 {
						t.Fatalf("after the wake, revocation progress is %+v", prog)
					}
				}

				// A heads notice from outside the set grants nothing.
				err = pusher.Notice(context.Background(), "node-z", nil)
				if !errors.Is(err, authsync.ErrUnknownMember) {
					t.Fatalf("forged notice error is %v, want ErrUnknownMember", err)
				}
			}
			run()
			run()
		}
	})
}
