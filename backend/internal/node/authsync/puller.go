package authsync

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// DefaultBudget is the per-peer fetch-by-hash budget of one Pull when a
// PullerConfig leaves Budget at zero.
const DefaultBudget = 64

// ErrBudget reports that one Pull spent its whole fetch-by-hash budget. It
// ends this Pull only: nothing is marked rejected and a valid entry is never
// refused permanently.
var ErrBudget = errors.New("authsync: fetch budget spent")

// ErrParentMissing reports that an entry could not be stored because one of
// its parents is not stored and verified yet.
var ErrParentMissing = errors.New("authsync: parent is not stored")

// Store is what a Puller appends to. *authlog.Log satisfies it.
type Store interface {
	Get(hash string) (entry.Entry, error)
	Append(e entry.Entry) (int64, error)
	Heads() ([]string, error)
}

// SignerStore is an optional Store that also reports the highest signer
// sequence number it holds for one signer.
type SignerStore interface {
	Store
	SignerSeq(kind, id string) (uint64, error)
}

// CopyPolicy decides, for every received entry, whether this node keeps a
// copy. The default keeps everything; G3-21 installs the duplicate copy cap
// through SetCopyPolicy without editing this file.
type CopyPolicy interface {
	Allow(e entry.Entry) error
}

// CopyPolicyFunc adapts a function to CopyPolicy.
type CopyPolicyFunc func(e entry.Entry) error

// Allow calls f.
func (f CopyPolicyFunc) Allow(e entry.Entry) error { return f(e) }

// copyPolicy is the installed policy; nil is the no-op default.
var copyPolicy CopyPolicy

// SetCopyPolicy installs p as the copy policy. A nil p restores the no-op
// default, which keeps every entry.
func SetCopyPolicy(p CopyPolicy) { copyPolicy = p }

// CopyPolicyInstalled returns the installed policy, or nil for the default.
func CopyPolicyInstalled() CopyPolicy { return copyPolicy }

func copyAllowed(e entry.Entry) error {
	if copyPolicy == nil {
		return nil
	}
	return copyPolicy.Allow(e)
}

// PullerConfig builds a Puller. Store is required; Folder, Verifier and
// CheckpointSink are optional.
type PullerConfig struct {
	Store          Store
	Folder         *fold.Folder
	Verifier       EntryVerifier
	Budget         int
	CheckpointSink func(authlog.Checkpoint)
}

// Puller pulls one peer at a time. It is not safe for concurrent use and never
// starts a goroutine: the caller decides when Pull runs.
type Puller struct {
	store  Store
	folder *fold.Folder
	v      EntryVerifier
	budget int
	sink   func(authlog.Checkpoint)

	// per-Pull state
	spent   int
	dropped map[string]error
	fetched []string
	cps     []authlog.Checkpoint
}

// NewPuller returns a Puller for cfg.
func NewPuller(cfg PullerConfig) (*Puller, error) {
	if cfg.Store == nil {
		return nil, errors.New("authsync: puller needs a store")
	}
	budget := cfg.Budget
	if budget <= 0 {
		budget = DefaultBudget
	}
	v := cfg.Verifier
	if v == nil {
		v = defaultVerifier{}
	}
	return &Puller{store: cfg.Store, folder: cfg.Folder, v: v, budget: budget, sink: cfg.CheckpointSink}, nil
}

// Dropped returns the entries this Pull dropped, by hash. The map is empty
// after a Pull that dropped nothing and is never a rejection list.
func (p *Puller) Dropped() map[string]error { return p.dropped }

// Fetched returns the entry hashes this Pull fetched, in fetch order.
func (p *Puller) Fetched() []string { return append([]string(nil), p.fetched...) }

// Checkpoints returns the checkpoints this Pull accepted, in the order they
// were accepted.
func (p *Puller) Checkpoints() []authlog.Checkpoint {
	return append([]authlog.Checkpoint(nil), p.cps...)
}

// Pull synchronises one peer: it compares heads, pulls the missing entries of
// every signer and every head, fetches missing parents and cited checkpoints
// before the entries that cite them, and appends through the store only when
// every parent is stored and verified. Spending the fetch-by-hash budget ends
// this Pull with ErrBudget.
func (p *Puller) Pull(ctx context.Context, c *Client) error {
	p.spent = 0
	p.dropped = map[string]error{}
	p.fetched = nil
	p.cps = nil
	if p.store == nil || c == nil {
		return errors.New("authsync: puller needs a store and a client")
	}
	heads, err := c.Heads(ctx)
	if err != nil {
		return err
	}
	for _, h := range heads.Heads {
		if err := p.fetchEntry(ctx, c, h, map[string]bool{}); err != nil {
			return err
		}
	}
	for _, tip := range heads.Signers {
		after, err := p.signerSeq(tip.Kind, tip.ID)
		if err != nil {
			return err
		}
		entries, err := c.SignerEntries(ctx, tip.Kind, tip.ID, after)
		if errors.Is(err, ErrUnverified) {
			// The peer's batch for this signer holds a bad copy. Skip the
			// batch for this pull; the entries still arrive by hash from the
			// heads, where each bad copy is dropped on its own.
			continue
		}
		if err != nil {
			return err
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].SignerSeq < entries[j].SignerSeq })
		for _, e := range entries {
			if err := p.accept(ctx, c, e, map[string]bool{}); err != nil {
				return err
			}
		}
	}
	seen := map[string]bool{}
	for _, node := range heads.Quorum {
		if err := p.fetchCheckpoints(ctx, c, node, seen); err != nil {
			return err
		}
	}
	return nil
}

func (p *Puller) signerSeq(kind, id string) (uint64, error) {
	if ss, ok := p.store.(SignerStore); ok {
		return ss.SignerSeq(kind, id)
	}
	return 0, nil
}

// fetchEntry pulls one entry by hash, fetching its parents first.
func (p *Puller) fetchEntry(ctx context.Context, c *Client, hash string, seen map[string]bool) error {
	if hash == "" || seen[hash] {
		return nil
	}
	seen[hash] = true
	if _, err := p.store.Get(hash); err == nil {
		return nil
	} else if !errors.Is(err, authlog.ErrNotFound) {
		return err
	}
	if err := p.spend(); err != nil {
		return err
	}
	e, err := c.Entry(ctx, hash)
	if errors.Is(err, ErrUnverified) {
		// A bad copy is dropped for this pull only: a correct copy may still
		// arrive later, so nothing is recorded as permanently rejected.
		p.dropped[hash] = err
		return nil
	}
	if err != nil {
		return err
	}
	p.fetched = append(p.fetched, hash)
	return p.accept(ctx, c, e, seen)
}

// accept verifies one received entry, fetches its parents first and stores it
// only when every parent is stored. An entry that fails verification is
// dropped for this Pull only.
func (p *Puller) accept(ctx context.Context, c *Client, e entry.Entry, seen map[string]bool) error {
	h, err := entry.Hash(e)
	if err != nil {
		return err
	}
	if err := copyAllowed(e); err != nil {
		p.dropped[h] = err
		return nil
	}
	if err := c.VerifyEntry(e); err != nil {
		p.dropped[h] = err
		return nil
	}
	parents := append([]string(nil), e.Parents...)
	if e.Admission != nil {
		parents = append(parents, e.Admission.Parents...)
	}
	for _, ph := range parents {
		if ph == "" || seen[ph] {
			continue
		}
		if err := p.fetchEntry(ctx, c, ph, seen); err != nil {
			return err
		}
	}
	for _, ph := range parents {
		if ph == "" {
			continue
		}
		if _, err := p.store.Get(ph); err != nil {
			return fmt.Errorf("%w: %s", ErrParentMissing, ph)
		}
	}
	if _, err := p.store.Get(h); err == nil {
		return nil
	}
	if _, err := p.store.Append(e); err != nil {
		return err
	}
	if p.folder != nil {
		_, _ = p.folder.Add(e)
	}
	return nil
}

// fetchCheckpoints pulls one node's checkpoint chain, fetching the chains of
// every node it cites first (plan 4.3: cited checkpoints are dependencies).
func (p *Puller) fetchCheckpoints(ctx context.Context, c *Client, node string, seen map[string]bool) error {
	if node == "" || seen[node] {
		return nil
	}
	seen[node] = true
	if err := p.spend(); err != nil {
		return err
	}
	cps, err := c.Checkpoints(ctx, node, 0)
	if err != nil {
		return err
	}
	for _, cp := range cps {
		for cited := range cp.Citations {
			if cited == "" || cited == node {
				continue
			}
			if err := p.fetchCheckpoints(ctx, c, cited, seen); err != nil {
				return err
			}
		}
	}
	for _, cp := range cps {
		p.cps = append(p.cps, cp)
		if p.sink != nil {
			p.sink(cp)
		}
	}
	return nil
}

// spend charges one fetch-by-hash against this Pull's budget.
func (p *Puller) spend() error {
	if p.spent >= p.budget {
		return ErrBudget
	}
	p.spent++
	return nil
}
