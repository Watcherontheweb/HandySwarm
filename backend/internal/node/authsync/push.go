// Package authsync carries authority entries between quorum members. This file
// holds the revocation-class push of plan 4.7: revocation-class entries travel
// to every member of the active quorum set first, a member folds what it
// received into its heads before it acknowledges, and the revocation is
// reported done once a majority of the full set has acknowledged. Nothing here
// waits: plan 4.3 says revocations never wait for confirmation, so every
// method returns as soon as the work it was given is done, and Progress is a
// read.
package authsync

import (
	"context"
	"errors"
	"sort"

	"skeinworks/shim/internal/node/entry"
)

// Errors reported by the revocation push. Compare with errors.Is.
var (
	// ErrNoMembers reports a push or a progress read with an empty member list.
	ErrNoMembers = errors.New("authsync: push needs at least one quorum member")
	// ErrNotRevocationClass reports an entry whose kind is not in the
	// revocation class: it does not travel first and is not reported by
	// RevocationClass.
	ErrNotRevocationClass = errors.New("authsync: entry is not revocation class")
	// ErrUnknownMember reports a heads notice from a node that is not in the
	// active quorum set. A notice from outside the set is refused and pulls
	// nothing.
	ErrUnknownMember = errors.New("authsync: heads notice from a node outside the quorum set")
	// ErrNoSender reports a push with no sender installed.
	ErrNoSender = errors.New("authsync: push has no sender")
	// ErrNoCoverage reports a progress read with no coverage source installed.
	ErrNoCoverage = errors.New("authsync: progress has no coverage source")
)

// revocationKinds is the one place the revocation class is listed (plan 4.7).
// Every kind below is pushed to every quorum member before anything else, is
// folded by a member before that member acknowledges, and is reported done on
// a majority acknowledgement of the full set.
//
// G3-22 adds the kinds it marks as revocation through RegisterRevocationKind;
// the list stays in this file.
var revocationKinds = map[string]bool{
	"credential.revoke":           true,
	"session.revoke":              true,
	"session.revoke_all":          true,
	"offer.revoke":                true,
	"node.revoke":                 true,
	"node.tier_set":               true,
	"quorum.ack":                  true,
	"grant.revoke":                true,
	"grant.reduce":                true,
	"recovery.withdraw":           true,
	"contentkey.generation_start": true,
	"sheet.rotate":                true,
}

// RegisterRevocationKind adds kind to the revocation class. It is the
// extension point for later slices; the list itself lives in this file only.
func RegisterRevocationKind(kind string) {
	if kind == "" {
		return
	}
	revocationKinds[kind] = true
}

// RevocationClass reports whether kind travels in the revocation class.
func RevocationClass(kind string) bool { return revocationKinds[kind] }

// RevocationKinds returns the revocation class, sorted.
func RevocationKinds() []string {
	out := make([]string, 0, len(revocationKinds))
	for k := range revocationKinds {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Sender delivers one entry to one quorum member. The receiver stores and
// folds the entry like any synced entry and includes it in the heads of its
// next checkpoint.
type Sender interface {
	SendEntry(ctx context.Context, member string, e entry.Entry) error
}

// Coverage reports whether the latest stored checkpoint of one member covers
// an entry hash. A member acknowledges an entry only through a checkpoint that
// covers it, so this is the only source of acknowledgement.
type Coverage interface {
	Covers(member, entryHash string) (bool, error)
}

// HeadsPuller pulls entries from one peer. It is the only thing a heads notice
// does: a notice never acknowledges anything by itself.
type HeadsPuller interface {
	PullFrom(ctx context.Context, member string) error
}

// LocalApplier folds an entry into this node's own state without waiting for
// any confirmation from another member.
type LocalApplier interface {
	ApplyLocalEntry(ctx context.Context, e entry.Entry) error
}

// Pusher pushes revocation-class entries to every member of the active quorum
// set and reports their progress. It holds no timers and reads no clock: Push
// returns as soon as the sends are done, and Progress answers from the
// checkpoints the members have already stored.
type Pusher struct {
	// Members is the full active quorum set.
	Members []string
	// Sender delivers entries; required by Push.
	Sender Sender
	// Coverage answers acknowledgement; required by Progress.
	Coverage Coverage
	// Puller is called by Notice; optional.
	Puller HeadsPuller
	// Self folds an entry on this node before it is pushed, so a revocation
	// applies here even when no other member has confirmed anything; optional.
	Self LocalApplier
}

// NewPusher returns a Pusher for members with the given sender and coverage
// source.
func NewPusher(members []string, send Sender, cov Coverage) *Pusher {
	return &Pusher{Members: append([]string(nil), members...), Sender: send, Coverage: cov}
}

// PushResult is what one push reached.
type PushResult struct {
	// EntryHash is the hash of the pushed entry.
	EntryHash string
	// Sent lists, in member order, the members the sender accepted the entry.
	Sent []string
	// Failed maps a member to the error its send returned.
	Failed map[string]error
	// Self reports whether the entry was folded on this node before the push.
	Self bool
}

// Pushed reports whether member was sent the entry.
func (r PushResult) Pushed(member string) bool {
	for _, m := range r.Sent {
		if m == member {
			return true
		}
	}
	return false
}

// Progress is a read of how far a pushed entry has travelled. It is never a
// wait: it answers from the checkpoints already stored.
type Progress struct {
	// EntryHash is the hash the progress is about.
	EntryHash string
	// Members is the full set the progress is measured against, sorted.
	Members []string
	// Acked lists, sorted, the members whose latest stored checkpoint covers
	// the entry.
	Acked []string
	// AckedCount is len(Acked).
	AckedCount int
	// Total is the size of the full set.
	Total int
	// Majority is the number of acknowledgements that make the entry done:
	// half the full set plus one.
	Majority int
	// Done reports a majority of the full set acknowledged.
	Done bool
}

// MajorityOf returns the number of acknowledgements of a set of n members that
// makes an entry done: n/2 + 1. A set of no members is never done.
func MajorityOf(n int) int {
	if n <= 0 {
		return 0
	}
	return n/2 + 1
}

// Push sends e to every member of members, in order, and returns. It never
// waits for a confirmation: it does not read Coverage at all. When a local
// applier is installed the entry is folded here first, so the revocation
// applies on this node even while no other member has acknowledged anything.
// A failing send does not stop the others; every failure is reported in the
// result.
func (p *Pusher) Push(ctx context.Context, members []string, e entry.Entry) (PushResult, error) {
	if p == nil {
		return PushResult{}, errors.New("authsync: nil pusher")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	set, err := normaliseSet(members)
	if err != nil {
		return PushResult{}, err
	}
	if p.Sender == nil {
		return PushResult{}, ErrNoSender
	}
	hash, err := entry.Hash(e)
	if err != nil {
		return PushResult{}, err
	}
	res := PushResult{EntryHash: hash, Sent: []string{}, Failed: map[string]error{}}
	if p.Self != nil {
		if err := p.Self.ApplyLocalEntry(ctx, e); err != nil {
			return PushResult{}, err
		}
		res.Self = true
	}
	for _, m := range set {
		if err := p.Sender.SendEntry(ctx, m, e); err != nil {
			res.Failed[m] = err
			continue
		}
		res.Sent = append(res.Sent, m)
	}
	return res, nil
}

// PushRevocation is Push for one revocation-class entry. An entry whose kind
// is not in the revocation class is refused with ErrNotRevocationClass and is
// sent to nobody.
func (p *Pusher) PushRevocation(ctx context.Context, members []string, e entry.Entry) (PushResult, error) {
	if !RevocationClass(e.Kind) {
		return PushResult{}, ErrNotRevocationClass
	}
	return p.Push(ctx, members, e)
}

// Progress reads which members have acknowledged e: the members whose latest
// stored checkpoint covers its hash. Done is true when a majority of the full
// set has acknowledged. It reads and returns; it never waits, and it never
// sends anything.
func (p *Pusher) Progress(ctx context.Context, members []string, e entry.Entry) (Progress, error) {
	if p == nil {
		return Progress{}, errors.New("authsync: nil pusher")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	set, err := normaliseSet(members)
	if err != nil {
		return Progress{}, err
	}
	if p.Coverage == nil {
		return Progress{}, ErrNoCoverage
	}
	hash, err := entry.Hash(e)
	if err != nil {
		return Progress{}, err
	}
	out := Progress{EntryHash: hash, Members: set, Acked: []string{}, Total: len(set), Majority: MajorityOf(len(set))}
	for _, m := range set {
		ok, err := p.Coverage.Covers(m, hash)
		if err != nil {
			return Progress{}, err
		}
		if ok {
			out.Acked = append(out.Acked, m)
		}
	}
	out.AckedCount = len(out.Acked)
	out.Done = out.Majority > 0 && out.AckedCount >= out.Majority
	return out, nil
}

// Notice handles a peer's heads notice. A notice only makes this node pull from
// that peer: the pulled entries are stored and folded like any synced entry and
// a member's next checkpoint covers them as usual. A notice never acknowledges
// anything by itself, and a notice from a node outside the active quorum set is
// refused with ErrUnknownMember and pulls nothing. A repeated notice pulls
// again and still grants nothing.
func (p *Pusher) Notice(ctx context.Context, member string, heads []string) error {
	if p == nil {
		return errors.New("authsync: nil pusher")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !p.inSet(member) {
		return ErrUnknownMember
	}
	if p.Puller == nil {
		return nil
	}
	return p.Puller.PullFrom(ctx, member)
}

// inSet reports whether member is in the pusher's full set.
func (p *Pusher) inSet(member string) bool {
	for _, m := range p.Members {
		if m == member {
			return true
		}
	}
	return false
}

// normaliseSet returns members sorted and without duplicates. An empty set is
// refused.
func normaliseSet(members []string) ([]string, error) {
	if len(members) == 0 {
		return nil, ErrNoMembers
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(members))
	for _, m := range members {
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, ErrNoMembers
	}
	sort.Strings(out)
	return out, nil
}
