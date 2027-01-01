package authsync

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// asleepMembers is the synthetic quorum set used by these tests.
var asleepMembers = []string{"node-a", "node-b", "node-c"}

// pushEntry builds a signed revocation-class entry with a synthetic body.
func pushEntry(t *testing.T, kind, id string) entry.Entry {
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

// fakeSender records every send and can fail chosen members.
type fakeSender struct {
	mu    sync.Mutex
	sent  []string
	byMem map[string][]string
	fail  map[string]error
}

func newFakeSender() *fakeSender {
	return &fakeSender{sent: []string{}, byMem: map[string][]string{}, fail: map[string]error{}}
}

func (f *fakeSender) SendEntry(_ context.Context, member string, e entry.Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail[member]; err != nil {
		return err
	}
	h, err := entry.Hash(e)
	if err != nil {
		return err
	}
	f.sent = append(f.sent, member)
	f.byMem[member] = append(f.byMem[member], h)
	return nil
}

func (f *fakeSender) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

func (f *fakeSender) members() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sent...)
}

// fakeCoverage answers acknowledgement from a fixed set.
type fakeCoverage struct {
	mu    sync.Mutex
	acked map[string]bool
	calls int
	err   error
}

func newFakeCoverage(acked ...string) *fakeCoverage {
	c := &fakeCoverage{acked: map[string]bool{}}
	for _, m := range acked {
		c.acked[m] = true
	}
	return c
}

func (f *fakeCoverage) Covers(member, _ string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return false, f.err
	}
	return f.acked[member], nil
}

func (f *fakeCoverage) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// fakePuller records pulls.
type fakePuller struct {
	mu    sync.Mutex
	pulls []string
	err   error
}

func (f *fakePuller) PullFrom(_ context.Context, member string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.pulls = append(f.pulls, member)
	return nil
}

func (f *fakePuller) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pulls)
}

// fakeLocal records local folds.
type fakeLocal struct {
	mu     sync.Mutex
	folded []string
}

func (f *fakeLocal) ApplyLocalEntry(_ context.Context, e entry.Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, err := entry.Hash(e)
	if err != nil {
		return err
	}
	f.folded = append(f.folded, h)
	return nil
}

func (f *fakeLocal) foldedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.folded)
}

// TestG3Push_ClassListComplete names every kind the plan text calls
// revocation class and checks the list in push.go holds all of them and
// nothing else.
func TestG3Push_ClassListComplete(t *testing.T) {
	want := []string{
		"contentkey.generation_start",
		"credential.revoke",
		"grant.reduce",
		"grant.revoke",
		"node.revoke",
		"node.tier_set",
		"offer.revoke",
		"quorum.ack",
		"recovery.withdraw",
		"session.revoke",
		"session.revoke_all",
		"sheet.rotate",
	}
	got := RevocationKinds()
	if !sort.StringsAreSorted(got) {
		t.Fatalf("RevocationKinds is not sorted: %v", got)
	}
	if len(got) != len(want) {
		t.Fatalf("revocation class has %d kinds, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("revocation class kind %d is %q, want %q", i, got[i], want[i])
		}
		if !RevocationClass(want[i]) {
			t.Fatalf("RevocationClass(%q) is false", want[i])
		}
	}
	if RevocationClass("credential.add") {
		t.Fatal("credential.add is not revocation class")
	}
	if RevocationClass("") {
		t.Fatal("the empty kind is not revocation class")
	}
}

// TestG3Push_RevocationPushedToEveryMember checks a revocation-class entry
// reaches every member of the quorum set, in order, once each.
func TestG3Push_RevocationPushedToEveryMember(t *testing.T) {
	send := newFakeSender()
	cov := newFakeCoverage()
	p := NewPusher(asleepMembers, send, cov)
	e := pushEntry(t, "credential.revoke", "cred-1")
	wantHash, err := entry.Hash(e)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	res, err := p.PushRevocation(context.Background(), asleepMembers, e)
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if res.EntryHash != wantHash {
		t.Fatalf("result hash %q, want %q", res.EntryHash, wantHash)
	}
	if got := send.count(); got != len(asleepMembers) {
		t.Fatalf("sent to %d members, want %d", got, len(asleepMembers))
	}
	for _, m := range asleepMembers {
		if !res.Pushed(m) {
			t.Fatalf("member %s was not sent the entry", m)
		}
		if len(res.Failed) != 0 {
			t.Fatalf("unexpected failures: %v", res.Failed)
		}
	}
	got := send.members()
	sort.Strings(got)
	want := append([]string(nil), asleepMembers...)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("sent to %v, want %v", got, want)
	}
}

// TestG3Push_DoneAfterMajorityAck checks a majority of the full set is enough.
func TestG3Push_DoneAfterMajorityAck(t *testing.T) {
	p := NewPusher(asleepMembers, newFakeSender(), newFakeCoverage("node-a", "node-c"))
	e := pushEntry(t, "session.revoke", "sess-1")
	prog, err := p.Progress(context.Background(), asleepMembers, e)
	if err != nil {
		t.Fatalf("progress: %v", err)
	}
	if !prog.Done {
		t.Fatalf("two of three acked, want done: %+v", prog)
	}
	if prog.AckedCount != 2 || prog.Total != 3 || prog.Majority != 2 {
		t.Fatalf("counts are %d/%d of %d, want 2/3 of 2", prog.AckedCount, prog.Total, prog.Majority)
	}
	if strings.Join(prog.Acked, ",") != "node-a,node-c" {
		t.Fatalf("acked list is %v", prog.Acked)
	}
}

// TestG3Push_NotDoneWithMinority checks one acknowledgement of three is not
// done.
func TestG3Push_NotDoneWithMinority(t *testing.T) {
	p := NewPusher(asleepMembers, newFakeSender(), newFakeCoverage("node-b"))
	e := pushEntry(t, "session.revoke", "sess-1")
	prog, err := p.Progress(context.Background(), asleepMembers, e)
	if err != nil {
		t.Fatalf("progress: %v", err)
	}
	if prog.Done {
		t.Fatalf("one of three acked, want not done: %+v", prog)
	}
	if prog.AckedCount != 1 {
		t.Fatalf("acked count is %d, want 1", prog.AckedCount)
	}
	if MajorityOf(0) != 0 || MajorityOf(1) != 1 || MajorityOf(2) != 2 || MajorityOf(3) != 2 || MajorityOf(4) != 3 {
		t.Fatal("MajorityOf is wrong")
	}
}

// TestG3Push_ProgressCorrectWithNoHeadsNotice checks progress and done are
// right when no heads notice ever arrives and no ticker ever fires: progress
// reads only the checkpoints the members already stored.
func TestG3Push_ProgressCorrectWithNoHeadsNotice(t *testing.T) {
	send := newFakeSender()
	cov := newFakeCoverage()
	p := NewPusher(asleepMembers, send, cov)
	p.Puller = &fakePuller{}
	e := pushEntry(t, "credential.revoke", "cred-1")
	if _, err := p.Push(context.Background(), asleepMembers, e); err != nil {
		t.Fatalf("push: %v", err)
	}
	prog, err := p.Progress(context.Background(), asleepMembers, e)
	if err != nil {
		t.Fatalf("progress: %v", err)
	}
	if prog.Done || prog.AckedCount != 0 {
		t.Fatalf("with no checkpoint covering the entry, want nothing acked: %+v", prog)
	}
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	cov.mu.Lock()
	cov.acked["node-a"] = true
	cov.acked["node-b"] = true
	cov.mu.Unlock()
	prog, err = p.Progress(context.Background(), asleepMembers, e)
	if err != nil {
		t.Fatalf("progress: %v", err)
	}
	if !prog.Done {
		t.Fatalf("want done after two checkpoints cover %s: %+v", h, prog)
	}
	if p.Puller.(*fakePuller).count() != 0 {
		t.Fatal("progress pulled without a notice")
	}
}

// TestG3Push_NeverWaitsForConfirmation checks a revocation applies on this node
// while no other member has confirmed anything: the push does not read coverage
// at all and returns as soon as the sends are done.
func TestG3Push_NeverWaitsForConfirmation(t *testing.T) {
	send := newFakeSender()
	cov := newFakeCoverage()
	fl := &fakeLocal{}
	p := NewPusher(asleepMembers, send, cov)
	p.Self = fl
	e := pushEntry(t, "credential.revoke", "cred-1")
	res, err := p.Push(context.Background(), asleepMembers, e)
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if !res.Self || fl.foldedCount() != 1 {
		t.Fatal("the revocation was not folded locally before the push")
	}
	if cov.callCount() != 0 {
		t.Fatalf("push read coverage %d times; it must not wait for confirmation", cov.callCount())
	}
	prog, err := p.Progress(context.Background(), asleepMembers, e)
	if err != nil {
		t.Fatalf("progress: %v", err)
	}
	if prog.Done {
		t.Fatalf("nothing is confirmed, want not done: %+v", prog)
	}
}

// TestG3Push_HeadsNoticeOnlyTriggersPull checks a heads notice makes exactly one
// pull, changes no acknowledgement, and that a repeated notice still grants
// nothing.
func TestG3Push_HeadsNoticeOnlyTriggersPull(t *testing.T) {
	send := newFakeSender()
	cov := newFakeCoverage("node-a")
	pull := &fakePuller{}
	p := NewPusher(asleepMembers, send, cov)
	p.Puller = pull
	e := pushEntry(t, "credential.revoke", "cred-1")
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if err := p.Notice(context.Background(), "node-b", []string{h}); err != nil {
		t.Fatalf("notice: %v", err)
	}
	if pull.count() != 1 {
		t.Fatalf("notice caused %d pulls, want 1", pull.count())
	}
	if send.count() != 0 {
		t.Fatalf("a notice sent %d entries, want 0", send.count())
	}
	prog, err := p.Progress(context.Background(), asleepMembers, e)
	if err != nil {
		t.Fatalf("progress: %v", err)
	}
	if prog.AckedCount != 1 || prog.Done {
		t.Fatalf("a notice changed acknowledgement: %+v", prog)
	}
	if err := p.Notice(context.Background(), "node-b", []string{h}); err != nil {
		t.Fatalf("repeat notice: %v", err)
	}
	if pull.count() != 2 {
		t.Fatalf("repeat notice caused %d pulls, want 2", pull.count())
	}
	prog, err = p.Progress(context.Background(), asleepMembers, e)
	if err != nil {
		t.Fatalf("progress: %v", err)
	}
	if prog.AckedCount != 1 || prog.Done {
		t.Fatalf("a repeated notice granted something: %+v", prog)
	}
}

// TestG3Push_ForgedHeadsNoticeRefused is the negative test for a notice from a
// node outside the active quorum set: it is refused and pulls nothing.
func TestG3Push_ForgedHeadsNoticeRefused(t *testing.T) {
	send := newFakeSender()
	cov := newFakeCoverage()
	pull := &fakePuller{}
	p := NewPusher(asleepMembers, send, cov)
	p.Puller = pull
	e := pushEntry(t, "credential.revoke", "cred-1")
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	err = p.Notice(context.Background(), "node-z", []string{h})
	if !errors.Is(err, ErrUnknownMember) {
		t.Fatalf("forged notice error is %v, want ErrUnknownMember", err)
	}
	if pull.count() != 0 {
		t.Fatalf("a forged notice caused %d pulls, want 0", pull.count())
	}
	if send.count() != 0 {
		t.Fatalf("a forged notice sent %d entries, want 0", send.count())
	}
	if cov.callCount() != 0 {
		t.Fatalf("a forged notice read coverage %d times, want 0", cov.callCount())
	}
}

// TestG3Push_PushRevocationRefusesOtherKinds is the negative test for the class
// rule: an entry outside the revocation class is refused and sent to nobody.
func TestG3Push_PushRevocationRefusesOtherKinds(t *testing.T) {
	send := newFakeSender()
	p := NewPusher(asleepMembers, send, newFakeCoverage())
	e := pushEntry(t, "credential.add", "cred-2")
	res, err := p.PushRevocation(context.Background(), asleepMembers, e)
	if !errors.Is(err, ErrNotRevocationClass) {
		t.Fatalf("error is %v, want ErrNotRevocationClass", err)
	}
	if len(res.Sent) != 0 || send.count() != 0 {
		t.Fatalf("a refused entry was sent to %d members", send.count())
	}
}

// TestG3Push_PushRefusesEmptySet is the negative test for a push with no
// members: nothing is sent.
func TestG3Push_PushRefusesEmptySet(t *testing.T) {
	send := newFakeSender()
	p := NewPusher(nil, send, newFakeCoverage())
	e := pushEntry(t, "credential.revoke", "cred-1")
	if _, err := p.Push(context.Background(), nil, e); !errors.Is(err, ErrNoMembers) {
		t.Fatalf("error is %v, want ErrNoMembers", err)
	}
	if _, err := p.Progress(context.Background(), []string{}, e); !errors.Is(err, ErrNoMembers) {
		t.Fatalf("error is %v, want ErrNoMembers", err)
	}
	if send.count() != 0 {
		t.Fatalf("an empty set was sent to %d members", send.count())
	}
}

// TestG3Push_PushReportsFailedMember checks one unreachable member does not
// stop the others and is reported.
func TestG3Push_PushReportsFailedMember(t *testing.T) {
	send := newFakeSender()
	send.fail["node-c"] = errors.New("member unreachable")
	p := NewPusher(asleepMembers, send, newFakeCoverage())
	e := pushEntry(t, "credential.revoke", "cred-1")
	res, err := p.Push(context.Background(), asleepMembers, e)
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if len(res.Sent) != 2 {
		t.Fatalf("sent to %d members, want 2", len(res.Sent))
	}
	if _, ok := res.Failed["node-c"]; !ok {
		t.Fatalf("the failed member is not reported: %v", res.Failed)
	}
}

// TestG3Push_ProgressReportsCoverageError checks a coverage failure is reported
// and never read as an acknowledgement.
func TestG3Push_ProgressReportsCoverageError(t *testing.T) {
	cov := newFakeCoverage("node-a")
	cov.err = errors.New("checkpoint not stored")
	p := NewPusher(asleepMembers, newFakeSender(), cov)
	e := pushEntry(t, "credential.revoke", "cred-1")
	prog, err := p.Progress(context.Background(), asleepMembers, e)
	if err == nil {
		t.Fatalf("progress error is nil, want the coverage failure: %+v", prog)
	}
	if prog.Done {
		t.Fatal("a coverage failure read as done")
	}
}

// TestG3Push_NoTimersOrClockReads greps the source of this package's push file
// for sleeps, timers and wall-clock reads: the revocation push never waits.
func TestG3Push_NoTimersOrClockReads(t *testing.T) {
	raw, err := os.ReadFile("push.go")
	if err != nil {
		t.Fatalf("read push.go: %v", err)
	}
	src := string(raw)
	for _, bad := range []string{"time.Now", "time.Sleep", "time.After", "time.Tick", "NewTimer", "NewTicker", "time.AfterFunc"} {
		if strings.Contains(src, bad) {
			t.Fatalf("push.go contains %q", bad)
		}
	}
}
