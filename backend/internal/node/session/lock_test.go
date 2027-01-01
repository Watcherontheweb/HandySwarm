package session

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/fold"
)

// Tests of the idle screen lock (G2-50) at the node: a fake clock, a fake idle-limit ledger and a fake unlock
// verifier. Sessions are put straight into the sign-in registry (same package) so each test starts from a live one.

type fakeLimits struct {
	users  int
	ms     map[string]int64
	never  map[string]bool
	sets   int
	creds  []string
	drafts int
}

func newFakeLimits() *fakeLimits {
	return &fakeLimits{users: 1, ms: map[string]int64{}, never: map[string]bool{}, creds: []string{"cred-a", "cred-b"}}
}

func (f *fakeLimits) IdleLimit(principal string) (int64, bool, error) {
	if f.never[principal] {
		return 0, true, nil
	}
	if ms, ok := f.ms[principal]; ok {
		return ms, false, nil
	}
	return fold.IdleLimitDefaultMs, false, nil
}

// LowerIdleLimit refuses anything but a strictly lower limit, as the fold does for a node signer.
func (f *fakeLimits) LowerIdleLimit(principal string, ms int64) error {
	ems, enever, _ := f.IdleLimit(principal)
	if !fold.IdleLimitLowers(fold.IdleLimit{Ms: ems, Never: enever}, ms, false) {
		return fold.ErrIdleNodeMayOnlyLower
	}
	f.sets++
	f.ms[principal], f.never[principal] = ms, false
	return nil
}

func (f *fakeLimits) ActiveUsers() (int, error) { return f.users, nil }

func (f *fakeLimits) DraftIdleLimit(principal string, ms int64, never bool) ([]IdleLimitDraft, error) {
	f.drafts++
	var out []IdleLimitDraft
	for _, c := range f.creds {
		body, _ := json.Marshal(fold.IdleLimitBody{Principal: principal, LimitMs: ms, Never: never})
		h := c + "-" + string(body)
		out = append(out, IdleLimitDraft{Credential: c, Entry: body, Hash: h, Challenge: []byte("chal:" + h)})
	}
	return out, nil
}

// CommitIdleLimit stands in for the fold verifier: the assertion must be by the draft's credential, user verified,
// over the draft's challenge.
func (f *fakeLimits) CommitIdleLimit(_ context.Context, d IdleLimitDraft, assertion []byte) error {
	var a fakeAssertion
	if err := json.Unmarshal(assertion, &a); err != nil {
		return err
	}
	if a.Principal != d.Credential || a.Challenge != base64.RawURLEncoding.EncodeToString(d.Challenge) || !a.UV {
		return errors.New("fake: entry signature refused")
	}
	var b fold.IdleLimitBody
	if err := json.Unmarshal(d.Entry, &b); err != nil {
		return err
	}
	f.sets++
	f.ms[b.Principal], f.never[b.Principal] = b.LimitMs, b.Never
	return nil
}

// fakeAssertion is what the fake verifier reads: the principal, the challenge it answers, the user-verified flag and
// the sign counter, like a real assertion carries them.
type fakeAssertion struct {
	Principal string `json:"principal"`
	Challenge string `json:"challenge"`
	UV        bool   `json:"uv"`
	Counter   uint32 `json:"counter"`
}

type fakeUnlockVerifier struct{ last map[string]uint32 }

func (f *fakeUnlockVerifier) VerifyUnlock(_ context.Context, principal string, challenge, assertion []byte) error {
	var a fakeAssertion
	if err := json.Unmarshal(assertion, &a); err != nil {
		return err
	}
	if a.Principal != principal || a.Challenge != base64.RawURLEncoding.EncodeToString(challenge) || !a.UV {
		return errors.New("fake: assertion refused")
	}
	if a.Counter <= f.last[principal] {
		return errors.New("fake: stale counter")
	}
	f.last[principal] = a.Counter
	return nil
}

func assertionFor(principal string, challenge []byte, uv bool, counter uint32) []byte {
	b, _ := json.Marshal(fakeAssertion{Principal: principal, Challenge: base64.RawURLEncoding.EncodeToString(challenge), UV: uv, Counter: counter})
	return b
}

type lockEnv struct {
	t      *testing.T
	clock  *signinClock
	si     *SignIns
	limits *fakeLimits
	ver    *fakeUnlockVerifier
	store  LockStore
	locks  *Locks
}

const lockGUI = "https://gui.example"

func newLockEnv(t *testing.T, store LockStore) *lockEnv {
	t.Helper()
	e := &lockEnv{t: t, clock: &signinClock{now: 1_000_000}, limits: newFakeLimits(), ver: &fakeUnlockVerifier{last: map[string]uint32{}}, store: store}
	if e.store == nil {
		e.store = NewMemoryLockStore()
	}
	e.si = testSignIns(t, e.clock)
	e.si.signingHost = "signer.example"
	e.reopen()
	return e
}

// reopen builds the lock registry again over the same store: a node restart as far as the lock is concerned.
func (e *lockEnv) reopen() {
	e.t.Helper()
	l, err := NewLocks(LocksConfig{SignIns: e.si, Clock: e.clock.Call, Limits: e.limits, Verifier: e.ver, Store: e.store})
	if err != nil {
		e.t.Fatal(err)
	}
	e.locks = l
}

func (e *lockEnv) addSession(id, principal, client string) {
	pub := make([]byte, 32)
	copy(pub, id)
	e.si.mu.Lock()
	defer e.si.mu.Unlock()
	e.si.sessions[id] = &sessionRecord{id: id, cert: Certificate{SessionID: id, Principal: principal, SessionPub: pub, ClientNode: client,
		DeviceTier: TierPersonal, IssuedAtMs: e.clock.now}, lastActiveMs: e.clock.now, deviceNodeID: client, browserInstanceID: "browser-" + id}
}

func (e *lockEnv) locked(id string) bool {
	e.t.Helper()
	l, err := e.locks.Check(id)
	if err != nil {
		e.t.Fatalf("check %s: %v", id, err)
	}
	return l
}

func (e *lockEnv) idle(d time.Duration) { e.clock.Advance(d) }

// unlock runs one unlock request with the given assertion maker and returns the submit error.
func (e *lockEnv) unlock(id, principal string, counter uint32) error {
	e.t.Helper()
	rid, nonce, err := e.locks.OpenUnlock(id, "client-1", lockGUI)
	if err != nil {
		e.t.Fatalf("open: %v", err)
	}
	_, _, _, chal, err := e.locks.ViewUnlock(rid, nonce, "client-1")
	if err != nil {
		e.t.Fatalf("view: %v", err)
	}
	return e.locks.SubmitUnlock(context.Background(), rid, nonce, "client-1", assertionFor(principal, chal, true, counter))
}

func TestG2IdleLock_LocksLazilyAtTheLimit(t *testing.T) {
	e := newLockEnv(t, nil)
	e.addSession("sess-1", "owner-1", "client-1")
	e.idle(15*time.Minute - time.Millisecond)
	if e.locked("sess-1") {
		t.Fatal("locked before the limit")
	}
	e.idle(time.Millisecond)
	if !e.locked("sess-1") {
		t.Fatal("not locked at the limit")
	}
	if err := e.locks.Activity("sess-1"); !errors.Is(err, ErrSessionLocked) {
		t.Fatalf("activity while locked: %v", err)
	}
}

func TestG2IdleLock_ClockOnlyTakesPower(t *testing.T) {
	e := newLockEnv(t, nil)
	e.addSession("sess-1", "owner-1", "client-1")
	e.idle(20 * time.Minute)
	if !e.locked("sess-1") {
		t.Fatal("not locked")
	}
	e.idle(1000 * time.Hour)
	if !e.locked("sess-1") {
		t.Fatal("time moving on unlocked the session")
	}
	e.clock.now -= (2000 * time.Hour).Milliseconds()
	if !e.locked("sess-1") {
		t.Fatal("a clock moving backward unlocked the session")
	}
	// A clock moving backward before the limit never locks or unlocks by itself either.
	e.addSession("sess-2", "owner-1", "client-1")
	e.clock.now -= time.Hour.Milliseconds()
	if e.locked("sess-2") {
		t.Fatal("a backward clock locked a fresh session")
	}
}

func TestG2IdleLock_ActivityCountsOnlyUserInput(t *testing.T) {
	e := newLockEnv(t, nil)
	e.addSession("sess-1", "owner-1", "client-1")
	for i := 0; i < 3; i++ {
		e.idle(5 * time.Minute)
		// Checks, heartbeats and touches of the session registry are not activity.
		e.locked("sess-1")
		if _, err := e.si.Heartbeat("sess-1"); err != nil {
			t.Fatal(err)
		}
		if _, err := e.si.Touch("sess-1"); err != nil {
			t.Fatal(err)
		}
	}
	if !e.locked("sess-1") {
		t.Fatal("probes, heartbeats and touches kept the session unlocked")
	}

	e.addSession("sess-2", "owner-1", "client-1")
	for i := 0; i < 5; i++ {
		e.idle(10 * time.Minute)
		if err := e.locks.Activity("sess-2"); err != nil {
			t.Fatalf("activity %d: %v", i, err)
		}
	}
	if e.locked("sess-2") {
		t.Fatal("user input did not reset the idle period")
	}
	if err := e.locks.Activity("sess-unknown"); !errors.Is(err, ErrSessionUnknown) {
		t.Fatalf("unknown session: %v", err)
	}
}

func TestG2IdleLock_SecondWindowStaysUnlocked(t *testing.T) {
	e := newLockEnv(t, nil)
	e.addSession("sess-1", "owner-1", "client-1")
	e.addSession("sess-2", "owner-1", "client-1")
	for i := 0; i < 4; i++ {
		e.idle(5 * time.Minute)
		if err := e.locks.Activity("sess-2"); err != nil {
			t.Fatal(err)
		}
	}
	if !e.locked("sess-1") {
		t.Fatal("the idle window is not locked")
	}
	if e.locked("sess-2") {
		t.Fatal("the active window was locked")
	}
	if err := e.locks.Activity("sess-2"); err != nil {
		t.Fatal(err)
	}
	if !e.locked("sess-1") {
		t.Fatal("the other window's activity unlocked this one")
	}
}

func TestG2IdleLock_LockSurvivesReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locks.json")
	e := newLockEnv(t, NewFileLockStore(path))
	e.addSession("sess-1", "owner-1", "client-1")
	e.idle(15 * time.Minute)
	if !e.locked("sess-1") {
		t.Fatal("not locked")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the latch was not persisted: %v", err)
	}
	if !strings.Contains(string(raw), "sess-1") {
		t.Fatalf("persisted %s", raw)
	}
	// A node restart: a new registry over the same file and a session record loaded again with fresh activity.
	e.store = NewFileLockStore(path)
	e.reopen()
	e.addSession("sess-1", "owner-1", "client-1")
	if !e.locked("sess-1") {
		t.Fatal("a restart unlocked the session")
	}
	if err := e.locks.Activity("sess-1"); !errors.Is(err, ErrSessionLocked) {
		t.Fatalf("activity after restart: %v", err)
	}
	// Even before the session record is back, the latch answers locked.
	e.reopen()
	if l, err := e.locks.Check("sess-1"); err != nil || !l {
		t.Fatalf("check before the record is back: %v %v", l, err)
	}
}

func TestG2IdleLock_UnlockNeedsAVerifiedAssertion(t *testing.T) {
	e := newLockEnv(t, nil)
	e.addSession("sess-1", "owner-1", "client-1")
	if _, _, err := e.locks.OpenUnlock("sess-1", "client-1", lockGUI); !errors.Is(err, ErrNotLocked) {
		t.Fatalf("open while unlocked: %v", err)
	}
	e.idle(15 * time.Minute)
	e.locked("sess-1")
	rid, nonce, err := e.locks.OpenUnlock("sess-1", "client-1", lockGUI)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := e.locks.UnlockResult("sess-1", rid, "client-1"); err != nil || st != UnlockPending {
		t.Fatalf("pending result: %v %v", st, err)
	}
	principal, origin, pre, chal, err := e.locks.ViewUnlock(rid, nonce, "client-1")
	if err != nil || principal != "owner-1" || origin != lockGUI || len(pre) == 0 {
		t.Fatalf("view: %q %q %v", principal, origin, err)
	}
	if want := UnlockChallenge(pre); string(want) != string(chal) {
		t.Fatal("challenge is not the hash of the preimage")
	}
	e.idle(time.Hour) // a pending request holds no power, whatever the time
	if !e.locked("sess-1") {
		t.Fatal("a pending request unlocked")
	}
	e.clock.now -= time.Hour.Milliseconds()
	if err := e.locks.SubmitUnlock(context.Background(), rid, nonce, "client-1", assertionFor("owner-1", chal, true, 1)); err != nil {
		t.Fatalf("submit: %v", err)
	}
	if e.locked("sess-1") {
		t.Fatal("still locked after a verified unlock")
	}
	if st, err := e.locks.UnlockResult("sess-1", rid, "client-1"); err != nil || st != UnlockDone {
		t.Fatalf("done result: %v %v", st, err)
	}
	// The unlock resets the idle period from the injected now.
	e.idle(15*time.Minute - time.Millisecond)
	if e.locked("sess-1") {
		t.Fatal("the idle period was not reset by the unlock")
	}
}

func TestG2IdleLock_ReplayedAssertionRefused(t *testing.T) {
	e := newLockEnv(t, nil)
	e.addSession("sess-1", "owner-1", "client-1")
	e.addSession("sess-2", "owner-1", "client-1")
	e.addSession("sess-3", "other-1", "client-1")
	e.idle(15 * time.Minute)
	for _, s := range []string{"sess-1", "sess-2", "sess-3"} {
		e.locked(s)
	}
	rid, nonce, _ := e.locks.OpenUnlock("sess-1", "client-1", lockGUI)
	_, _, _, chal, _ := e.locks.ViewUnlock(rid, nonce, "client-1")
	used := assertionFor("owner-1", chal, true, 5)
	if err := e.locks.SubmitUnlock(context.Background(), rid, nonce, "client-1", used); err != nil {
		t.Fatal(err)
	}
	// Single use: the same request answers no more.
	if err := e.locks.SubmitUnlock(context.Background(), rid, nonce, "client-1", used); !errors.Is(err, ErrUnlockRefused) {
		t.Fatalf("second submit on a done request: %v", err)
	}
	e.idle(15 * time.Minute)
	if !e.locked("sess-1") {
		t.Fatal("not locked again")
	}

	type try struct {
		name string
		make func(chal, otherChal []byte) []byte
	}
	cases := []try{
		{"replayed assertion (old challenge)", func(_, _ []byte) []byte { return used }},
		{"stale counter", func(c, _ []byte) []byte { return assertionFor("owner-1", c, true, 5) }},
		{"no user verification", func(c, _ []byte) []byte { return assertionFor("owner-1", c, false, 50) }},
		{"another principal", func(c, _ []byte) []byte { return assertionFor("other-1", c, true, 60) }},
		{"another request", func(_, o []byte) []byte { return assertionFor("owner-1", o, true, 70) }},
	}
	for _, c := range cases {
		rid, nonce, err := e.locks.OpenUnlock("sess-1", "client-1", lockGUI)
		if err != nil {
			t.Fatalf("%s: open: %v", c.name, err)
		}
		_, _, _, chal, _ := e.locks.ViewUnlock(rid, nonce, "client-1")
		orid, ononce, _ := e.locks.OpenUnlock("sess-2", "client-1", lockGUI)
		_, _, _, ochal, _ := e.locks.ViewUnlock(orid, ononce, "client-1")
		if err := e.locks.SubmitUnlock(context.Background(), rid, nonce, "client-1", c.make(chal, ochal)); !errors.Is(err, ErrUnlockRefused) {
			t.Errorf("%s: %v", c.name, err)
		}
		if st, _ := e.locks.UnlockResult("sess-1", rid, "client-1"); st != UnlockRefused {
			t.Errorf("%s: state %v", c.name, st)
		}
		if !e.locked("sess-1") || !e.locked("sess-2") {
			t.Fatalf("%s: a refusal unlocked a session", c.name)
		}
	}
	// An assertion of another session's request unlocks only that session.
	if err := e.unlock("sess-3", "other-1", 1); err != nil {
		t.Fatal(err)
	}
	if !e.locked("sess-1") || !e.locked("sess-2") || e.locked("sess-3") {
		t.Fatal("an unlock reached another session")
	}
	// After the refusals a new request still works.
	if err := e.unlock("sess-1", "owner-1", 100); err != nil || e.locked("sess-1") {
		t.Fatalf("fresh request after refusals: %v", err)
	}
}

func TestG2IdleLock_UnlockRequestRefusals(t *testing.T) {
	e := newLockEnv(t, nil)
	e.addSession("sess-1", "owner-1", "client-1")
	e.addSession("sess-2", "owner-1", "client-1")
	e.idle(15 * time.Minute)
	e.locked("sess-1")
	e.locked("sess-2")
	if _, _, err := e.locks.OpenUnlock("sess-1", "client-2", lockGUI); err == nil {
		t.Fatal("open from another client node")
	}
	if _, _, err := e.locks.OpenUnlock("sess-1", "client-1", "http://gui.example"); err == nil {
		t.Fatal("open with a plain-http origin")
	}
	if _, _, err := e.locks.OpenUnlock("sess-none", "client-1", lockGUI); !errors.Is(err, ErrSessionUnknown) {
		t.Fatalf("open for an unknown session: %v", err)
	}
	rid, nonce, _ := e.locks.OpenUnlock("sess-1", "client-1", lockGUI)
	if _, _, _, _, err := e.locks.ViewUnlock(rid, "wrong-nonce", "client-1"); !errors.Is(err, ErrUnlockRefused) {
		t.Fatalf("view with a wrong nonce: %v", err)
	}
	if _, _, _, _, err := e.locks.ViewUnlock(rid, nonce, "client-2"); !errors.Is(err, ErrUnlockRefused) {
		t.Fatalf("view from another client: %v", err)
	}
	if _, _, _, _, err := e.locks.ViewUnlock("rid-none", nonce, "client-1"); !errors.Is(err, ErrUnlockUnknown) {
		t.Fatalf("view of an unknown request: %v", err)
	}
	if _, err := e.locks.UnlockResult("sess-2", rid, "client-1"); !errors.Is(err, ErrUnlockUnknown) {
		t.Fatalf("result for another session: %v", err)
	}
	if _, err := e.locks.UnlockResult("sess-1", rid, "client-2"); !errors.Is(err, ErrUnlockUnknown) {
		t.Fatalf("result for another client: %v", err)
	}
	// Expiry only ends the request.
	_, _, _, chal, _ := e.locks.ViewUnlock(rid, nonce, "client-1")
	e.idle(11 * time.Minute)
	if st, _ := e.locks.UnlockResult("sess-1", rid, "client-1"); st != UnlockExpired {
		t.Fatalf("expired state %v", st)
	}
	if err := e.locks.SubmitUnlock(context.Background(), rid, nonce, "client-1", assertionFor("owner-1", chal, true, 1)); !errors.Is(err, ErrUnlockRefused) {
		t.Fatalf("submit after expiry: %v", err)
	}
	if !e.locked("sess-1") {
		t.Fatal("expiry unlocked")
	}
	// A cancel ends the request; the session stays locked; another request may follow.
	rid, nonce, _ = e.locks.OpenUnlock("sess-1", "client-1", lockGUI)
	if err := e.locks.CancelUnlock(rid, nonce, "client-1"); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.locks.UnlockResult("sess-1", rid, "client-1"); st != UnlockRefused || !e.locked("sess-1") {
		t.Fatalf("after cancel: %v", st)
	}
	// A newer request supersedes an older one of the same session.
	r1, n1, _ := e.locks.OpenUnlock("sess-1", "client-1", lockGUI)
	_, _, _, c1, _ := e.locks.ViewUnlock(r1, n1, "client-1")
	if _, _, err := e.locks.OpenUnlock("sess-1", "client-1", lockGUI); err != nil {
		t.Fatal(err)
	}
	if err := e.locks.SubmitUnlock(context.Background(), r1, n1, "client-1", assertionFor("owner-1", c1, true, 2)); !errors.Is(err, ErrUnlockRefused) {
		t.Fatalf("superseded request: %v", err)
	}
	// An ended session cannot be unlocked.
	if err := e.si.End("sess-2"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.locks.OpenUnlock("sess-2", "client-1", lockGUI); err == nil {
		t.Fatal("open for an ended session")
	}
}

func TestG2IdleLock_NoncesIssuedBeforeTheLockDie(t *testing.T) {
	e := newLockEnv(t, nil)
	e.addSession("sess-1", "owner-1", "client-1")
	n, err := e.si.IssueNonce("sess-1")
	if err != nil {
		t.Fatal(err)
	}
	e.idle(15 * time.Minute)
	e.locked("sess-1")
	if err := e.unlock("sess-1", "owner-1", 1); err != nil {
		t.Fatal(err)
	}
	if err := e.si.nonces.VerifyPoP(PoPRequest{SessionID: "sess-1", SessionPub: make([]byte, 32), Nonce: n}); !errors.Is(err, ErrNonceUnknown) {
		t.Fatalf("a nonce issued before the lock: %v", err)
	}
}

// passkeyLimit runs the limit-change flow for sess-1 on client-1 with the passkey of cred-a.
func (e *lockEnv) passkeyLimit(ms int64, never, uv bool) error {
	e.t.Helper()
	rid, nonce, err := e.locks.OpenLimitChange("sess-1", "client-1", lockGUI, ms, never)
	if err != nil {
		return err
	}
	v, err := e.locks.ViewRequest(rid, nonce, "client-1")
	if err != nil {
		e.t.Fatal(err)
	}
	return e.locks.SubmitRequest(context.Background(), rid, nonce, "client-1", "cred-a", assertionFor("cred-a", v.Drafts[0].Challenge, uv, 1))
}

func TestG2IdleLock_NeverOnlyInSoloModeAndLimitChanges(t *testing.T) {
	e := newLockEnv(t, nil)
	e.addSession("sess-1", "owner-1", "client-1")
	for _, ms := range []int64{0, 59_999, 240*60*1000 + 60_000, -60_000} {
		if err := e.locks.SetIdleLimit("sess-1", ms, false); !errors.Is(err, ErrIdleLimit) {
			t.Errorf("%d ms: %v", ms, err)
		}
	}
	e.limits.users = 2
	if err := e.locks.SetIdleLimit("sess-1", 0, true); !errors.Is(err, ErrIdleLimit) || !errors.Is(err, fold.ErrIdleNeverNeedsOneUser) {
		t.Fatalf("never with two users: %v", err)
	}
	if _, _, err := e.locks.OpenLimitChange("sess-1", "client-1", lockGUI, 0, true); !errors.Is(err, fold.ErrIdleNeverNeedsOneUser) {
		t.Fatalf("never with two users through the passkey: %v", err)
	}
	if ok, _ := e.locks.NeverAllowed(); ok {
		t.Fatal("never offered with two users")
	}
	e.limits.users = 1
	if ok, _ := e.locks.NeverAllowed(); !ok {
		t.Fatal("never not offered with one user")
	}
	// The node path takes only a lower limit: a raise or never needs the passkey.
	for _, c := range []struct {
		ms    int64
		never bool
	}{{0, true}, {30 * 60 * 1000, false}, {fold.IdleLimitDefaultMs, false}} {
		if err := e.locks.SetIdleLimit("sess-1", c.ms, c.never); !errors.Is(err, ErrIdleNeedsPasskey) {
			t.Errorf("node path %d %v: %v", c.ms, c.never, err)
		}
	}
	if e.limits.sets != 0 {
		t.Fatal("a refused limit reached the ledger")
	}
	if err := e.passkeyLimit(0, true, true); err != nil {
		t.Fatalf("never with the passkey: %v", err)
	}
	if ms, never, err := e.locks.IdleLimit("owner-1"); err != nil || !never || ms != 0 {
		t.Fatalf("read back %d %v %v", ms, never, err)
	}

	// Raising (to never) does not change the current idle period: it still ends at the old limit.
	e.idle(15 * time.Minute)
	if !e.locked("sess-1") {
		t.Fatal("raising the limit applied to the current idle period")
	}
	// A locked window changes nothing, either way.
	if err := e.locks.SetIdleLimit("sess-1", 60_000, false); !errors.Is(err, ErrSessionLocked) {
		t.Fatalf("set while locked: %v", err)
	}
	if _, _, err := e.locks.OpenLimitChange("sess-1", "client-1", lockGUI, 240*60*1000, false); !errors.Is(err, ErrSessionLocked) {
		t.Fatalf("limit change while locked: %v", err)
	}
	if !e.locked("sess-1") {
		t.Fatal("raising the limit unlocked")
	}
	if err := e.unlock("sess-1", "owner-1", 1); err != nil {
		t.Fatal(err)
	}
	// The next period uses never: no lock however long.
	e.idle(48 * time.Hour)
	if e.locked("sess-1") {
		t.Fatal("never locked")
	}
	// Lowering applies at once: an idle session locks on the next check.
	if err := e.locks.SetIdleLimit("sess-1", 60_000, false); err != nil {
		t.Fatal(err)
	}
	e.idle(time.Minute)
	if !e.locked("sess-1") {
		t.Fatal("lowering did not apply at once")
	}
}

func TestG2IdleLock50b_RaiseNeedsTheVerifiedPasskey(t *testing.T) {
	e := newLockEnv(t, nil)
	e.addSession("sess-1", "owner-1", "client-1")
	ctx := context.Background()
	rid, nonce, err := e.locks.OpenLimitChange("sess-1", "client-1", lockGUI, 60*60*1000, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := e.locks.ViewUnlock(rid, nonce, "client-1"); err == nil {
		t.Fatal("a limit change read as an unlock")
	}
	v, err := e.locks.ViewRequest(rid, nonce, "client-1")
	if err != nil || v.Kind != RequestLimitChange || v.Principal != "owner-1" || v.LimitMs != 60*60*1000 || v.Never || len(v.Drafts) != 2 || v.GUIOrigin != lockGUI {
		t.Fatalf("view %+v %v", v, err)
	}
	if _, err := e.locks.ViewRequest(rid, nonce, "client-2"); err == nil {
		t.Fatal("another device read the request")
	}
	// No user verification: refused, and the request is used up.
	if err := e.locks.SubmitRequest(ctx, rid, nonce, "client-1", "cred-a", assertionFor("cred-a", v.Drafts[0].Challenge, false, 1)); !errors.Is(err, ErrUnlockRefused) {
		t.Fatalf("raise without UV: %v", err)
	}
	if st, _ := e.locks.LimitChangeResult("sess-1", rid, "client-1"); st != UnlockRefused {
		t.Fatalf("state %q", st)
	}
	if err := e.locks.SubmitRequest(ctx, rid, nonce, "client-1", "cred-a", assertionFor("cred-a", v.Drafts[0].Challenge, true, 2)); err == nil {
		t.Fatal("a used request took a second assertion")
	}
	// A draft the passkey did not sign, or another credential's assertion, is refused.
	rid, nonce, _ = e.locks.OpenLimitChange("sess-1", "client-1", lockGUI, 60*60*1000, false)
	v, _ = e.locks.ViewRequest(rid, nonce, "client-1")
	if err := e.locks.SubmitRequest(ctx, rid, nonce, "client-1", "cred-b", assertionFor("cred-a", v.Drafts[0].Challenge, true, 3)); err == nil {
		t.Fatal("assertion of cred-a accepted for cred-b's draft")
	}
	rid, nonce, _ = e.locks.OpenLimitChange("sess-1", "client-1", lockGUI, 60*60*1000, false)
	if err := e.locks.SubmitRequest(ctx, rid, nonce, "client-1", "cred-unknown", assertionFor("cred-unknown", []byte("x"), true, 4)); err == nil {
		t.Fatal("a credential with no draft accepted")
	}
	if ms, _, _ := e.locks.IdleLimit("owner-1"); ms != fold.IdleLimitDefaultMs || e.limits.sets != 0 {
		t.Fatalf("limit changed by a refused request: %d", ms)
	}
	// The good one.
	rid, nonce, _ = e.locks.OpenLimitChange("sess-1", "client-1", lockGUI, 60*60*1000, false)
	v, _ = e.locks.ViewRequest(rid, nonce, "client-1")
	if err := e.locks.SubmitRequest(ctx, rid, nonce, "client-1", "cred-b", assertionFor("cred-b", v.Drafts[1].Challenge, true, 5)); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.locks.LimitChangeResult("sess-1", rid, "client-1"); st != UnlockDone {
		t.Fatalf("state %q", st)
	}
	if _, err := e.locks.UnlockResult("sess-1", rid, "client-1"); !errors.Is(err, ErrUnlockUnknown) {
		t.Fatal("a limit change answered as an unlock")
	}
	if ms, _, _ := e.locks.IdleLimit("owner-1"); ms != 60*60*1000 {
		t.Fatalf("limit %d", ms)
	}
	// A cancel changes nothing.
	rid, nonce, _ = e.locks.OpenLimitChange("sess-1", "client-1", lockGUI, 120*60*1000, false)
	if err := e.locks.CancelUnlock(rid, nonce, "client-1"); err != nil {
		t.Fatal(err)
	}
	if ms, _, _ := e.locks.IdleLimit("owner-1"); ms != 60*60*1000 {
		t.Fatalf("cancel changed the limit: %d", ms)
	}
	if _, _, err := e.locks.OpenLimitChange("sess-1", "client-2", lockGUI, 120*60*1000, false); !errors.Is(err, ErrUnlockRefused) {
		t.Fatalf("another device: %v", err)
	}
}

// Edge: a raise pending for the next period, then a node-signed lower that is below the raise but above the running
// period's limit. The fold accepts the lower (it is below the limit in effect there), and the running window still
// locks at the period's limit.
func TestG2IdleLock50b_RaisePendingThenLowerKeepsTheRunningPeriod(t *testing.T) {
	e := newLockEnv(t, nil)
	e.addSession("sess-1", "owner-1", "client-1")
	if err := e.passkeyLimit(60*60*1000, false, true); err != nil {
		t.Fatal(err)
	}
	if err := e.locks.SetIdleLimit("sess-1", 30*60*1000, false); err != nil {
		t.Fatalf("lower under the raised limit: %v", err)
	}
	if err := e.locks.SetIdleLimit("sess-1", 45*60*1000, false); !errors.Is(err, ErrIdleNeedsPasskey) {
		t.Fatalf("45 over the 30 in effect: %v", err)
	}
	e.idle(15 * time.Minute)
	if !e.locked("sess-1") {
		t.Fatal("the running period gained power from raise-then-lower")
	}
}

func TestG2IdleLock_PreimageBindsTheRequest(t *testing.T) {
	a := UnlockPreimage("rid-1", "nonce-1", "owner-1", "client-1", []byte("pub-1"))
	for _, b := range [][]byte{
		UnlockPreimage("rid-2", "nonce-1", "owner-1", "client-1", []byte("pub-1")),
		UnlockPreimage("rid-1", "nonce-2", "owner-1", "client-1", []byte("pub-1")),
		UnlockPreimage("rid-1", "nonce-1", "other-1", "client-1", []byte("pub-1")),
		UnlockPreimage("rid-1", "nonce-1", "owner-1", "client-2", []byte("pub-1")),
		UnlockPreimage("rid-1", "nonce-1", "owner-1", "client-1", []byte("pub-2")),
	} {
		if string(a) == string(b) {
			t.Fatal("a field is not bound")
		}
	}
	if !strings.HasPrefix(string(a), "skein-session-unlock-v1\x00") {
		t.Fatal("prefix")
	}
	if string(UnlockChallenge(a)) == string(CertChallenge(Certificate{})) {
		t.Fatal("challenge collides with a session-cert challenge")
	}
}
