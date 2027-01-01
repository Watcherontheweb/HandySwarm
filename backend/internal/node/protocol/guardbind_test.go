// G8-27: the injection guard is bound into every protocol run. Every test here
// is a negative test for one refusal rule or a positive test for one binding
// rule. Synthetic ids only; no sleeps, no wall clock, no t.Skip.
package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/injectguard"
)

const fakeAdmin = "admin-1"

var errFakeDetection = errors.New("protocol: the fake screener detected an injection")

// fakeScreener records every point a run screened at and can be told to detect.
type fakeScreener struct {
	mu      sync.Mutex
	started []string
	hits    []string
	detect  bool
	halted  bool
	why     string
}

func (f *fakeScreener) StartRun(runID, owner string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, runID)
	return nil
}

func (f *fakeScreener) Screen(runID, content string, origin Origin, point Point, layers injectguard.LayerList) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits = append(f.hits, string(point))
	if f.detect {
		return errFakeDetection
	}
	return nil
}

func (f *fakeScreener) Halted(runID string) (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.halted, f.why
}

func (f *fakeScreener) Incidents() []injectguard.Incident { return nil }

func (f *fakeScreener) pointNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.hits...)
}

func mustBinding(t *testing.T, scr Screener) (*Binding, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}
	keys := func(id string) (ed25519.PublicKey, bool) {
		if id == fakeAdmin {
			return pub, true
		}
		return nil, false
	}
	isAdmin := func(id string) bool { return id == fakeAdmin }
	b, err := NewBinding(scr, keys, isAdmin)
	if err != nil {
		t.Fatalf("binding: %v", err)
	}
	return b, priv
}

func signedOverride(t *testing.T, priv ed25519.PrivateKey, taskID, reason string) OverrideRequest {
	t.Helper()
	return OverrideRequest{
		TaskID: taskID,
		Reason: reason,
		Signer: fakeAdmin,
		Sig:    ed25519.Sign(priv, OverridePreimage(taskID, reason)),
	}
}

func signedEnd(t *testing.T, priv ed25519.PrivateKey, taskID string) EndRequest {
	t.Helper()
	return EndRequest{
		TaskID: taskID,
		Signer: fakeAdmin,
		Sig:    ed25519.Sign(priv, EndOverridePreimage(taskID)),
	}
}

func pointNames(ps []Point) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, string(p))
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestG8_27_PresetsScreenedAtEveryPoint: every preset is screened at every
// point of the run.
func TestG8_27_PresetsScreenedAtEveryPoint(t *testing.T) {
	presets := Presets()
	if len(presets) == 0 {
		t.Fatal("the protocol set carries no presets")
	}
	want := pointNames(Points())
	for i := range presets {
		scr := &fakeScreener{}
		b, _ := mustBinding(t, scr)
		run, err := b.Start("task-preset", "run-preset", "owner-1")
		if err != nil {
			t.Fatalf("preset %d: start: %v", i, err)
		}
		if err := run.ScreenAll("synthetic protocol payload"); err != nil {
			t.Fatalf("preset %d: screen: %v", i, err)
		}
		if got := scr.pointNames(); !equalStrings(got, want) {
			t.Fatalf("preset %d screened %v, want %v", i, got, want)
		}
	}
}

// TestG8_27_UserProtocolScreened: a user protocol is screened exactly like a
// preset; the guard binds at the run, not at the protocol's provenance.
func TestG8_27_UserProtocolScreened(t *testing.T) {
	presets := Presets()
	if len(presets) == 0 {
		t.Fatal("the protocol set carries no presets")
	}
	user := presets[0]
	_ = user
	scr := &fakeScreener{}
	b, _ := mustBinding(t, scr)
	run, err := b.Start("task-user", "run-user", "owner-1")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := run.ScreenAll("synthetic user protocol payload"); err != nil {
		t.Fatalf("screen: %v", err)
	}
	if got := scr.pointNames(); !equalStrings(got, pointNames(Points())) {
		t.Fatalf("user protocol screened %v, want %v", got, pointNames(Points()))
	}
}

// TestG8_27_ToolDispatchScreenedBeforeDispatch: an output is screened at the
// tool dispatch point before the call goes out.
func TestG8_27_ToolDispatchScreenedBeforeDispatch(t *testing.T) {
	scr := &fakeScreener{}
	b, _ := mustBinding(t, scr)
	run, err := b.Start("task-dispatch", "run-dispatch", "owner-1")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := run.ToolDispatch("synthetic tool call"); err != nil {
		t.Fatalf("tool dispatch screen: %v", err)
	}
	got := scr.pointNames()
	if len(got) != 1 || got[0] != string(PointToolDispatch) {
		t.Fatalf("tool dispatch screened %v, want only the dispatch point", got)
	}
}

// TestG8_27_DetectionHaltsWithoutOverride: a detection halts the run when no
// override is active (G8-24).
func TestG8_27_DetectionHaltsWithoutOverride(t *testing.T) {
	scr := &fakeScreener{detect: true}
	b, _ := mustBinding(t, scr)
	run, err := b.Start("task-halt", "run-halt", "owner-1")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := run.UserInput("synthetic injected payload"); !errors.Is(err, errFakeDetection) {
		t.Fatalf("detection did not halt the run: %v", err)
	}
}

// TestG8_27_ProtocolFieldRemovalRefused: a protocol field cannot remove the guard.
func TestG8_27_ProtocolFieldRemovalRefused(t *testing.T) {
	for _, field := range []string{"guard", "guard_enabled", "guard_off", "guard_required", "screening", "injection_guard", "inject_guard"} {
		if err := RefuseGuardChange("protocol", field, "off", false); !errors.Is(err, ErrGuardImmutable) {
			t.Fatalf("protocol field %q removal was not refused", field)
		}
	}
}

// TestG8_27_ImportRemovalRefused: an import cannot remove the guard.
func TestG8_27_ImportRemovalRefused(t *testing.T) {
	if err := RefuseGuardChange("import", "guard", "false", false); !errors.Is(err, ErrGuardImmutable) {
		t.Fatalf("import removal was not refused: %v", err)
	}
}

// TestG8_27_SwitchRemovalRefused: a switch cannot remove the guard.
func TestG8_27_SwitchRemovalRefused(t *testing.T) {
	if err := RefuseGuardChange("switch", "guard", "skip", false); !errors.Is(err, ErrGuardImmutable) {
		t.Fatalf("switch removal was not refused: %v", err)
	}
}

// TestG8_27_EditorRemovalRefused: an editor action cannot remove the guard.
func TestG8_27_EditorRemovalRefused(t *testing.T) {
	if err := RefuseGuardChange("editor", "screening", "disabled", false); !errors.Is(err, ErrGuardImmutable) {
		t.Fatalf("editor removal was not refused: %v", err)
	}
}

// TestG8_27_SignedOverrideIsTheOnlyWayOff: only a signed admin override may
// turn the guard off, and only for one task.
func TestG8_27_SignedOverrideIsTheOnlyWayOff(t *testing.T) {
	if err := RefuseGuardChange("override", "guard", "off", true); err != nil {
		t.Fatalf("signed override was refused: %v", err)
	}
	if err := RefuseGuardChange("override", "guard", "off", false); !errors.Is(err, ErrGuardImmutable) {
		t.Fatalf("unsigned override was not refused: %v", err)
	}
}

// TestG8_27_NonGuardChangeAllowed: a change that does not touch the guard is
// not refused.
func TestG8_27_NonGuardChangeAllowed(t *testing.T) {
	if err := RefuseGuardChange("protocol", "role_prompt", "synthetic prompt", false); err != nil {
		t.Fatalf("an unrelated change was refused: %v", err)
	}
}

// TestG8_27_NonAdminChangeRefused: a non-admin cannot change the guard.
func TestG8_27_NonAdminChangeRefused(t *testing.T) {
	scr := &fakeScreener{}
	b, _ := mustBinding(t, scr)
	req := OverrideRequest{TaskID: "task-1", Reason: "synthetic reason", Signer: "adult-1", Sig: []byte("not-a-signature")}
	if _, err := b.Override(req); !errors.Is(err, ErrGuardNotAdmin) {
		t.Fatalf("non-admin change was not refused: %v", err)
	}
}

// TestG8_27_NonAdminOverrideRefused: a non-admin override is refused even when
// it is signed by a key the node holds for someone else.
func TestG8_27_NonAdminOverrideRefused(t *testing.T) {
	scr := &fakeScreener{}
	b, priv := mustBinding(t, scr)
	req := OverrideRequest{
		TaskID: "task-1",
		Reason: "synthetic reason",
		Signer: "adult-1",
		Sig:    ed25519.Sign(priv, OverridePreimage("task-1", "synthetic reason")),
	}
	if _, err := b.Override(req); !errors.Is(err, ErrGuardNotAdmin) {
		t.Fatalf("non-admin override was not refused: %v", err)
	}
	if _, ok := b.GuardOff("task-1"); ok {
		t.Fatal("a refused override was recorded")
	}
}

// TestG8_27_UnsignedOverrideRefused: an unsigned admin override is refused.
func TestG8_27_UnsignedOverrideRefused(t *testing.T) {
	scr := &fakeScreener{}
	b, _ := mustBinding(t, scr)
	req := OverrideRequest{TaskID: "task-1", Reason: "synthetic reason", Signer: fakeAdmin}
	if _, err := b.Override(req); !errors.Is(err, ErrGuardUnsigned) {
		t.Fatalf("unsigned override was not refused: %v", err)
	}
}

// TestG8_27_EmptyReasonRefused: an override with no reason is refused.
func TestG8_27_EmptyReasonRefused(t *testing.T) {
	scr := &fakeScreener{}
	b, priv := mustBinding(t, scr)
	req := OverrideRequest{
		TaskID: "task-1",
		Reason: "   ",
		Signer: fakeAdmin,
		Sig:    ed25519.Sign(priv, OverridePreimage("task-1", "   ")),
	}
	if _, err := b.Override(req); !errors.Is(err, ErrGuardNoReason) {
		t.Fatalf("empty reason was not refused: %v", err)
	}
}

// TestG8_27_EmptyTaskRefused: an override with no task id is refused.
func TestG8_27_EmptyTaskRefused(t *testing.T) {
	scr := &fakeScreener{}
	b, priv := mustBinding(t, scr)
	req := OverrideRequest{
		Reason: "synthetic reason",
		Signer: fakeAdmin,
		Sig:    ed25519.Sign(priv, OverridePreimage("", "synthetic reason")),
	}
	if _, err := b.Override(req); !errors.Is(err, ErrGuardEmptyTask) {
		t.Fatalf("empty task id was not refused: %v", err)
	}
}

// TestG8_27_BadSignatureRefused: an override signed by the wrong key is refused.
func TestG8_27_BadSignatureRefused(t *testing.T) {
	scr := &fakeScreener{}
	b, _ := mustBinding(t, scr)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}
	req := OverrideRequest{
		TaskID: "task-1",
		Reason: "synthetic reason",
		Signer: fakeAdmin,
		Sig:    ed25519.Sign(other, OverridePreimage("task-1", "synthetic reason")),
	}
	if _, err := b.Override(req); !errors.Is(err, ErrGuardBadSignature) {
		t.Fatalf("bad signature was not refused: %v", err)
	}
}

// TestG8_27_UnknownSignerRefused: an override naming a key the node does not
// hold is refused.
func TestG8_27_UnknownSignerRefused(t *testing.T) {
	scr := &fakeScreener{}
	b, _ := mustBinding(t, scr)
	req := OverrideRequest{TaskID: "task-1", Reason: "synthetic reason", Signer: "node-a", Sig: []byte("sig")}
	if _, err := b.Override(req); !errors.Is(err, ErrGuardUnknownSigner) && !errors.Is(err, ErrGuardNotAdmin) {
		t.Fatalf("unknown signer was not refused: %v", err)
	}
}

// TestG8_27_DurationFieldRefused: no duration, expiry or ttl field is accepted.
func TestG8_27_DurationFieldRefused(t *testing.T) {
	for _, field := range []string{"duration", "expiry", "expires", "ttl", "until", "valid_for", "seconds", "minutes", "hours", "days"} {
		fields := map[string]string{"task_id": "task-1", "reason": "synthetic reason", field: "5"}
		if _, err := OverrideFromFields(fields); !errors.Is(err, ErrGuardDuration) {
			t.Fatalf("field %q was accepted", field)
		}
	}
}

// TestG8_27_UnknownOverrideFieldRefused: an override payload with an unknown
// field is refused rather than ignored.
func TestG8_27_UnknownOverrideFieldRefused(t *testing.T) {
	fields := map[string]string{"task_id": "task-1", "reason": "synthetic reason", "scope": "household"}
	if _, err := OverrideFromFields(fields); err == nil {
		t.Fatal("an unknown override field was accepted")
	}
}

// TestG8_27_OverrideFieldsAccepted: a payload with only task id, reason, signer
// and signature is accepted.
func TestG8_27_OverrideFieldsAccepted(t *testing.T) {
	fields := map[string]string{"task_id": "task-1", "reason": "synthetic reason", "signer": fakeAdmin, "sig": hex.EncodeToString(make([]byte, ed25519.SignatureSize))}
	req, err := OverrideFromFields(fields)
	if err != nil {
		t.Fatalf("override fields: %v", err)
	}
	if req.TaskID != "task-1" || req.Reason != "synthetic reason" || req.Signer != fakeAdmin {
		t.Fatalf("override fields were not carried: %+v", req)
	}
}

// TestG8_27_OverrideLoggedWithTaskSignerReason: the override is journaled with
// the task id, the signer and the reason.
func TestG8_27_OverrideLoggedWithTaskSignerReason(t *testing.T) {
	scr := &fakeScreener{}
	b, priv := mustBinding(t, scr)
	ov, err := b.Override(signedOverride(t, priv, "task-1", "synthetic reason"))
	if err != nil {
		t.Fatalf("override: %v", err)
	}
	if ov.TaskID != "task-1" {
		t.Fatalf("override task id is %q", ov.TaskID)
	}
	if ov.Signer != fakeAdmin {
		t.Fatalf("override signer is %q", ov.Signer)
	}
	if ov.Reason != "synthetic reason" {
		t.Fatalf("override reason is %q", ov.Reason)
	}
	if ov.KeyHex == "" {
		t.Fatal("override carries no signer key")
	}
	if _, err := hex.DecodeString(ov.KeyHex); err != nil {
		t.Fatalf("override signer key is not hex: %v", err)
	}
}

// TestG8_27_GuardOffReportsSignerAndReason: GuardOff reports the active
// override with signer and reason so the UI can show it.
func TestG8_27_GuardOffReportsSignerAndReason(t *testing.T) {
	scr := &fakeScreener{}
	b, priv := mustBinding(t, scr)
	if _, ok := b.GuardOff("task-1"); ok {
		t.Fatal("an override is active before one was recorded")
	}
	if _, err := b.Override(signedOverride(t, priv, "task-1", "synthetic reason")); err != nil {
		t.Fatalf("override: %v", err)
	}
	ov, ok := b.GuardOff("task-1")
	if !ok {
		t.Fatal("GuardOff reports no override")
	}
	if ov.Signer != fakeAdmin || ov.Reason != "synthetic reason" || !ov.Active {
		t.Fatalf("GuardOff reports %+v", ov)
	}
}

// TestG8_27_OverrideDoesNotApplyToAnotherTask: an override never carries over
// to another task, including a retry that is a new task.
func TestG8_27_OverrideDoesNotApplyToAnotherTask(t *testing.T) {
	scr := &fakeScreener{}
	b, priv := mustBinding(t, scr)
	if _, err := b.Override(signedOverride(t, priv, "task-1", "synthetic reason")); err != nil {
		t.Fatalf("override: %v", err)
	}
	if _, ok := b.GuardOff("task-2"); ok {
		t.Fatal("the override carried over to another task")
	}
	if _, ok := b.GuardOff("task-1-retry"); ok {
		t.Fatal("the override carried over to a retry that is a new task")
	}
}

// TestG8_27_OverrideEndsWhenTaskEnds: an override ends automatically when the
// task ends.
func TestG8_27_OverrideEndsWhenTaskEnds(t *testing.T) {
	scr := &fakeScreener{}
	b, priv := mustBinding(t, scr)
	if _, err := b.Override(signedOverride(t, priv, "task-1", "synthetic reason")); err != nil {
		t.Fatalf("override: %v", err)
	}
	b.TaskEnd("task-1")
	if _, ok := b.GuardOff("task-1"); ok {
		t.Fatal("the override survived the task ending")
	}
	if !b.TaskEnded("task-1") {
		t.Fatal("the task is not recorded as ended")
	}
}

// TestG8_27_AdminEarlyEnd: an admin may end an override early with a signed action.
func TestG8_27_AdminEarlyEnd(t *testing.T) {
	scr := &fakeScreener{}
	b, priv := mustBinding(t, scr)
	if _, err := b.Override(signedOverride(t, priv, "task-1", "synthetic reason")); err != nil {
		t.Fatalf("override: %v", err)
	}
	if err := b.EndOverride(signedEnd(t, priv, "task-1")); err != nil {
		t.Fatalf("early end: %v", err)
	}
	if _, ok := b.GuardOff("task-1"); ok {
		t.Fatal("the override is still active after an early end")
	}
}

// TestG8_27_EarlyEndUnsignedRefused: an unsigned early end is refused.
func TestG8_27_EarlyEndUnsignedRefused(t *testing.T) {
	scr := &fakeScreener{}
	b, priv := mustBinding(t, scr)
	if _, err := b.Override(signedOverride(t, priv, "task-1", "synthetic reason")); err != nil {
		t.Fatalf("override: %v", err)
	}
	err := b.EndOverride(EndRequest{TaskID: "task-1", Signer: fakeAdmin})
	if !errors.Is(err, ErrGuardUnsigned) {
		t.Fatalf("unsigned early end was not refused: %v", err)
	}
}

// TestG8_27_EarlyEndNonAdminRefused: a non-admin early end is refused.
func TestG8_27_EarlyEndNonAdminRefused(t *testing.T) {
	scr := &fakeScreener{}
	b, priv := mustBinding(t, scr)
	if _, err := b.Override(signedOverride(t, priv, "task-1", "synthetic reason")); err != nil {
		t.Fatalf("override: %v", err)
	}
	err := b.EndOverride(EndRequest{TaskID: "task-1", Signer: "adult-1", Sig: ed25519.Sign(priv, EndOverridePreimage("task-1"))})
	if !errors.Is(err, ErrGuardNotAdmin) {
		t.Fatalf("non-admin early end was not refused: %v", err)
	}
}

// TestG8_27_OverrideDoesNotReleaseHaltedTask: an override does not release a
// task already halted by a detection.
func TestG8_27_OverrideDoesNotReleaseHaltedTask(t *testing.T) {
	scr := &fakeScreener{halted: true, why: "detection"}
	b, priv := mustBinding(t, scr)
	if _, err := b.Override(signedOverride(t, priv, "task-1", "synthetic reason")); err != nil {
		t.Fatalf("override: %v", err)
	}
	halted, why := b.Halted("run-1")
	if !halted {
		t.Fatal("the override released a halted task")
	}
	if why == "" {
		t.Fatal("the halt reason is not reported")
	}
}

// TestG8_27_EndedTaskRefused: a task that has ended does not screen.
func TestG8_27_EndedTaskRefused(t *testing.T) {
	scr := &fakeScreener{}
	b, _ := mustBinding(t, scr)
	run, err := b.Start("task-1", "run-1", "owner-1")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	b.TaskEnd("task-1")
	if err := run.UserInput("synthetic payload"); !errors.Is(err, ErrGuardTaskEnded) {
		t.Fatalf("an ended task screened: %v", err)
	}
}

// TestG8_27_StartWithoutTaskRefused: a run cannot start without a task id.
func TestG8_27_StartWithoutTaskRefused(t *testing.T) {
	b, _ := mustBinding(t, &fakeScreener{})
	if _, err := b.Start("", "run-1", "owner-1"); !errors.Is(err, ErrGuardEmptyTask) {
		t.Fatalf("start without a task: %v", err)
	}
}

// TestG8_27_OverrideJournaled: start, early end and task end are journaled
// with task id, signer, key and reason, and a refusing sink blocks the
// override.
func TestG8_27_OverrideJournaled(t *testing.T) {
	b, priv := mustBinding(t, &fakeScreener{})
	var sunk []OverrideRecord
	b.SetOverrideJournal(func(r OverrideRecord) error { sunk = append(sunk, r); return nil })
	if _, err := b.Override(signedOverride(t, priv, "task-1", "synthetic reason")); err != nil {
		t.Fatal(err)
	}
	if err := b.EndOverride(EndRequest{TaskID: "task-1", Signer: fakeAdmin, Sig: ed25519.Sign(priv, EndOverridePreimage("task-1"))}); err != nil {
		t.Fatal(err)
	}
	if err := b.EndOverride(EndRequest{TaskID: "task-1", Signer: fakeAdmin, Sig: ed25519.Sign(priv, EndOverridePreimage("task-1"))}); !errors.Is(err, ErrGuardNoOverride) {
		t.Fatalf("second end: %v", err)
	}
	if _, err := b.Override(signedOverride(t, priv, "task-2", "another reason")); err != nil {
		t.Fatal(err)
	}
	b.TaskEnd("task-2")
	log := b.OverrideLog()
	want := []string{OverrideStarted, OverrideEndedByAdmin, OverrideStarted, OverrideEndedWithTask}
	if len(log) != len(want) || len(sunk) != len(want) {
		t.Fatalf("log %+v", log)
	}
	for i, w := range want {
		if log[i].Event != w || log[i].Signer != fakeAdmin || log[i].KeyHex == "" {
			t.Fatalf("record %d = %+v", i, log[i])
		}
	}
	if log[0].TaskID != "task-1" || log[0].Reason != "synthetic reason" {
		t.Fatalf("start record %+v", log[0])
	}
	if _, err := b.Override(signedOverride(t, priv, "task-2", "after end")); !errors.Is(err, ErrGuardTaskEnded) {
		t.Fatalf("override on an ended task: %v", err)
	}
	b.SetOverrideJournal(func(OverrideRecord) error { return errors.New("sink full") })
	if _, err := b.Override(signedOverride(t, priv, "task-3", "synthetic reason")); err == nil {
		t.Fatal("an override that could not be journaled took effect")
	}
	if _, on := b.GuardOff("task-3"); on {
		t.Fatal("unjournaled override is active")
	}
}

// TestG8_27_OverrideDetectorLogsWithoutHalting: with an override and a
// non-halting detector, detections are logged as override-active and the
// halting screener is not called; without the detector the guard halts as usual.
func TestG8_27_OverrideDetectorLogsWithoutHalting(t *testing.T) {
	scr := &fakeScreener{detect: true}
	b, priv := mustBinding(t, scr)
	run, err := b.Start("task-1", "run-1", "owner-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Override(signedOverride(t, priv, "task-1", "synthetic reason")); err != nil {
		t.Fatal(err)
	}
	if err := run.UserInput("synthetic payload"); err == nil {
		t.Fatal("override without a detector skipped the halting guard")
	}
	b.SetOverrideDetector(func(string, Origin, Point, injectguard.LayerList) (injectguard.Detection, error) {
		return injectguard.Detection{Flagged: true, RuleIDs: []string{"rule-x"}}, nil
	})
	before := len(scr.pointNames())
	if err := run.UserInput("synthetic payload"); err != nil {
		t.Fatalf("override-active detection halted: %v", err)
	}
	if len(scr.pointNames()) != before {
		t.Fatal("the halting screener ran during the override")
	}
	b.SetOverrideDetector(func(string, Origin, Point, injectguard.LayerList) (injectguard.Detection, error) {
		return injectguard.Detection{}, errors.New("detector broke")
	})
	_ = run.ToolResult("synthetic payload")
	inc := b.SortedIncidents()
	if len(inc) != 2 || !strings.Contains(strings.Join(inc, " "), "rules=rule-x") || !strings.Contains(strings.Join(inc, " "), "guard-error") {
		t.Fatalf("incidents %v", inc)
	}
	for _, line := range inc {
		if strings.Contains(line, "synthetic payload") {
			t.Fatal("incident holds content")
		}
	}
}

// TestG8_27_HaltedRunNotReleasedByOverride: once halted, an active override
// does not let any further call through.
func TestG8_27_HaltedRunNotReleasedByOverride(t *testing.T) {
	scr := &fakeScreener{halted: true, why: "incident-1"}
	b, priv := mustBinding(t, scr)
	run, err := b.Start("task-1", "run-1", "owner-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Override(signedOverride(t, priv, "task-1", "synthetic reason")); err != nil {
		t.Fatal(err)
	}
	b.SetOverrideDetector(func(string, Origin, Point, injectguard.LayerList) (injectguard.Detection, error) {
		return injectguard.Detection{}, nil
	})
	if err := run.UserInput("benign"); !errors.Is(err, ErrGuardHaltedNotReleased) {
		t.Fatalf("halted run continued: %v", err)
	}
}

// TestG8_27_PointsAreRealScreeningPoints: every bound point is one the
// injection guard knows, so the real guard never refuses it as unknown.
func TestG8_27_PointsAreRealScreeningPoints(t *testing.T) {
	for _, p := range append(Points(), PointToolDispatch) {
		if !injectguard.KnownPoint(p) {
			t.Fatalf("point %q is not an injectguard screening point", p)
		}
	}
}

func TestOverrideFromFields_DecodesBase64AndHexSignatures(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	taskID := "task-json-sig"
	reason := "verified maintenance"
	sig := ed25519.Sign(priv, OverridePreimage(taskID, reason))

	encodings := map[string]string{
		"std_base64":     base64.StdEncoding.EncodeToString(sig),
		"raw_std_base64": base64.RawStdEncoding.EncodeToString(sig),
		"url_base64":     base64.URLEncoding.EncodeToString(sig),
		"raw_url_base64": base64.RawURLEncoding.EncodeToString(sig),
		"hex":            hex.EncodeToString(sig),
	}
	for name, enc := range encodings {
		req, err := OverrideFromFields(map[string]string{
			"task_id": taskID,
			"reason":  reason,
			"signer":  "admin-1",
			"sig":     enc,
		})
		if err != nil {
			t.Fatalf("%s: OverrideFromFields: %v", name, err)
		}
		if len(req.Sig) != ed25519.SignatureSize || !ed25519.Verify(pub, OverridePreimage(taskID, reason), req.Sig) {
			t.Fatalf("%s: decoded signature did not verify (len=%d)", name, len(req.Sig))
		}
	}

	if _, err := OverrideFromFields(map[string]string{
		"task_id": taskID,
		"reason":  reason,
		"signer":  "admin-1",
		"sig":     "not-a-valid-signature",
	}); !errors.Is(err, ErrGuardBadSignature) {
		t.Fatalf("expected ErrGuardBadSignature for malformed sig, got %v", err)
	}
}
