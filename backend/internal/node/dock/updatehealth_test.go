package dock

import (
	"errors"
	"strings"
	"testing"
)

const (
	testPrevID = "1.4.0"
	testCurID  = "1.5.0"
	testBlob   = "synthetic-blob-0123456789"
)

func testVersion(id string) Version {
	return Version{ID: id, Digest: "sha256:" + strings.Repeat("a", 8) + id}
}

func healthyChecks() []CheckResult {
	out := make([]CheckResult, 0, len(RequiredChecks()))
	for _, name := range RequiredChecks() {
		out = append(out, CheckResult{Name: name, OK: true})
	}
	return out
}

func healthyHealth() UpdateHealth {
	return UpdateHealth{Checks: healthyChecks()}
}

func withFailedCheck(checks []CheckResult, name string) []CheckResult {
	out := append([]CheckResult(nil), checks...)
	for i := range out {
		if out[i].Name == name {
			out[i].OK = false
			out[i].Reason = "the check did not answer"
		}
	}
	return out
}

func newTestGuard(t *testing.T) (*UpdateGuard, *MemoryVersionStore) {
	t.Helper()
	store := NewMemoryVersionStore()
	g, err := NewUpdateGuard(store)
	if err != nil {
		t.Fatalf("NewUpdateGuard: %v", err)
	}
	return g, store
}

func TestG3Dock_UpdateHealthyUpdateOK(t *testing.T) {
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	out := AfterUpdate(prev, cur, healthyHealth())
	if !out.Healthy || out.Broken {
		t.Fatalf("a healthy update must be healthy: %+v", out)
	}
	if !out.Changed {
		t.Fatal("the version changed")
	}
	if out.Remedy != RemedyNone || out.RollbackOffered || out.PinOffered {
		t.Fatalf("no remedy is offered on a healthy update: %+v", out)
	}
	if len(out.Failed) != 0 || len(out.Missing) != 0 || len(out.Unknown) != 0 {
		t.Fatalf("no check may be missing or unknown: %+v", out)
	}
}

func assertCheckFlags(t *testing.T, name string) {
	t.Helper()
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	h := UpdateHealth{Checks: withFailedCheck(healthyChecks(), name)}
	out := AfterUpdate(prev, cur, h)
	if out.Healthy || !out.Broken {
		t.Fatalf("a failed %s check must flag the dock broken: %+v", name, out)
	}
	if len(out.Failed) != 1 || out.Failed[0].Name != name {
		t.Fatalf("the failed check must be named: %+v", out.Failed)
	}
	if out.Remedy != RemedyRollback || !out.RollbackOffered || !out.PinOffered {
		t.Fatalf("rollback and pin are offered on a failure: %+v", out)
	}
}

func TestG3Dock_UpdateProbeFailureFlagsBroken(t *testing.T) {
	assertCheckFlags(t, CheckProbe)
}

func TestG3Dock_UpdateHookFailureFlagsBroken(t *testing.T) {
	assertCheckFlags(t, CheckHook)
}

func TestG3Dock_UpdateProviderFailureFlagsBroken(t *testing.T) {
	assertCheckFlags(t, CheckProvider)
}

func TestG3Dock_UpdateNativeUIFailureFlagsBroken(t *testing.T) {
	assertCheckFlags(t, CheckNativeUI)
}

func TestG3Dock_UpdateMissingCheckFlagsBroken(t *testing.T) {
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	checks := healthyChecks()[:len(healthyChecks())-1]
	out := AfterUpdate(prev, cur, UpdateHealth{Checks: checks})
	if !out.Broken {
		t.Fatalf("a missing check must flag the dock broken: %+v", out)
	}
	if len(out.Missing) != 1 || out.Missing[0] != CheckNativeUI {
		t.Fatalf("the missing check must be named: %+v", out.Missing)
	}
}

func TestG3Dock_UpdateUnknownCheckRefused(t *testing.T) {
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	checks := append(healthyChecks(), CheckResult{Name: "probe_extra", OK: true})
	out := AfterUpdate(prev, cur, UpdateHealth{Checks: checks})
	if !out.Broken {
		t.Fatalf("an unknown check must refuse the update: %+v", out)
	}
	if len(out.Unknown) != 1 || out.Unknown[0] != "probe_extra" {
		t.Fatalf("the unknown check must be named: %+v", out.Unknown)
	}
}

func TestG3Dock_UpdateSameVersionRestartChecksHealth(t *testing.T) {
	cur := testVersion(testCurID)
	h := healthyHealth()
	h.Reported = []string{"tool.net"}
	h.Approved = nil
	out := AfterUpdate(cur, cur, h)
	if !out.Healthy || out.Changed {
		t.Fatalf("a restart on the same version stays healthy: %+v", out)
	}
	if len(out.Pending) != 0 {
		t.Fatalf("a restart raises no new capability: %+v", out.Pending)
	}
	bad := UpdateHealth{Checks: withFailedCheck(healthyChecks(), CheckHook)}
	out = AfterUpdate(cur, cur, bad)
	if !out.Broken || out.Remedy != RemedyPin || out.PinOffered != true || out.RollbackOffered {
		t.Fatalf("a failed restart check flags the dock and offers pin only: %+v", out)
	}
}

func TestG3Dock_UpdateRollbackRestoresPrevious(t *testing.T) {
	g, store := newTestGuard(t)
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	if err := store.Keep(prev, []byte(testBlob)); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	h := UpdateHealth{Checks: withFailedCheck(healthyChecks(), CheckProvider)}
	h.Reported = []string{"tool.net"}
	out, err := g.Apply(prev, cur, h)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !out.Broken || g.Enabled() {
		t.Fatalf("the dock is broken and disabled: %+v", out)
	}
	restored, err := g.Rollback()
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if restored != prev {
		t.Fatalf("rollback restored %v, want %v", restored, prev)
	}
	if g.Current() != prev || g.Broken() || !g.Enabled() {
		t.Fatalf("the dock is healthy again on the previous version: %+v", g.Status())
	}
	if len(g.PendingCapabilities()) != 0 {
		t.Fatalf("a rollback drops the pending capabilities: %+v", g.PendingCapabilities())
	}
}

func TestG3Dock_UpdateRestartRollbackRefused(t *testing.T) {
	g, store := newTestGuard(t)
	cur := testVersion(testCurID)
	if err := store.Keep(cur, []byte(testBlob)); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	h := UpdateHealth{Checks: withFailedCheck(healthyChecks(), CheckProbe)}
	out, err := g.Apply(cur, cur, h)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if out.Remedy != RemedyPin || out.RollbackOffered {
		t.Fatalf("a restart has nothing to roll back to: %+v", out)
	}
	if _, err := g.Rollback(); !errors.Is(err, ErrNoPreviousVersion) {
		t.Fatalf("Rollback on a restart: got %v", err)
	}
}

func TestG3Dock_UpdateRollbackWithoutPreviousRefused(t *testing.T) {
	g, _ := newTestGuard(t)
	prev := Version{}
	cur := testVersion(testCurID)
	h := UpdateHealth{Checks: withFailedCheck(healthyChecks(), CheckProbe)}
	out, err := g.Apply(prev, cur, h)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if out.RollbackOffered || out.Remedy != RemedyPin {
		t.Fatalf("pin is the only remedy without a previous version: %+v", out)
	}
	if _, err := g.Rollback(); !errors.Is(err, ErrNoPreviousVersion) {
		t.Fatalf("Rollback without a previous version: got %v", err)
	}
}

func TestG3Dock_UpdateRollbackWithoutStoredBlobRefused(t *testing.T) {
	g, _ := newTestGuard(t)
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	h := UpdateHealth{Checks: withFailedCheck(healthyChecks(), CheckHook)}
	if _, err := g.Apply(prev, cur, h); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := g.Rollback(); !errors.Is(err, ErrNoPreviousVersion) {
		t.Fatalf("Rollback with an empty store: got %v", err)
	}
}

func TestG3Dock_UpdateRollbackNeedsABrokenDock(t *testing.T) {
	g, store := newTestGuard(t)
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	if err := store.Keep(prev, []byte(testBlob)); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	if _, err := g.Apply(prev, cur, healthyHealth()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := g.Rollback(); !errors.Is(err, ErrNotBroken) {
		t.Fatalf("Rollback on a healthy dock: got %v", err)
	}
}

func TestG3Dock_UpdatePinKeepsCurrentDisabled(t *testing.T) {
	g, store := newTestGuard(t)
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	if err := store.Keep(prev, []byte(testBlob)); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	h := UpdateHealth{Checks: withFailedCheck(healthyChecks(), CheckNativeUI)}
	if _, err := g.Apply(prev, cur, h); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := g.Pin(); err != nil {
		t.Fatalf("Pin: %v", err)
	}
	pinned, ok := g.Pinned()
	if !ok || pinned != cur {
		t.Fatalf("the current version is pinned: %v %v", pinned, ok)
	}
	if g.Enabled() {
		t.Fatal("a pinned version stays disabled")
	}
	if err := g.Pin(); !errors.Is(err, ErrAlreadyPinned) {
		t.Fatalf("a second Pin: got %v", err)
	}
	if err := g.Unpin("", true); !errors.Is(err, ErrAdminSignatureRequired) {
		t.Fatalf("Unpin without a signature: got %v", err)
	}
	if err := g.Unpin("admin-1", true); err != nil {
		t.Fatalf("Unpin: %v", err)
	}
	if _, ok := g.Pinned(); ok {
		t.Fatal("the pin is cleared")
	}
	if g.Enabled() {
		t.Fatal("the dock stays disabled until it is healthy again")
	}
	if _, err := g.Apply(cur, cur, healthyHealth()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !g.Enabled() {
		t.Fatal("a healthy dock runs again")
	}
}

func TestG3Dock_UpdatePinWithoutFailureRefused(t *testing.T) {
	g, _ := newTestGuard(t)
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	if _, err := g.Apply(prev, cur, healthyHealth()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := g.Pin(); !errors.Is(err, ErrNotBroken) {
		t.Fatalf("Pin on a healthy dock: got %v", err)
	}
}

func TestG3Dock_UpdateNewCapabilityPending(t *testing.T) {
	g, store := newTestGuard(t)
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	if err := store.Keep(prev, []byte(testBlob)); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	h := healthyHealth()
	h.Reported = []string{"tool.net", "tool.files"}
	h.Approved = []string{"tool.files"}
	out, err := g.Apply(prev, cur, h)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(out.Pending) != 1 || out.Pending[0] != "tool.net" {
		t.Fatalf("the new capability stays pending: %+v", out.Pending)
	}
	if g.CapabilityAllowed("tool.net") {
		t.Fatal("a pending capability is denied by default")
	}
	if !g.CapabilityAllowed("tool.files") {
		t.Fatal("an approved capability still runs")
	}
	if g.CapabilityAllowed("tool.unknown") {
		t.Fatal("an unreported capability is denied")
	}
}

func TestG3Dock_UpdateCapabilityApprovalNeedsSignature(t *testing.T) {
	g, store := newTestGuard(t)
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	if err := store.Keep(prev, []byte(testBlob)); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	h := healthyHealth()
	h.Reported = []string{"tool.net"}
	if _, err := g.Apply(prev, cur, h); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := g.ApproveCapability("", "tool.net", true); !errors.Is(err, ErrAdminSignatureRequired) {
		t.Fatalf("approval without an admin: got %v", err)
	}
	if err := g.ApproveCapability("admin-1", "tool.net", false); !errors.Is(err, ErrAdminSignatureRequired) {
		t.Fatalf("approval without a signature: got %v", err)
	}
	if g.CapabilityAllowed("tool.net") {
		t.Fatal("the capability is still denied")
	}
	if err := g.ApproveCapability("admin-1", "tool.net", true); err != nil {
		t.Fatalf("ApproveCapability: %v", err)
	}
	if !g.CapabilityAllowed("tool.net") {
		t.Fatal("a signed approval lifts the capability")
	}
}

func TestG3Dock_UpdateCapabilityUnknownRefused(t *testing.T) {
	g, store := newTestGuard(t)
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	if err := store.Keep(prev, []byte(testBlob)); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	h := healthyHealth()
	h.Reported = []string{"tool.net"}
	if _, err := g.Apply(prev, cur, h); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := g.ApproveCapability("admin-1", "tool.other", true); !errors.Is(err, ErrUnknownCapability) {
		t.Fatalf("approving a capability that is not pending: got %v", err)
	}
}

func TestG3Dock_UpdateCapabilityDeniedWhileBroken(t *testing.T) {
	g, store := newTestGuard(t)
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	if err := store.Keep(prev, []byte(testBlob)); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	h := healthyHealth()
	h.Reported = []string{"tool.net"}
	h.Checks = withFailedCheck(h.Checks, CheckProbe)
	if _, err := g.Apply(prev, cur, h); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if g.CapabilityAllowed("tool.net") {
		t.Fatal("a broken dock denies every capability")
	}
	if err := g.ApproveCapability("admin-1", "tool.net", true); !errors.Is(err, ErrDockBroken) {
		t.Fatalf("approval on a broken dock: got %v", err)
	}
}

func TestG3Dock_UpdateGuardNeedsAStore(t *testing.T) {
	g, err := NewUpdateGuard(nil)
	if !errors.Is(err, ErrNoVersionStore) {
		t.Fatalf("NewUpdateGuard(nil): got %v", err)
	}
	if g != nil {
		t.Fatal("no guard is built without a store")
	}
}

func TestG3Dock_UpdateRejectsIncompleteVersion(t *testing.T) {
	g, store := newTestGuard(t)
	prev := testVersion(testPrevID)
	if _, err := g.Apply(prev, Version{}, healthyHealth()); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("Apply with an empty version: got %v", err)
	}
	if err := store.Keep(Version{}, []byte(testBlob)); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("Keep with an empty version: got %v", err)
	}
}

func TestG3Dock_UpdateNoSecretInErrors(t *testing.T) {
	g, store := newTestGuard(t)
	prev := testVersion(testPrevID)
	cur := testVersion(testCurID)
	if err := store.Keep(prev, []byte(testBlob)); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	h := UpdateHealth{Checks: withFailedCheck(healthyChecks(), CheckProvider)}
	out, err := g.Apply(prev, cur, h)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if strings.Contains(out.Remedy, testBlob) {
		t.Fatal("the outcome carries the stored blob")
	}
	if _, err := g.Rollback(); err != nil && strings.Contains(err.Error(), testBlob) {
		t.Fatalf("the error carries the stored blob: %v", err)
	}
	if err := g.Pin(); err != nil && strings.Contains(err.Error(), testBlob) {
		t.Fatalf("the pin error carries the stored blob: %v", err)
	}
	if err := g.Unpin("admin-1", false); err != nil && strings.Contains(err.Error(), testBlob) {
		t.Fatalf("the unpin error carries the stored blob: %v", err)
	}
}
