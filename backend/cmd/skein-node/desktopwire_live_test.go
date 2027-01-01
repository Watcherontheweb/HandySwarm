package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/wauthn"
	"skeinworks/shim/internal/training"
)

type liveDesktop struct {
	p     *nodeProc
	owner *cwAuth
	base  string
	d     *desktopRoutes
}

func startLiveDesktopNode(t *testing.T) *liveDesktop {
	t.Helper()
	cwA := newCWAuth()
	stateDir := newCWState(t, cwA)
	sockPath := filepath.Join(cwSockDir(t), "node.sock")
	distDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(distDir, "index.html"), []byte("<!doctype html><html><body>ui</body></html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	nowMs := int64(1766100000000)
	clock := func() int64 { nowMs += 1000; return nowMs }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	o := serveOpts{state: stateDir, socket: sockPath, signingHost: cwHost, allowUIDs: []uint32{uint32(os.Getuid())}, guiListen: "127.0.0.1:0", dist: distDir, guiDB: filepath.Join(stateDir, "gui", "app.db")}
	p, err := buildNode(ctx, o, clock, rand.Reader, cwWhois{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	if err := p.api.Start(); err != nil {
		t.Fatal(err)
	}
	if err := p.startGUI(o); err != nil {
		t.Fatal(err)
	}
	d, ok := p.gui.hs.Handler.(*desktopRoutes)
	if !ok {
		t.Fatalf("GUI handler is %T, want *desktopRoutes", p.gui.hs.Handler)
	}
	return &liveDesktop{p: p, owner: cwA, base: "http://" + p.gui.Addr(), d: d}
}

func (l *liveDesktop) get(t *testing.T, path string, out any) {
	t.Helper()
	resp, err := http.Get(l.base + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s = %d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatal(err)
	}
}

func (l *liveDesktop) post(t *testing.T, path string, body any, hdr bool) (int, []byte) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, l.base+path, bytes.NewReader(b))
	if hdr {
		req.Header.Set(desktopHeader, "1")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, rb
}

// commitDeviceSetting commits a real authority-log device-settings entry
// signed by the owner credential.
func commitDeviceSetting(t *testing.T, p *nodeProc, a *cwAuth, kind string, body any, counter uint32) error {
	t.Helper()
	signer := entry.Signer{Kind: entry.SignerCredential, ID: a.id()}
	env, err := p.log.NextEnvelope(signer)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(body)
	e := entry.Entry{
		V: 1, Kind: kind, Household: cwHousehold,
		Signer: signer, SignerSeq: env.SignerSeq, PrevSignerHash: env.PrevSignerHash,
		Parents: env.Parents, Body: raw,
	}
	eh, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	cd, ad, sig := a.sign(wauthn.Challenge(wauthn.EntrySign, []byte(eh)), counter)
	ps, err := api.PasskeySignature(a.id(), cd, ad, sig)
	if err != nil {
		t.Fatal(err)
	}
	e.Signatures = append(e.Signatures, ps)
	_, _, err = p.commits.Commit(e)
	return err
}

func TestDesktopAuthorityLogDeviceSettingsLive(t *testing.T) {
	l := startLiveDesktopNode(t)
	var prefs desktopPrefsAnswer
	l.get(t, desktopPrefsPath, &prefs)
	if prefs.BackgroundMode != "" || prefs.QuitPolicy != "" {
		t.Fatalf("unset authority settings: %+v", prefs)
	}
	if prefs.SigningHost != cwHost || prefs.SigningScheme == "" {
		t.Fatalf("signing origin not reported from node config: %+v (want host %q)", prefs, cwHost)
	}
	if err := commitDeviceSetting(t, l.p, l.owner, fold.KindDeviceRegister, fold.DeviceRegisterBody{Node: "dev-1", Principal: "owner-1", Tag: "personal"}, 2); err != nil {
		t.Fatalf("commit device.register: %v", err)
	}
	if err := commitDeviceSetting(t, l.p, l.owner, fold.KindDeviceBackgroundSet, fold.DeviceSettingBody{Device: "dev-1", Value: "on"}, 3); err != nil {
		t.Fatalf("commit background_mode_set: %v", err)
	}
	if err := commitDeviceSetting(t, l.p, l.owner, fold.KindDeviceQuitPolicySet, fold.DeviceSettingBody{Device: "dev-1", Value: "approval"}, 4); err != nil {
		t.Fatalf("commit quit_policy_set: %v", err)
	}
	l.get(t, desktopPrefsPath, &prefs)
	if prefs.BackgroundMode != "on" || prefs.QuitPolicy != "approval" || prefs.Source != "authority_log" {
		t.Fatalf("prefs after authority-log entries: %+v", prefs)
	}
	var q desktopQuitAnswer
	l.get(t, desktopQuitCheckPath, &q)
	if q.Allow || q.QuitPolicy != "approval" || len(q.Reasons) == 0 || q.Reasons[0] != "guardian_approval_required" {
		t.Fatalf("quit-check after approval policy: %+v", q)
	}
	if err := commitDeviceSetting(t, l.p, l.owner, fold.KindDeviceQuitPolicySet, fold.DeviceSettingBody{Device: "dev-1", Value: "hidden"}, 5); err != nil {
		t.Fatalf("commit quit_policy_set hidden: %v", err)
	}
	l.get(t, desktopQuitCheckPath, &q)
	if q.Allow || q.QuitPolicy != "hidden" || q.Reasons[0] != "guardian_quit_hidden" {
		t.Fatalf("quit-check after hidden policy: %+v", q)
	}
	if err := commitDeviceSetting(t, l.p, l.owner, fold.KindDeviceBackgroundSet, fold.DeviceSettingBody{Device: "dev-1", Value: "off"}, 6); err != nil {
		t.Fatalf("commit background off: %v", err)
	}
	l.get(t, desktopPrefsPath, &prefs)
	if prefs.BackgroundMode != "off" {
		t.Fatalf("prefs after background off: %+v", prefs)
	}
}

type blockingTrainer struct {
	started chan struct{}
	release chan struct{}
	fail    bool
}

func (b *blockingTrainer) Name() string { return "blocking-test-trainer" }

func (b *blockingTrainer) Train(ctx context.Context, req training.TrainRequest, pol training.Policy) (training.TrainResult, error) {
	close(b.started)
	select {
	case <-b.release:
	case <-ctx.Done():
		return training.TrainResult{}, ctx.Err()
	}
	if err := os.MkdirAll(req.OutputDir, 0o700); err != nil {
		return training.TrainResult{}, err
	}
	out := filepath.Join(req.OutputDir, "adapter.gguf")
	if err := os.WriteFile(out, []byte("GGUF-LORA-TEST"), 0o600); err != nil {
		return training.TrainResult{}, err
	}
	h, err := training.FileSHA256(out)
	if err != nil {
		return training.TrainResult{}, err
	}
	return training.TrainResult{AdapterPath: out, AdapterSHA256: h, TrainerName: b.Name()}, nil
}

func TestDesktopQuitCheckBusyWhileTrainingRuns(t *testing.T) {
	l := startLiveDesktopNode(t)
	mgr := l.p.training.mgr
	tmpTrainer := filepath.Join(t.TempDir(), "fake-trainer")
	_ = os.WriteFile(tmpTrainer, []byte("#!/bin/sh\nexit 0\n"), 0o700)
	enabled := true
	if _, err := mgr.UpdatePolicy(training.PolicyPatch{Enabled: &enabled, ExternalTrainerPath: &tmpTrainer}); err != nil {
		t.Fatal(err)
	}
	mgr.SetHardwareProbe(func() training.HardwareInfo { return training.HardwareInfo{VRAMGB: 16, RAMGB: 64} })
	bt := &blockingTrainer{started: make(chan struct{}), release: make(chan struct{})}
	mgr.SetTrainer(bt)
	_, _ = mgr.CaptureTask(training.TaskRecord{Model: "m1", Category: "coding", Prompt: "p", Response: "Detailed answer", VerifiedSuccess: true, OptedIn: true})
	man, err := mgr.ExportDataset("m1")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan training.RunRecord, 1)
	go func() {
		run, _, _ := mgr.StartRun(context.Background(), training.TrainRequest{Model: "m1", BaseQuant: "Q4_K_M", DatasetPath: man.JSONLPath}, man.DatasetID)
		done <- run
	}()
	select {
	case <-bt.started:
	case <-time.After(10 * time.Second):
		t.Fatal("trainer did not start")
	}
	var q desktopQuitAnswer
	l.get(t, desktopQuitCheckPath, &q)
	if q.Allow || len(q.Busy) == 0 || q.Busy[0] != "training_run" {
		t.Fatalf("quit-check while training runs: %+v", q)
	}
	found := false
	for _, r := range q.Reasons {
		found = found || r == "critical_operation_running"
	}
	if !found {
		t.Fatalf("missing busy reason: %+v", q)
	}
	close(bt.release)
	run := <-done
	if run.Status != "completed" {
		t.Fatalf("run status after completion = %q (%s)", run.Status, run.Error)
	}
	l.get(t, desktopQuitCheckPath, &q)
	if !q.Allow || len(q.Busy) != 0 {
		t.Fatalf("quit-check after training completes: %+v", q)
	}
	n := 0
	for _, r := range mgr.Runs() {
		n++
		if r.Status == "running" {
			t.Fatal("run still marked running")
		}
	}
	if n != 1 {
		t.Fatalf("expected exactly one run record, got %d", n)
	}
}

func TestDesktopQuitApprovalFlow(t *testing.T) {
	l := startLiveDesktopNode(t)
	if err := commitDeviceSetting(t, l.p, l.owner, fold.KindDeviceRegister, fold.DeviceRegisterBody{Node: "dev-1", Principal: "owner-1", Tag: "personal"}, 2); err != nil {
		t.Fatal(err)
	}
	if err := commitDeviceSetting(t, l.p, l.owner, fold.KindDeviceQuitPolicySet, fold.DeviceSettingBody{Device: "dev-1", Value: "approval"}, 3); err != nil {
		t.Fatal(err)
	}
	if code, _ := l.post(t, desktopQuitReqPath, map[string]string{"action": "request"}, false); code != http.StatusForbidden {
		t.Fatalf("request without desktop header = %d", code)
	}
	code, body := l.post(t, desktopQuitReqPath, map[string]string{"action": "request"}, true)
	var ans struct {
		Request *quitApproval `json:"request"`
	}
	if code != 200 || json.Unmarshal(body, &ans) != nil || ans.Request == nil || ans.Request.State != quitPending {
		t.Fatalf("request: %d %s", code, body)
	}
	id := ans.Request.ID
	// Asking again returns the same outstanding request.
	_, body = l.post(t, desktopQuitReqPath, map[string]string{"action": "request"}, true)
	_ = json.Unmarshal(body, &ans)
	if ans.Request.ID != id {
		t.Fatalf("second request made a new id: %s", body)
	}
	var q desktopQuitAnswer
	l.get(t, desktopQuitCheckPath, &q)
	if q.Allow {
		t.Fatal("pending request must not allow quit")
	}
	// The shell cannot approve its own quit.
	if code, _ := l.post(t, desktopQuitReqPath, map[string]string{"action": "approve", "id": id}, true); code != http.StatusForbidden {
		t.Fatalf("self-approve = %d", code)
	}
	if _, err := l.d.DecideQuitRequest(id, true); err != nil {
		t.Fatal(err)
	}
	l.get(t, desktopQuitCheckPath, &q)
	if !q.Allow || q.Approval == nil || q.Approval.State != quitApproved {
		t.Fatalf("quit-check after guardian approval: %+v", q)
	}
	if code, _ := l.post(t, desktopQuitReqPath, map[string]string{"action": "consume", "id": id}, true); code != 200 {
		t.Fatalf("consume = %d", code)
	}
	l.get(t, desktopQuitCheckPath, &q)
	if q.Allow {
		t.Fatal("consumed approval must not allow another quit")
	}
	// Denial keeps quit blocked.
	_, body = l.post(t, desktopQuitReqPath, map[string]string{"action": "request"}, true)
	_ = json.Unmarshal(body, &ans)
	if _, err := l.d.DecideQuitRequest(ans.Request.ID, false); err != nil {
		t.Fatal(err)
	}
	l.get(t, desktopQuitCheckPath, &q)
	if q.Allow || q.Approval == nil || q.Approval.State != quitDenied {
		t.Fatalf("quit-check after denial: %+v", q)
	}
}
