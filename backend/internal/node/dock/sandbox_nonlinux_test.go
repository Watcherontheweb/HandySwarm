package dock

import (
	"errors"
	"path/filepath"
	"testing"
)

type fakeNonLinuxSupervisor struct {
	platform string
	reason   string
	running  map[string]bool
}

func (f *fakeNonLinuxSupervisor) Capability() SandboxCapability {
	return SandboxCapability{
		Platform:         f.platform,
		SandboxAvailable: false,
		Backend:          "none",
		Reason:           f.reason,
	}
}

func (f *fakeNonLinuxSupervisor) Launch(req LaunchRequest) (LaunchReport, error) {
	if req.Mode != ModeUnsandboxed {
		return LaunchReport{Platform: f.platform}, &SandboxUnavailableError{Reason: f.reason}
	}
	if f.running == nil {
		f.running = map[string]bool{}
	}
	f.running[req.InstanceID] = true
	return LaunchReport{
		PID:          4242,
		VerifiedMode: VerifiedNotPlatform,
		Backend:      "none",
		Limits:       "none",
		Platform:     f.platform,
	}, nil
}

func (f *fakeNonLinuxSupervisor) Stop(id string) error {
	delete(f.running, id)
	return nil
}

func (f *fakeNonLinuxSupervisor) Running(id string) bool { return f.running[id] }
func (f *fakeNonLinuxSupervisor) Close()                 { f.running = map[string]bool{} }

func TestInstanceManager_NonLinuxPlatformsFailClosedAndReportNotSandboxed(t *testing.T) {
	for _, tc := range []struct {
		platform string
		reason   string
	}{
		{"windows", "Sandboxed mode is not available on Windows yet"},
		{"darwin", "Sandboxed mode is not available on darwin yet"},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			sup := &fakeNonLinuxSupervisor{platform: tc.platform, reason: tc.reason}
			dir := t.TempDir()
			mgr, err := NewInstanceManager(InstanceManagerConfig{
				SandboxRoot: filepath.Join(dir, "sandboxes"),
				StatePath:   filepath.Join(dir, "dock.json"),
				Supervisor:  sup,
				ResolveCommand: func(adapter string, argv []string) ([]string, error) {
					return []string{"fake-agent"}, nil
				},
			})
			if err != nil {
				t.Fatalf("NewInstanceManager: %v", err)
			}

			cap := mgr.Supervisor().Capability()
			if cap.SandboxAvailable || cap.Platform != tc.platform {
				t.Fatalf("unexpected capability: %+v", cap)
			}

			// Default Spawn (AutoStart=true, Mode=sandboxed) must fail closed.
			var su *SandboxUnavailableError
			if _, err := mgr.Spawn(SpawnRequest{AdapterType: "hermes", DisplayName: "Auto Agent"}); !errors.As(err, &su) {
				t.Fatalf("default Spawn err = %v, want *SandboxUnavailableError", err)
			}

			// Explicit stopped spawn -> Sandboxed start must also fail closed.
			noAuto := false
			inst, err := mgr.Spawn(SpawnRequest{AdapterType: "hermes", DisplayName: "Test Agent", AutoStart: &noAuto})
			if err != nil {
				t.Fatalf("Spawn(AutoStart=false): %v", err)
			}
			_, err = mgr.StartWithMode(inst.InstanceID, ModeSandboxed, "", "admin-1")
			if !errors.As(err, &su) {
				t.Fatalf("StartWithMode(sandboxed) err = %v, want *SandboxUnavailableError", err)
			}
			got, ok := mgr.Get(inst.InstanceID)
			if !ok || got.State == InstanceRunning {
				t.Fatalf("instance should remain stopped after failed sandboxed launch: %+v", got)
			}

			// Unsandboxed start with confirmation succeeds and reports honest not_sandboxed_platform.
			started, err := mgr.StartWithMode(inst.InstanceID, ModeUnsandboxed, UnsandboxedConfirmWord, "admin-1")
			if err != nil {
				t.Fatalf("StartWithMode(unsandboxed): %v", err)
			}
			if started.State != InstanceRunning {
				t.Fatalf("state = %q, want running", started.State)
			}
			if started.VerifiedMode != VerifiedNotPlatform {
				t.Fatalf("verified_mode = %q, want %q", started.VerifiedMode, VerifiedNotPlatform)
			}
		})
	}
}
