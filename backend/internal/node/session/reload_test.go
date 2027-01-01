package session

import "testing"

func TestG2Reload_SharedSessionEnds(t *testing.T) {
	s := NewSignIns(SignInsConfig{})
	bridgePutSession(s, "device-1", "owner-1", "client-1", "browser-1", true)

	ended, err := s.Reload("device-1")
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !ended {
		t.Fatal("a shared-device session must end on reload")
	}
	sess := bridgeGetSession(s, "device-1")
	if sess == nil || !sess.ended {
		t.Fatal("the shared session is still live")
	}
	if sess.endReason != ReasonReload {
		t.Fatalf("end reason = %q, want %q", sess.endReason, ReasonReload)
	}
	if sess.rotationRequired {
		t.Fatal("a reload must not require rotation")
	}
}

func TestG2Reload_PersonalSessionStays(t *testing.T) {
	s := NewSignIns(SignInsConfig{})
	bridgePutSession(s, "device-2", "owner-1", "client-2", "browser-2", false)

	ended, err := s.Reload("device-2")
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if ended {
		t.Fatal("a personal session must not end on reload")
	}
	sess := bridgeGetSession(s, "device-2")
	if sess == nil || sess.ended {
		t.Fatal("the personal session ended")
	}
}

func TestG2Reload_UnknownSession(t *testing.T) {
	s := NewSignIns(SignInsConfig{})
	ended, err := s.Reload("device-9")
	if ended {
		t.Fatal("an unknown session must not report ended")
	}
	if err == nil {
		t.Fatal("an unknown session must be refused")
	}
}
