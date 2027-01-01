package session

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/node/fold"
)

// bridgeSpy records what the bridge asked a revoker to do.
type bridgeSpy struct {
	sessions []string
	all      []string
	unknown  bool
	failAll  bool
}

func (f *bridgeSpy) ApplyRevocation(principal string, all bool) error {
	f.all = append(f.all, principal)
	if f.failAll {
		return errors.New("revoker: refused")
	}
	return nil
}

func (f *bridgeSpy) RevokeSession(sessionID string) error {
	f.sessions = append(f.sessions, sessionID)
	if f.unknown {
		return ErrSessionUnknown
	}
	return nil
}

// bridgePutSession puts a live session straight into the registry, so the
// revocation tests do not have to run a whole sign-in.
func bridgePutSession(s *SignIns, id, principal, clientNode, browser string, shared bool) {
	tier := TierPersonal
	if shared {
		tier = TierShared
	}
	cert := Certificate{
		Principal:  principal,
		SessionPub: []byte("pub-" + id),
		Node:       "node-a.example",
		ClientNode: clientNode,
		DeviceTier: tier,
		IssuedAtMs: 1000,
		Scope:      []string{ScopeContent},
	}
	sess := &sessionRecord{
		id:                id,
		cert:              cert,
		shared:            shared,
		keyInMemoryOnly:   shared,
		lastActiveMs:      1000,
		lastHeartbeatMs:   1000,
		deviceNodeID:      clientNode,
		browserInstanceID: browser,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[id] = sess
	if k := s.browserKey(clientNode, browser); k != "" {
		s.byBrowser[k] = id
	}
}

// bridgeGetSession reads one session record out of the registry.
func bridgeGetSession(s *SignIns, id string) *sessionRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[id]
}

func TestG2RevokeBridge_RevokeEndsOneSessionOnly(t *testing.T) {
	s := NewSignIns(SignInsConfig{})
	bridgePutSession(s, "device-1", "owner-1", "client-1", "browser-1", true)
	bridgePutSession(s, "device-2", "owner-1", "client-2", "browser-2", false)
	bridgePutSession(s, "device-3", "owner-2", "client-3", "browser-3", true)

	b := NewBridge(s)
	err := b.Apply([]RevokeEvent{{Pos: 1, Kind: fold.KindSessionRevoke, SessionID: "device-1"}})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	first := bridgeGetSession(s, "device-1")
	if first == nil || !first.ended {
		t.Fatal("revoked session is still live")
	}
	if first.endReason != ReasonRevoke {
		t.Fatalf("end reason = %q, want %q", first.endReason, ReasonRevoke)
	}
	if !first.rotationRequired {
		t.Fatal("revoked session does not require rotation")
	}
	s.mu.Lock()
	marked := s.revoked["device-1"]
	s.mu.Unlock()
	if !marked {
		t.Fatal("revoked session is not recorded as revoked")
	}

	if second := bridgeGetSession(s, "device-2"); second == nil || second.ended {
		t.Fatal("a second session of the same principal ended too")
	}
	if third := bridgeGetSession(s, "device-3"); third == nil || third.ended {
		t.Fatal("another principal's session ended")
	}
}

func TestG2RevokeBridge_RevokeAllEndsOnlyThatPrincipal(t *testing.T) {
	s := NewSignIns(SignInsConfig{})
	bridgePutSession(s, "device-1", "owner-1", "client-1", "browser-1", true)
	bridgePutSession(s, "device-2", "owner-1", "client-2", "browser-2", false)
	bridgePutSession(s, "device-3", "owner-2", "client-3", "browser-3", true)

	b := NewBridge(s)
	err := b.Apply([]RevokeEvent{{Pos: 4, Kind: fold.KindSessionRevokeAll, Principal: "owner-1"}})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	for _, id := range []string{"device-1", "device-2"} {
		sess := bridgeGetSession(s, id)
		if sess == nil || !sess.ended {
			t.Fatalf("%s is still live", id)
		}
		if sess.endReason != ReasonRevokeAl {
			t.Fatalf("%s end reason = %q, want %q", id, sess.endReason, ReasonRevokeAl)
		}
	}
	if third := bridgeGetSession(s, "device-3"); third == nil || third.ended {
		t.Fatal("another principal's session ended")
	}
}

func TestG2RevokeBridge_OtherKindsChangeNothing(t *testing.T) {
	spy := &bridgeSpy{}
	b := NewBridge(spy)
	events := []RevokeEvent{
		{Pos: 1, Kind: fold.KindOnboardingOffer, Principal: "owner-1"},
		{Pos: 2, Kind: fold.KindOnboardingRevoke, Principal: "owner-1"},
		{Pos: 3, Kind: fold.KindOnboardingUse, Principal: "owner-1"},
		{Pos: 4, Kind: "session.something_else", SessionID: "device-1"},
	}
	if err := b.Apply(events); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(spy.sessions) != 0 || len(spy.all) != 0 {
		t.Fatalf("other kinds reached the revoker: %v %v", spy.sessions, spy.all)
	}
}

func TestG2RevokeBridge_SamePositionHandledTwiceEndsNothingTwice(t *testing.T) {
	spy := &bridgeSpy{}
	b := NewBridge(spy)
	events := []RevokeEvent{
		{Pos: 7, Kind: fold.KindSessionRevoke, SessionID: "device-1"},
		{Pos: 8, Kind: fold.KindSessionRevokeAll, Principal: "owner-1"},
	}
	if err := b.Apply(events); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := b.Apply(events); err != nil {
		t.Fatalf("apply again: %v", err)
	}
	if len(spy.sessions) != 1 || spy.sessions[0] != "device-1" {
		t.Fatalf("session revocations = %v, want one", spy.sessions)
	}
	if len(spy.all) != 1 || spy.all[0] != "owner-1" {
		t.Fatalf("revoke_all calls = %v, want one", spy.all)
	}
}

func TestG2RevokeBridge_UnknownSessionIsNotAnError(t *testing.T) {
	spy := &bridgeSpy{unknown: true}
	b := NewBridge(spy)
	if err := b.Apply([]RevokeEvent{{Pos: 1, Kind: fold.KindSessionRevoke, SessionID: "device-9"}}); err != nil {
		t.Fatalf("unknown session id must not be an error: %v", err)
	}
	if len(spy.sessions) != 1 {
		t.Fatalf("session revocations = %v, want one attempt", spy.sessions)
	}
}

func TestG2RevokeBridge_RevokerErrorSurfaces(t *testing.T) {
	spy := &bridgeSpy{failAll: true}
	b := NewBridge(spy)
	if err := b.Apply([]RevokeEvent{{Pos: 1, Kind: fold.KindSessionRevokeAll, Principal: "owner-1"}}); err == nil {
		t.Fatal("a refused revocation must be reported")
	}
}

func TestG2RevokeBridge_NoRevokerIsRefused(t *testing.T) {
	b := NewBridge(nil)
	if err := b.Apply([]RevokeEvent{{Pos: 1, Kind: fold.KindSessionRevoke, SessionID: "device-1"}}); err == nil {
		t.Fatal("a bridge without a revoker must refuse")
	}
}

func TestG2RevokeSession_UnknownID(t *testing.T) {
	s := NewSignIns(SignInsConfig{})
	if err := s.RevokeSession("device-9"); !errors.Is(err, ErrSessionUnknown) {
		t.Fatalf("err = %v, want ErrSessionUnknown", err)
	}
}

func TestG2RevokeSession_LeavesOtherSessionsAlone(t *testing.T) {
	s := NewSignIns(SignInsConfig{})
	bridgePutSession(s, "device-1", "owner-1", "client-1", "browser-1", true)
	bridgePutSession(s, "device-2", "owner-1", "client-2", "browser-2", true)
	if err := s.RevokeSession("device-1"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if sess := bridgeGetSession(s, "device-2"); sess == nil || sess.ended {
		t.Fatal("the other session ended too")
	}
}
