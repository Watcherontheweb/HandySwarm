package session

import "testing"

func TestG4SessionTier_UnknownSessionIsFalse(t *testing.T) {
	si := NewSignIns(SignInsConfig{Clock: func() int64 { return 1000 }})
	if _, ok := si.SessionTier("no-such-session"); ok {
		t.Fatal("an unknown session must answer false")
	}
}

func TestG4SessionTier_LiveSessionReturnsTier(t *testing.T) {
	si := NewSignIns(SignInsConfig{Clock: func() int64 { return 1000 }})
	si.sessions["s1"] = &sessionRecord{id: "s1", cert: Certificate{DeviceTier: TierShared}}
	tier, ok := si.SessionTier("s1")
	if !ok || tier != TierShared {
		t.Fatalf("live session tier = %q, %v; want %q, true", tier, ok, TierShared)
	}
}

func TestG4SessionTier_EndedSessionIsFalse(t *testing.T) {
	si := NewSignIns(SignInsConfig{Clock: func() int64 { return 1000 }})
	si.sessions["s1"] = &sessionRecord{id: "s1", cert: Certificate{DeviceTier: TierPersonal}, ended: true}
	if _, ok := si.SessionTier("s1"); ok {
		t.Fatal("an ended session must answer false")
	}
}
