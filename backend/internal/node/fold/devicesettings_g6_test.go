package fold

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

// G6-14 tests: each refusal rule has its own negative test, plus the accepted
// guardian and adult-own-device cases, a bad-value refusal, and a test that
// documents the no-client-record reading.

func g6Key(t *testing.T, node string) ed25519.PrivateKey {
	t.Helper()
	seed := sha256.Sum256([]byte("g6-device-settings-" + node))
	return ed25519.NewKeyFromSeed(seed[:])
}

func g6Principal(st *State, id, rank string) {
	st.Principals[id] = &Principal{ID: id, AccountType: AccountHuman, Rank: rank, CreatedIn: st.Genesis}
}

func g6Cred(st *State, id, principal, device string) {
	st.Credentials[id] = &Credential{ID: id, Principal: principal, Status: CredActive, Device: device}
}

func g6Device(st *State, id, principal, tier string) {
	st.Devices[id] = &Device{ID: id, Node: id, Principal: principal, Tier: tier, RegisteredIn: st.Genesis}
}

func g6Entry(kind string, body DeviceSettingBody, signer entry.Signer) entry.Entry {
	raw, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return entry.Entry{Kind: kind, Body: raw, Signer: signer}
}

// g6Sign attaches a node countersignature carrying a client record for node.
func g6Sign(t *testing.T, e *entry.Entry, node, tier, principal string) {
	t.Helper()
	priv := g6Key(t, node)
	RegisterNodeKey(node, priv.Public().(ed25519.PublicKey))
	rec := ClientRecord{ClientNode: node, Tier: tier, Principal: principal}
	if err := SignClientRecord(e, rec, priv); err != nil {
		t.Fatalf("sign client record: %v", err)
	}
}

// g6Base builds a state with an adult owner and a minor, each with a personal
// device and an active credential.
func g6Base(t *testing.T) *State {
	t.Helper()
	st := NewState()
	g6Principal(st, "adult-1", RankAdult)
	g6Principal(st, "minor-1", RankMinor)
	g6Device(st, "dev-adult-1", "adult-1", devTierPersonal)
	g6Device(st, "dev-minor-1", "minor-1", devTierPersonal)
	g6Cred(st, "cred-adult-1", "adult-1", "dev-adult-1")
	g6Cred(st, "cred-minor-1", "minor-1", "dev-minor-1")
	return st
}

func g6AdultSigner() entry.Signer {
	return entry.Signer{Kind: entry.SignerCredential, ID: "cred-adult-1"}
}

func g6MinorSigner() entry.Signer {
	return entry.Signer{Kind: entry.SignerCredential, ID: "cred-minor-1"}
}

func g6WantErr(t *testing.T, err error, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected refusal %v, got nil", want)
	}
	if !strings.Contains(err.Error(), want.Error()) {
		t.Fatalf("expected error containing %q, got %q", want.Error(), err.Error())
	}
}

// A change from an unregistered device (client record names an unknown device)
// is refused.
func TestG6DeviceSettings_UnregisteredUnknownDevice(t *testing.T) {
	st := g6Base(t)
	e := g6Entry(KindDeviceBackgroundSet, DeviceSettingBody{Device: "dev-adult-1", Value: BackgroundModeOn}, g6AdultSigner())
	g6Sign(t, &e, "node-unknown", "", "adult-1")
	_, err := applyDeviceSetting(st, e, "h1", true)
	g6WantErr(t, err, ErrDeviceSettingUnregistered)
}

// A change from an unregistered device (client record names a revoked device)
// is refused.
func TestG6DeviceSettings_UnregisteredRevokedDevice(t *testing.T) {
	st := g6Base(t)
	st.Devices["dev-adult-1"].Status = "revoked"
	e := g6Entry(KindDeviceBackgroundSet, DeviceSettingBody{Device: "dev-adult-1", Value: BackgroundModeOn}, g6AdultSigner())
	g6Sign(t, &e, "dev-adult-1", "", "adult-1")
	_, err := applyDeviceSetting(st, e, "h1", true)
	g6WantErr(t, err, ErrDeviceSettingUnregistered)
}

// A change made from a minor-used device is refused.
func TestG6DeviceSettings_MinorUsedDevice(t *testing.T) {
	st := g6Base(t)
	e := g6Entry(KindDeviceBackgroundSet, DeviceSettingBody{Device: "dev-adult-1", Value: BackgroundModeOn}, g6AdultSigner())
	g6Sign(t, &e, "dev-adult-1", TagMinorUsed, "adult-1")
	_, err := applyDeviceSetting(st, e, "h1", true)
	g6WantErr(t, err, ErrDeviceSettingMinorUsed)
}

// A change signed by a minor is refused.
func TestG6DeviceSettings_MinorSigned(t *testing.T) {
	st := g6Base(t)
	e := g6Entry(KindDeviceBackgroundSet, DeviceSettingBody{Device: "dev-minor-1", Value: BackgroundModeOn}, g6MinorSigner())
	g6Sign(t, &e, "dev-minor-1", "", "minor-1")
	_, err := applyDeviceSetting(st, e, "h1", true)
	g6WantErr(t, err, ErrDeviceSettingMinorSigned)
}

// A bad value is refused.
func TestG6DeviceSettings_BadValue(t *testing.T) {
	st := g6Base(t)
	e := g6Entry(KindDeviceBackgroundSet, DeviceSettingBody{Device: "dev-adult-1", Value: "sideways"}, g6AdultSigner())
	g6Sign(t, &e, "dev-adult-1", "", "adult-1")
	_, err := applyDeviceSetting(st, e, "h1", true)
	g6WantErr(t, err, ErrDeviceSettingBadValue)
}

// An adult's change on their own personal device is accepted.
func TestG6DeviceSettings_AdultOwnAccepted(t *testing.T) {
	st := g6Base(t)
	e := g6Entry(KindDeviceBackgroundSet, DeviceSettingBody{Device: "dev-adult-1", Value: BackgroundModeOff}, g6AdultSigner())
	g6Sign(t, &e, "dev-adult-1", "", "adult-1")
	if _, err := applyDeviceSetting(st, e, "h1", true); err != nil {
		t.Fatalf("expected acceptance, got %v", err)
	}
	if st.DeviceSettings == nil || st.DeviceSettings.BackgroundMode != BackgroundModeOff {
		t.Fatalf("background mode not stored: %+v", st.DeviceSettings)
	}
}

// A guardian's change on the minor's device is accepted.
func TestG6DeviceSettings_GuardianAccepted(t *testing.T) {
	st := g6Base(t)
	st.GuardianLinks["minor-1"] = []string{"adult-1"}
	e := g6Entry(KindDeviceQuitPolicySet, DeviceSettingBody{Device: "dev-minor-1", Value: QuitPolicyApproval}, g6AdultSigner())
	g6Sign(t, &e, "dev-adult-1", "", "adult-1")
	if _, err := applyDeviceSetting(st, e, "h1", false); err != nil {
		t.Fatalf("expected acceptance, got %v", err)
	}
	if st.DeviceSettings == nil || st.DeviceSettings.QuitPolicy != QuitPolicyApproval {
		t.Fatalf("quit policy not stored: %+v", st.DeviceSettings)
	}
}

// An entry with no client record makes no device claim: the device-derived
// refusals do not apply, and an adult's change on their own device is accepted.
// This documents the reading taken for the existing G3-38b fold tests, which
// submit entries without a client record.
func TestG6DeviceSettings_NoRecordAccepted(t *testing.T) {
	st := g6Base(t)
	e := g6Entry(KindDeviceBackgroundSet, DeviceSettingBody{Device: "dev-adult-1", Value: BackgroundModeAllowed}, g6AdultSigner())
	if _, err := applyDeviceSetting(st, e, "h1", true); err != nil {
		t.Fatalf("expected acceptance, got %v", err)
	}
	if st.DeviceSettings == nil || st.DeviceSettings.BackgroundMode != BackgroundModeAllowed {
		t.Fatalf("background mode not stored: %+v", st.DeviceSettings)
	}
}
