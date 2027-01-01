package main

// G7-68 nodecmd coverage tests (written by the lander after the coder's four
// rounds were truncated and tested other packages from this one). They pin
// small refusal and wrapper types in cmd/skein-node. Synthetic data only.

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestG768_RefuseAllFactsRefusesEveryTurn(t *testing.T) {
	var f refuseAllFacts
	if !f.Consumed("key-1") {
		t.Error("Consumed = false, want every key consumed")
	}
	if !f.PostedAfter("conv-1", "entry-1", 1) {
		t.Error("PostedAfter = false, want a later post reported")
	}
	if f.CurrentLease("conv-1") != 0 {
		t.Error("CurrentLease != 0")
	}
	if f.SessionEnded("session-1") {
		t.Error("SessionEnded = true")
	}
	if f.CredentialRevoked("cred-1") {
		t.Error("CredentialRevoked = true")
	}
}

func TestG768_NodeRefusalCarriesStatusCodeAndCause(t *testing.T) {
	err := refuseTurnsOff()
	var r nodeRefusal
	if !errors.As(err, &r) {
		t.Fatalf("refuseTurnsOff() = %T, want nodeRefusal", err)
	}
	if r.TurnStatus() != http.StatusServiceUnavailable || r.TurnCode() != "turns_off" {
		t.Fatalf("status %d code %q", r.TurnStatus(), r.TurnCode())
	}
	if !errors.Is(err, ErrTurnsOff) {
		t.Fatal("refusal does not unwrap to ErrTurnsOff")
	}
	if err.Error() != ErrTurnsOff.Error() {
		t.Fatalf("Error() = %q, want %q", err.Error(), ErrTurnsOff.Error())
	}
}

func TestG768_UnlistedTerminalReportsAllowedType(t *testing.T) {
	if allowedTerminalType() != "xterm" {
		t.Fatalf("allowedTerminalType = %q", allowedTerminalType())
	}
	var w unlistedTerminalWrap
	if w.Type() != "xterm" {
		t.Fatalf("wrapped Type = %q", w.Type())
	}
}

func TestG768_TimeNowMilliIsCurrentMillis(t *testing.T) {
	before := time.Now().UnixMilli()
	got := timeNowMilli()
	after := time.Now().UnixMilli()
	if got < before || got > after {
		t.Fatalf("timeNowMilli = %d, want within [%d, %d]", got, before, after)
	}
}
