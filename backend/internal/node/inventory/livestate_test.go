package inventory

import (
	"math"
	"testing"
)

func wantState(t *testing.T, obs Observations, want State) {
	t.Helper()
	if got := Classify(obs); got != want {
		t.Fatalf("Classify(%+v) = %q, want %q", obs, got, want)
	}
}

func TestG3LiveState_Idle(t *testing.T) {
	obs := Observations{IdleSeconds: IdleThresholdSeconds, GPUPercent: 0}
	wantState(t, obs, StateIdle)
	if !Available(Classify(obs)) {
		t.Fatal("an idle machine must be available to the router")
	}
}

func TestG3LiveState_PersonActive(t *testing.T) {
	obs := Observations{IdleSeconds: 5, GPUPercent: 10}
	wantState(t, obs, StatePersonActive)
	if Available(Classify(obs)) {
		t.Fatal("person_active must not be available")
	}
}

func TestG3LiveState_Gaming(t *testing.T) {
	obs := Observations{IdleSeconds: 0, GPUPercent: 95, GamePresent: true}
	wantState(t, obs, StateGaming)
	if Available(Classify(obs)) {
		t.Fatal("gaming must not be available")
	}
}

func TestG3LiveState_OnBattery(t *testing.T) {
	obs := Observations{IdleSeconds: 400, GPUPercent: 0, OnBattery: true}
	wantState(t, obs, StateOnBattery)
	if Available(Classify(obs)) {
		t.Fatal("on_battery must not be available")
	}
}

func TestG3LiveState_ThermalLimit(t *testing.T) {
	obs := Observations{IdleSeconds: 400, GPUPercent: 0, ThermalThrottle: true}
	wantState(t, obs, StateThermalLimit)
	if Available(Classify(obs)) {
		t.Fatal("thermal_limit must not be available")
	}
}

func TestG3LiveState_UnknownWhenIdleSecondsUnreadable(t *testing.T) {
	obs := Observations{IdleSeconds: -1, GPUPercent: 0}
	wantState(t, obs, StateUnknown)
	if Available(Classify(obs)) {
		t.Fatal("unknown must not be available")
	}
}

func TestG3LiveState_UnknownWhenGPUPercentUnreadable(t *testing.T) {
	cases := []Observations{
		{IdleSeconds: 400, GPUPercent: -1},
		{IdleSeconds: 400, GPUPercent: 100.5},
		{IdleSeconds: 400, GPUPercent: math.NaN()},
	}
	for _, obs := range cases {
		wantState(t, obs, StateUnknown)
		if Available(Classify(obs)) {
			t.Fatalf("reading %+v must not be available", obs)
		}
	}
}

func TestG3LiveState_UnknownWhenGamePresentWhileIdle(t *testing.T) {
	obs := Observations{IdleSeconds: IdleThresholdSeconds, GPUPercent: 0, GamePresent: true}
	wantState(t, obs, StateUnknown)
	if Available(Classify(obs)) {
		t.Fatal("a contradictory reading must not be available")
	}
}

func TestG3LiveState_UnknownWhenGPUBusyWithoutGameWhileIdle(t *testing.T) {
	obs := Observations{IdleSeconds: IdleThresholdSeconds, GPUPercent: GPUBusyPercent}
	wantState(t, obs, StateUnknown)
	if Available(Classify(obs)) {
		t.Fatal("a contradictory reading must not be available")
	}
}

func TestG3LiveState_PrecedenceGamingOverPersonActive(t *testing.T) {
	obs := Observations{IdleSeconds: 2, GPUPercent: 90, GamePresent: true}
	wantState(t, obs, StateGaming)
}

func TestG3LiveState_PrecedencePersonActiveOverThermalLimit(t *testing.T) {
	obs := Observations{IdleSeconds: 3, GPUPercent: 20, ThermalThrottle: true}
	wantState(t, obs, StatePersonActive)
}

func TestG3LiveState_PrecedenceThermalLimitOverOnBattery(t *testing.T) {
	obs := Observations{IdleSeconds: 400, GPUPercent: 0, OnBattery: true, ThermalThrottle: true}
	wantState(t, obs, StateThermalLimit)
}

func TestG3LiveState_PrecedenceOnBatteryOverIdle(t *testing.T) {
	obs := Observations{IdleSeconds: 4000, GPUPercent: 0, OnBattery: true}
	wantState(t, obs, StateOnBattery)
}

func TestG3LiveState_PrecedenceGamingOverThermalAndBattery(t *testing.T) {
	obs := Observations{IdleSeconds: 0, GPUPercent: 99, GamePresent: true, OnBattery: true, ThermalThrottle: true}
	wantState(t, obs, StateGaming)
}

func TestG3LiveState_AvailableOnlyForIdle(t *testing.T) {
	if !Available(StateIdle) {
		t.Fatal("idle must be available to the router")
	}
}

func TestG3LiveState_AvailableRefusesEveryOtherState(t *testing.T) {
	states := []State{
		StatePersonActive,
		StateGaming,
		StateOnBattery,
		StateThermalLimit,
		StateUnknown,
		State(""),
		State("idle-ish"),
	}
	for _, s := range states {
		if Available(s) {
			t.Fatalf("state %q must not be available", s)
		}
	}
}

func TestG3LiveState_ReadingNeverGrantsWork(t *testing.T) {
	readings := []Observations{
		{IdleSeconds: 5, GPUPercent: 10},
		{IdleSeconds: 0, GPUPercent: 95, GamePresent: true},
		{IdleSeconds: 400, GPUPercent: 0, OnBattery: true},
		{IdleSeconds: 400, GPUPercent: 0, ThermalThrottle: true},
		{IdleSeconds: -1, GPUPercent: 0},
		{IdleSeconds: IdleThresholdSeconds, GPUPercent: 0, GamePresent: true},
	}
	for _, obs := range readings {
		if got := Classify(obs); Available(got) {
			t.Fatalf("reading %+v classified %q and reported available", obs, got)
		}
	}
}
