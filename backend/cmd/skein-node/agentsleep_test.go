package main

import (
	"context"
	"testing"
)

type fakeSleepClock struct{ ms int64 }

func (c *fakeSleepClock) Now() int64 { return c.ms }

type fakeSleepLifecycle struct {
	started []string
	stopped []string
}

func newSleepTestManager(t *testing.T, clock *fakeSleepClock, lc *fakeSleepLifecycle, handle func(string) (string, error)) *agentSleepManager {
	t.Helper()
	m, err := NewAgentSleepManager(AgentSleepConfig{
		Clock:       clock.Now,
		IdleAfterMs: 1000,
		WakeAheadMs: 100,
		Start: func(_ context.Context, id string) error {
			lc.started = append(lc.started, id)
			return nil
		},
		Stop: func(_ context.Context, id string) error {
			lc.stopped = append(lc.stopped, id)
			return nil
		},
		Handle: func(_ context.Context, req AgentRequest) (string, error) {
			if handle != nil {
				return handle(req.Body)
			}
			return "answer:" + req.Body, nil
		},
	})
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	if err := m.Register("agent-1"); err != nil {
		t.Fatalf("register: %v", err)
	}
	return m
}

func TestG3AgentSleep_IdleAgentUnloads(t *testing.T) {
	clock := &fakeSleepClock{ms: 5000}
	lc := &fakeSleepLifecycle{}
	m := newSleepTestManager(t, clock, lc, nil)
	ctx := context.Background()

	if err := m.Wake(ctx, "agent-1"); err != nil {
		t.Fatalf("wake: %v", err)
	}
	if len(lc.started) != 1 || lc.started[0] != "agent-1" {
		t.Fatalf("started = %v, want [agent-1]", lc.started)
	}

	clock.ms += 1001
	res := m.Sweep(ctx)
	if len(res.Slept) != 1 || res.Slept[0] != "agent-1" {
		t.Fatalf("slept = %v, want [agent-1]", res.Slept)
	}
	if len(lc.stopped) != 1 || lc.stopped[0] != "agent-1" {
		t.Fatalf("stopped = %v, want [agent-1]", lc.stopped)
	}
	st := m.Status()
	if len(st) != 1 || st[0].State != AgentStateSleeping {
		t.Fatalf("status = %+v, want sleeping", st)
	}
}

func TestG3AgentSleep_MessageWakesAndIsAnswered(t *testing.T) {
	clock := &fakeSleepClock{ms: 100}
	lc := &fakeSleepLifecycle{}
	m := newSleepTestManager(t, clock, lc, nil)
	ctx := context.Background()

	answers, err := m.Submit(ctx, AgentRequest{AgentID: "agent-1", Kind: "chat", Body: "hello"})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if len(answers) != 1 || answers[0].Answer != "answer:hello" {
		t.Fatalf("answers = %+v, want answer:hello", answers)
	}
	if len(lc.started) != 1 || lc.started[0] != "agent-1" {
		t.Fatalf("started = %v, want [agent-1]", lc.started)
	}
	st := m.Status()
	if len(st) != 1 || st[0].State != AgentStateAwake {
		t.Fatalf("status = %+v, want awake before reporting", st)
	}
}

func TestG3AgentSleep_ScheduledWakeAhead(t *testing.T) {
	clock := &fakeSleepClock{ms: 900}
	lc := &fakeSleepLifecycle{}
	m := newSleepTestManager(t, clock, lc, nil)
	ctx := context.Background()

	if err := m.ScheduleWake("agent-1", 1000); err != nil {
		t.Fatalf("schedule: %v", err)
	}
	// 100ms ahead is exactly the wake-ahead window: not yet.
	if res := m.Sweep(ctx); len(res.Woke) != 0 {
		t.Fatalf("woke too early: %v", res.Woke)
	}
	clock.ms = 901
	res := m.Sweep(ctx)
	if len(res.Woke) != 1 || res.Woke[0] != "agent-1" {
		t.Fatalf("woke = %v, want [agent-1]", res.Woke)
	}
	if len(lc.started) != 1 || lc.started[0] != "agent-1" {
		t.Fatalf("started = %v, want [agent-1]", lc.started)
	}
}

func TestG3AgentSleep_SleepsAfterReporting(t *testing.T) {
	clock := &fakeSleepClock{ms: 100}
	lc := &fakeSleepLifecycle{}
	m := newSleepTestManager(t, clock, lc, nil)
	ctx := context.Background()

	if _, err := m.Submit(ctx, AgentRequest{AgentID: "agent-1", Body: "hello"}); err != nil {
		t.Fatalf("submit: %v", err)
	}
	answers, err := m.TakeAnswers(ctx, "agent-1")
	if err != nil {
		t.Fatalf("take: %v", err)
	}
	if len(answers) != 1 || answers[0].Answer != "answer:hello" {
		t.Fatalf("answers = %+v", answers)
	}
	if len(lc.stopped) != 1 || lc.stopped[0] != "agent-1" {
		t.Fatalf("stopped = %v, want [agent-1] after reporting", lc.stopped)
	}
	st := m.Status()
	if len(st) != 1 || st[0].State != AgentStateSleeping {
		t.Fatalf("status = %+v, want sleeping after reporting", st)
	}
}

func TestG3AgentSleep_StatusShowsStates(t *testing.T) {
	clock := &fakeSleepClock{ms: 0}
	lc := &fakeSleepLifecycle{}
	m := newSleepTestManager(t, clock, lc, nil)
	ctx := context.Background()

	st := m.Status()
	if len(st) != 1 || st[0].State != AgentStateSleeping {
		t.Fatalf("initial status = %+v, want sleeping", st)
	}
	if _, err := m.Submit(ctx, AgentRequest{AgentID: "agent-1", Body: "hi"}); err != nil {
		t.Fatalf("submit: %v", err)
	}
	st = m.Status()
	if len(st) != 1 || st[0].State != AgentStateAwake {
		t.Fatalf("status = %+v, want awake", st)
	}
	if _, err := m.TakeAnswers(ctx, "agent-1"); err != nil {
		t.Fatalf("take: %v", err)
	}
	st = m.Status()
	if len(st) != 1 || st[0].State != AgentStateSleeping {
		t.Fatalf("status = %+v, want sleeping", st)
	}
}

func TestG3AgentSleep_UnknownAgentRefused(t *testing.T) {
	clock := &fakeSleepClock{ms: 0}
	lc := &fakeSleepLifecycle{}
	m := newSleepTestManager(t, clock, lc, nil)
	ctx := context.Background()

	if _, err := m.Submit(ctx, AgentRequest{AgentID: "agent-9"}); err == nil {
		t.Fatal("submit to unknown agent should fail")
	}
	if err := m.ScheduleWake("agent-9", 10); err == nil {
		t.Fatal("schedule for unknown agent should fail")
	}
	if _, err := m.TakeAnswers(ctx, "agent-9"); err == nil {
		t.Fatal("take answers for unknown agent should fail")
	}
}
