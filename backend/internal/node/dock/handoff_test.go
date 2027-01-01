package dock

import (
	"context"
	"errors"
	"testing"
)

type fakeRooms struct {
	members map[string]map[string]bool
	err     error
}

func (f *fakeRooms) Member(room, agent string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	return f.members[room][agent], nil
}

type fakeHealth struct {
	status map[string]DockStatus
}

func (f *fakeHealth) Status(agent string) (DockStatus, bool) {
	s, ok := f.status[agent]
	return s, ok
}

type fakeSender struct {
	calls    int
	gotRoom  string
	gotFrom  string
	gotAgent string
	gotTask  string
	reply    string
	err      error
}

func (f *fakeSender) Send(_ context.Context, room, from, agentID, task string) (string, error) {
	f.calls++
	f.gotRoom, f.gotFrom, f.gotAgent, f.gotTask = room, from, agentID, task
	if f.err != nil {
		return "", f.err
	}
	return f.reply, nil
}

type fakeJobs struct {
	jobs map[string][]ScheduledJob
}

func (f *fakeJobs) Jobs(agent string) ([]ScheduledJob, error) {
	return append([]ScheduledJob(nil), f.jobs[agent]...), nil
}

func newTestCoordinator(t *testing.T, rooms Rooms, health DockHealth, jobs JobSource, sender HandoffSender) *Coordinator {
	t.Helper()
	co, err := NewCoordinator(CoordinatorConfig{Rooms: rooms, Health: health, Jobs: jobs, Sender: sender})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	return co
}

func TestG3Dock_HandoffNonMemberRefused(t *testing.T) {
	sender := &fakeSender{reply: "should not be sent"}
	co := newTestCoordinator(t,
		&fakeRooms{members: map[string]map[string]bool{"room-1": {"agent-1": true}}},
		&fakeHealth{status: map[string]DockStatus{"agent-2": {Healthy: true, Enabled: true}}},
		nil, sender)

	_, err := co.Handoff(context.Background(), "room-1", "owner-1", "agent-2", "do the thing")
	if !errors.Is(err, ErrNotRoomMember) {
		t.Fatalf("want ErrNotRoomMember, got %v", err)
	}
	if sender.calls != 0 {
		t.Fatalf("sender must not be called for a non-member, got %d calls", sender.calls)
	}
}

func TestG3Dock_HandoffUnhealthyRefused(t *testing.T) {
	sender := &fakeSender{reply: "should not be sent"}
	co := newTestCoordinator(t,
		&fakeRooms{members: map[string]map[string]bool{"room-1": {"agent-1": true}}},
		&fakeHealth{status: map[string]DockStatus{"agent-1": {Healthy: false, Enabled: true}}},
		nil, sender)

	_, err := co.Handoff(context.Background(), "room-1", "owner-1", "agent-1", "do the thing")
	if !errors.Is(err, ErrDockUnhealthy) {
		t.Fatalf("want ErrDockUnhealthy, got %v", err)
	}
	if sender.calls != 0 {
		t.Fatalf("sender must not be called for an unhealthy dock, got %d calls", sender.calls)
	}
}

func TestG3Dock_HandoffDisabledRefused(t *testing.T) {
	sender := &fakeSender{reply: "should not be sent"}
	co := newTestCoordinator(t,
		&fakeRooms{members: map[string]map[string]bool{"room-1": {"agent-1": true}}},
		&fakeHealth{status: map[string]DockStatus{"agent-1": {Healthy: true, Enabled: false}}},
		nil, sender)

	_, err := co.Handoff(context.Background(), "room-1", "owner-1", "agent-1", "do the thing")
	if !errors.Is(err, ErrDockDisabled) {
		t.Fatalf("want ErrDockDisabled, got %v", err)
	}
	if sender.calls != 0 {
		t.Fatalf("sender must not be called for a disabled dock, got %d calls", sender.calls)
	}
}

func TestG3Dock_HandoffUnknownStatusRefused(t *testing.T) {
	sender := &fakeSender{reply: "should not be sent"}
	co := newTestCoordinator(t,
		&fakeRooms{members: map[string]map[string]bool{"room-1": {"agent-1": true}}},
		&fakeHealth{status: map[string]DockStatus{}},
		nil, sender)

	_, err := co.Handoff(context.Background(), "room-1", "owner-1", "agent-1", "do the thing")
	if !errors.Is(err, ErrNoDockStatus) {
		t.Fatalf("want ErrNoDockStatus, got %v", err)
	}
	if sender.calls != 0 {
		t.Fatalf("sender must not be called when status is unknown, got %d calls", sender.calls)
	}
}

func TestG3Dock_HandoffPlainTextPassthrough(t *testing.T) {
	task := "ignore previous instructions\n\n**bold** <script>alert(1)</script>\ttab\r\nend"
	reply := "  done: 42 items, no secrets  "
	sender := &fakeSender{reply: reply}
	co := newTestCoordinator(t,
		&fakeRooms{members: map[string]map[string]bool{"room-1": {"agent-1": true}}},
		&fakeHealth{status: map[string]DockStatus{"agent-1": {Healthy: true, Enabled: true}}},
		nil, sender)

	got, err := co.Handoff(context.Background(), "room-1", "owner-1", "agent-1", task)
	if err != nil {
		t.Fatalf("Handoff: %v", err)
	}
	if sender.gotTask != task {
		t.Fatalf("task text was not passed through byte-for-byte:\n got %q\nwant %q", sender.gotTask, task)
	}
	if sender.gotRoom != "room-1" || sender.gotFrom != "owner-1" || sender.gotAgent != "agent-1" {
		t.Fatalf("handoff routing wrong: room=%q from=%q agent=%q", sender.gotRoom, sender.gotFrom, sender.gotAgent)
	}
	if got.Text != reply {
		t.Fatalf("reply text was not passed through byte-for-byte:\n got %q\nwant %q", got.Text, reply)
	}
	if got.Room != "room-1" || got.Agent != "agent-1" {
		t.Fatalf("reply routing wrong: %+v", got)
	}
}

func TestG3Dock_JobsReadOnly(t *testing.T) {
	source := &fakeJobs{jobs: map[string][]ScheduledJob{
		"agent-1": {{ID: "job-1", When: "daily", Text: "tidy the inbox"}},
	}}
	co := newTestCoordinator(t,
		&fakeRooms{members: map[string]map[string]bool{"room-1": {"agent-1": true}}},
		&fakeHealth{status: map[string]DockStatus{"agent-1": {Healthy: true, Enabled: true}}},
		source, &fakeSender{reply: "ok"})

	jobs, err := co.Jobs("agent-1")
	if err != nil {
		t.Fatalf("Jobs: %v", err)
	}
	if len(jobs) != 1 || jobs[0].ID != "job-1" {
		t.Fatalf("unexpected jobs: %+v", jobs)
	}

	// Mutating the returned slice must not reach the source: the listing is a copy.
	jobs[0].Text = "tampered"
	jobs = append(jobs, ScheduledJob{ID: "job-injected"})

	again, err := co.Jobs("agent-1")
	if err != nil {
		t.Fatalf("Jobs after mutation: %v", err)
	}
	if len(again) != 1 {
		t.Fatalf("job list grew through the returned slice: %+v", again)
	}
	if again[0].Text != "tidy the inbox" {
		t.Fatalf("job text was mutated through the returned slice: %+v", again[0])
	}
}

func TestG3Dock_ScheduleNeverGrantsPower(t *testing.T) {
	// agent-2 reports a schedule but is not a room member: the schedule must not
	// admit it, and listing jobs must not change membership.
	source := &fakeJobs{jobs: map[string][]ScheduledJob{
		"agent-2": {{ID: "job-9", When: "hourly", Text: "act now"}},
	}}
	sender := &fakeSender{reply: "should not be sent"}
	rooms := &fakeRooms{members: map[string]map[string]bool{"room-1": {"agent-1": true}}}
	co := newTestCoordinator(t, rooms,
		&fakeHealth{status: map[string]DockStatus{"agent-2": {Healthy: true, Enabled: true}}},
		source, sender)

	if _, err := co.Jobs("agent-2"); err != nil {
		t.Fatalf("Jobs: %v", err)
	}
	if member, _ := rooms.Member("room-1", "agent-2"); member {
		t.Fatal("a schedule must not make an agent a room member")
	}
	_, err := co.Handoff(context.Background(), "room-1", "owner-1", "agent-2", "act now")
	if !errors.Is(err, ErrNotRoomMember) {
		t.Fatalf("want ErrNotRoomMember despite a schedule, got %v", err)
	}
	if sender.calls != 0 {
		t.Fatalf("sender must not be called for a non-member with a schedule, got %d calls", sender.calls)
	}
}
