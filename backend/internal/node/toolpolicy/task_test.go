package toolpolicy

import "testing"

// liveTask builds the task every case starts from: agent-1 running in conv-1 on
// root workspace/agent-1 for session-1, with the default cap.
func liveTask(tb *testing.T) Task {
	tb.Helper()
	task := NewTask("task-1", "agent-1", "conv-1", "workspace/agent-1", "session-1", 0)
	if !task.Live() {
		tb.Fatal("a new task must be live")
	}
	if task.Cap() != DefaultCallCap {
		tb.Fatalf("a task with no cap of its own takes the default cap %d, got %d", DefaultCallCap, task.Cap())
	}
	if task.Calls() != 0 {
		tb.Fatal("a new task has spent no calls")
	}
	if task.Reason() != EndNone {
		tb.Fatal("a new task has no end reason")
	}
	if task.ID() != "task-1" || task.Agent() != "agent-1" || task.Conversation() != "conv-1" ||
		task.Root() != "workspace/agent-1" || task.Session() != "session-1" {
		tb.Fatal("a new task does not carry the identity it was built with")
	}
	return task
}

// endedTask applies one event and requires the task to have ended with reason.
func endedTask(tb *testing.T, task Task, ev Event, want EndReason) Task {
	tb.Helper()
	got := task.Apply(ev)
	if got.Live() {
		tb.Fatalf("event %q must end the task", ev.Kind)
	}
	if got.Reason() != want {
		tb.Fatalf("event %q ended the task with %q, want %q", ev.Kind, got.Reason(), want)
	}
	return got
}

// unchangedTask applies one event and requires the task to be untouched.
func unchangedTask(tb *testing.T, task Task, ev Event) {
	tb.Helper()
	got := task.Apply(ev)
	if got != task {
		tb.Fatalf("event %q must leave the task unchanged", ev.Kind)
	}
}

// endEvents are the events that end a task on their own, one per end rule of
// plan 6.4.
func endEvents() []Event {
	return []Event{
		{Kind: EventHumanMessage, Conversation: "conv-1"},
		{Kind: EventAgentMessage, Conversation: "conv-1", Agent: "agent-2"},
		{Kind: EventRequesterCancel, Conversation: "conv-1"},
		{Kind: EventStreamCancel, Conversation: "conv-1"},
		{Kind: EventOtherConversation, Conversation: "conv-2", Session: "session-1"},
		{Kind: EventSessionEnd, Session: "session-1"},
		{Kind: EventExpiryPassed},
	}
}

// otherEvents are the events that must never end a task on their own and must
// never change an ended one: a call, an event about another conversation, an
// event about another session, the task's own agent speaking, and an unknown
// kind.
func otherEvents() []Event {
	return []Event{
		{Kind: EventCall, Agent: "agent-1", Conversation: "conv-1"},
		{Kind: EventCall, Agent: "agent-2", Conversation: "conv-1"},
		{Kind: EventCall, Agent: "agent-1", Conversation: "conv-2"},
		{Kind: EventHumanMessage, Conversation: "conv-2"},
		{Kind: EventAgentMessage, Conversation: "conv-1", Agent: "agent-1"},
		{Kind: EventAgentMessage, Conversation: "conv-2", Agent: "agent-2"},
		{Kind: EventRequesterCancel, Conversation: "conv-2"},
		{Kind: EventStreamCancel, Conversation: "conv-2"},
		{Kind: EventOtherConversation, Conversation: "conv-1", Session: "session-1"},
		{Kind: EventOtherConversation, Conversation: "conv-2", Session: "session-2"},
		{Kind: EventSessionEnd, Session: "session-2"},
		{Kind: EventKind("not_a_kind"), Conversation: "conv-1", Agent: "agent-2", Session: "session-1"},
		{},
	}
}

func TestG5Task_NewTaskTakesDefaultCap(t *testing.T) {
	task := liveTask(t)
	if task.Cap() != 20 {
		t.Fatalf("the default call cap is 20, got %d", task.Cap())
	}
}

func TestG5Task_NonPositiveCapTakesDefault(t *testing.T) {
	for _, n := range []int{0, -1, -20} {
		task := NewTask("task-1", "agent-1", "conv-1", "workspace/agent-1", "session-1", n)
		if task.Cap() != DefaultCallCap {
			t.Fatalf("a cap of %d must take the default %d, got %d", n, DefaultCallCap, task.Cap())
		}
	}
}

func TestG5Task_HumanMessageEnds(t *testing.T) {
	task := liveTask(t)
	endedTask(t, task, Event{Kind: EventHumanMessage, Conversation: "conv-1"}, EndHumanMessage)
}

func TestG5Task_HumanMessageInAnotherConversationDoesNotEnd(t *testing.T) {
	task := liveTask(t)
	unchangedTask(t, task, Event{Kind: EventHumanMessage, Conversation: "conv-2"})
}

func TestG5Task_OtherAgentMessageEnds(t *testing.T) {
	task := liveTask(t)
	endedTask(t, task, Event{Kind: EventAgentMessage, Conversation: "conv-1", Agent: "agent-2"}, EndAgentMessage)
}

func TestG5Task_OtherAgentMessageInAnotherConversationDoesNotEnd(t *testing.T) {
	task := liveTask(t)
	unchangedTask(t, task, Event{Kind: EventAgentMessage, Conversation: "conv-2", Agent: "agent-2"})
}

func TestG5Task_OwnAgentMessageDoesNotEnd(t *testing.T) {
	task := liveTask(t)
	unchangedTask(t, task, Event{Kind: EventAgentMessage, Conversation: "conv-1", Agent: "agent-1"})
}

func TestG5Task_AgentMessageWithoutAgentDoesNotEnd(t *testing.T) {
	task := liveTask(t)
	unchangedTask(t, task, Event{Kind: EventAgentMessage, Conversation: "conv-1"})
}

func TestG5Task_RequesterCancelEnds(t *testing.T) {
	task := liveTask(t)
	endedTask(t, task, Event{Kind: EventRequesterCancel, Conversation: "conv-1"}, EndRequesterCancel)
}

func TestG5Task_RequesterCancelInAnotherConversationDoesNotEnd(t *testing.T) {
	task := liveTask(t)
	unchangedTask(t, task, Event{Kind: EventRequesterCancel, Conversation: "conv-2"})
}

func TestG5Task_StreamCancelEnds(t *testing.T) {
	task := liveTask(t)
	endedTask(t, task, Event{Kind: EventStreamCancel, Conversation: "conv-1"}, EndStreamCancel)
}

func TestG5Task_StreamCancelInAnotherConversationDoesNotEnd(t *testing.T) {
	task := liveTask(t)
	unchangedTask(t, task, Event{Kind: EventStreamCancel, Conversation: "conv-2"})
}

func TestG5Task_SessionTurnInAnotherConversationEnds(t *testing.T) {
	task := liveTask(t)
	endedTask(t, task, Event{Kind: EventOtherConversation, Conversation: "conv-2", Session: "session-1"}, EndOtherConversation)
}

func TestG5Task_SessionTurnInSameConversationDoesNotEnd(t *testing.T) {
	task := liveTask(t)
	unchangedTask(t, task, Event{Kind: EventOtherConversation, Conversation: "conv-1", Session: "session-1"})
}

func TestG5Task_SessionTurnByAnotherSessionDoesNotEnd(t *testing.T) {
	task := liveTask(t)
	unchangedTask(t, task, Event{Kind: EventOtherConversation, Conversation: "conv-2", Session: "session-2"})
}

func TestG5Task_SessionEndEnds(t *testing.T) {
	task := liveTask(t)
	endedTask(t, task, Event{Kind: EventSessionEnd, Session: "session-1"}, EndSessionEnd)
}

func TestG5Task_OtherSessionEndDoesNotEnd(t *testing.T) {
	task := liveTask(t)
	unchangedTask(t, task, Event{Kind: EventSessionEnd, Session: "session-2"})
}

func TestG5Task_ExpiryFactEnds(t *testing.T) {
	task := liveTask(t)
	endedTask(t, task, Event{Kind: EventExpiryPassed}, EndExpiryPassed)
}

func TestG5Task_CallSpendsOneCallAndStaysLive(t *testing.T) {
	task := liveTask(t)
	got := task.Apply(Event{Kind: EventCall, Agent: "agent-1", Conversation: "conv-1"})
	if !got.Live() {
		t.Fatal("one call must not end a task with the default cap")
	}
	if got.Calls() != 1 {
		t.Fatalf("one call must spend one call, got %d", got.Calls())
	}
	if got.Reason() != EndNone {
		t.Fatalf("a live task has no end reason, got %q", got.Reason())
	}
}

func TestG5Task_CallByAnotherAgentDoesNotCount(t *testing.T) {
	task := liveTask(t)
	unchangedTask(t, task, Event{Kind: EventCall, Agent: "agent-2", Conversation: "conv-1"})
}

func TestG5Task_CallInAnotherConversationDoesNotCount(t *testing.T) {
	task := liveTask(t)
	unchangedTask(t, task, Event{Kind: EventCall, Agent: "agent-1", Conversation: "conv-2"})
}

func TestG5Task_CallCapEndsAtTheDefault(t *testing.T) {
	task := liveTask(t)
	call := Event{Kind: EventCall, Agent: "agent-1", Conversation: "conv-1"}
	for i := 1; i < DefaultCallCap; i++ {
		task = task.Apply(call)
		if !task.Live() {
			t.Fatalf("the task ended after %d calls, before the cap of %d", i, DefaultCallCap)
		}
	}
	if task.Calls() != DefaultCallCap-1 {
		t.Fatalf("the task spent %d calls, want %d", task.Calls(), DefaultCallCap-1)
	}
	task = task.Apply(call)
	if task.Live() {
		t.Fatal("the task must end when the call count reaches the cap")
	}
	if task.Reason() != EndCallCap {
		t.Fatalf("the call cap ended the task with %q, want %q", task.Reason(), EndCallCap)
	}
	if task.Calls() != DefaultCallCap {
		t.Fatalf("the task spent %d calls, want %d", task.Calls(), DefaultCallCap)
	}
}

func TestG5Task_CallCapOfItsOwnEndsAtThatCount(t *testing.T) {
	task := NewTask("task-1", "agent-1", "conv-1", "workspace/agent-1", "session-1", 3)
	call := Event{Kind: EventCall, Agent: "agent-1", Conversation: "conv-1"}
	for i := 1; i < 3; i++ {
		task = task.Apply(call)
		if !task.Live() {
			t.Fatalf("the task ended after %d calls, before its cap of 3", i)
		}
	}
	task = task.Apply(call)
	if task.Live() || task.Reason() != EndCallCap {
		t.Fatalf("the task must end at its own cap of 3, live=%v reason=%q", task.Live(), task.Reason())
	}
}

func TestG5Task_EndedStaysEndedForEveryEndEvent(t *testing.T) {
	ends := endEvents()
	rest := append(append([]Event(nil), ends...), otherEvents()...)
	for _, first := range ends {
		task := liveTask(t)
		ended := task.Apply(first)
		if ended.Live() {
			t.Fatalf("event %q did not end the task", first.Kind)
		}
		reason := ended.Reason()
		for _, again := range rest {
			got := ended.Apply(again)
			if got.Live() {
				t.Fatalf("event %q revived a task ended by %q", again.Kind, first.Kind)
			}
			if got.Reason() != reason {
				t.Fatalf("event %q changed the end reason from %q to %q", again.Kind, reason, got.Reason())
			}
			if got.Calls() != ended.Calls() {
				t.Fatalf("event %q spent a call on an ended task", again.Kind)
			}
			if got != ended {
				t.Fatalf("event %q changed an ended task", again.Kind)
			}
		}
	}
}

func TestG5Task_EndedTaskNeverRevivesWithACall(t *testing.T) {
	task := liveTask(t)
	task = task.Apply(Event{Kind: EventSessionEnd, Session: "session-1"})
	for i := 0; i < DefaultCallCap+5; i++ {
		task = task.Apply(Event{Kind: EventCall, Agent: "agent-1", Conversation: "conv-1"})
		if task.Live() {
			t.Fatal("an ended task must never become live again")
		}
	}
	if task.Calls() != 0 {
		t.Fatalf("an ended task spent %d calls, want 0", task.Calls())
	}
}

func TestG5Task_NewTaskAfterAnEndIsLiveAgain(t *testing.T) {
	task := liveTask(t)
	task = task.Apply(Event{Kind: EventHumanMessage, Conversation: "conv-1"})
	if task.Live() {
		t.Fatal("the task must be ended before a new one is built")
	}
	fresh := NewTask("task-2", "agent-1", "conv-1", "workspace/agent-1", "session-1", 0)
	if !fresh.Live() {
		t.Fatal("a new task after an end must be live: only a new human message starts one")
	}
	if fresh.Calls() != 0 || fresh.Reason() != EndNone {
		t.Fatal("a new task starts with no calls and no end reason")
	}
}

func TestG5Task_UnknownEventDoesNothing(t *testing.T) {
	task := liveTask(t)
	unchangedTask(t, task, Event{Kind: EventKind("not_a_kind"), Conversation: "conv-1", Agent: "agent-2", Session: "session-1"})
	unchangedTask(t, task, Event{})
}

func TestG5Task_ApplyDoesNotChangeTheReceiver(t *testing.T) {
	task := liveTask(t)
	before := task
	ended := task.Apply(Event{Kind: EventSessionEnd, Session: "session-1"})
	if task != before {
		t.Fatal("Apply changed the task it was called on")
	}
	if ended.Live() {
		t.Fatal("Apply did not return an ended task")
	}
	if ended.Reason() != EndSessionEnd {
		t.Fatalf("Apply ended the task with %q, want %q", ended.Reason(), EndSessionEnd)
	}
	spent := task.Apply(Event{Kind: EventCall, Agent: "agent-1", Conversation: "conv-1"})
	if task != before {
		t.Fatal("Apply changed the task it was called on")
	}
	if task.Calls() != 0 {
		t.Fatal("Apply changed the call count of the task it was called on")
	}
	if spent.Calls() != 1 {
		t.Fatalf("Apply returned a task with %d calls, want 1", spent.Calls())
	}
	if !spent.Live() {
		t.Fatal("one call must leave the task live")
	}
}

func TestG5Task_NothingEndsItWithoutAnEvent(t *testing.T) {
	task := liveTask(t)
	for i := 0; i < 100; i++ {
		if !task.Live() {
			t.Fatal("a task ended with no event: nothing here reads a clock")
		}
		_ = task.Calls()
		_ = task.Reason()
		_ = task.Cap()
	}
}

func TestG5Task_SameEventsGiveTheSameTask(t *testing.T) {
	events := []Event{
		{Kind: EventCall, Agent: "agent-1", Conversation: "conv-1"},
		{Kind: EventCall, Agent: "agent-1", Conversation: "conv-1"},
		{Kind: EventAgentMessage, Conversation: "conv-1", Agent: "agent-2"},
		{Kind: EventCall, Agent: "agent-1", Conversation: "conv-1"},
	}
	run := func() Task {
		task := liveTask(t)
		for _, ev := range events {
			task = task.Apply(ev)
		}
		return task
	}
	first, second := run(), run()
	if first != second {
		t.Fatal("the same events gave two different tasks")
	}
	if first.Live() || first.Reason() != EndAgentMessage || first.Calls() != 2 {
		t.Fatalf("the run ended wrong: live=%v reason=%q calls=%d", first.Live(), first.Reason(), first.Calls())
	}
}

func TestG5Task_TwoAgentsInOneConversationEachHaveTheirOwnTask(t *testing.T) {
	a := NewTask("task-a", "agent-1", "conv-1", "workspace/agent-1", "session-1", 0)
	b := NewTask("task-b", "agent-2", "conv-1", "workspace/agent-1", "session-1", 0)
	// agent-2's message ends agent-1's task and leaves agent-2's task alone.
	a = a.Apply(Event{Kind: EventAgentMessage, Conversation: "conv-1", Agent: "agent-2"})
	if a.Live() || a.Reason() != EndAgentMessage {
		t.Fatalf("agent-2's message must end agent-1's task, live=%v reason=%q", a.Live(), a.Reason())
	}
	if !b.Live() {
		t.Fatal("agent-2's own message must not end agent-2's task")
	}
	// A human message ends both.
	a = a.Apply(Event{Kind: EventHumanMessage, Conversation: "conv-1"})
	b = b.Apply(Event{Kind: EventHumanMessage, Conversation: "conv-1"})
	if a.Live() || b.Live() {
		t.Fatal("a human message in the conversation must end both tasks")
	}
}
