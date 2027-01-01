package toolpolicy

// G5-06: the task lifecycle. A task is one agent member's run of calls in one
// conversation and one workspace root. It is a value: Apply takes an event and
// returns the next task, and nothing here holds state, reads a clock, sleeps or
// starts anything (CONTRACT R5). Power is only ever taken away: an event can end
// a task and a call can spend one of its calls, and no event can ever give a
// task back what it lost. Once ended, a task never revives; a new task needs a
// new human message and a new Task built by NewTask.
//
// The end rules (plan 6.4) are:
//
//   - a new human message in the task's conversation;
//   - any other agent member's message in that conversation (any of the N agents);
//   - the requester cancelling;
//   - the stream cancelling;
//   - a turn by the same session in another conversation;
//   - the session ending;
//   - the call count reaching its cap (DefaultCallCap unless the caller set one);
//   - an expiry fact the caller passes in saying it has passed. The task never
//     reads a clock, so only the caller's fact can end it, and that fact can only
//     end it.
//
// Default deny: an unknown event kind, an event about another conversation, an
// event about another session and a call by another agent all leave the task
// exactly as it was. Nothing is approved by a timer, an agent or the server.
//
// This package is not mounted by the node yet: the next slice (G5-07, tool
// dispatch) builds a Task per agent turn and calls Apply on every event it sees.
// No id, reason or event field here ever carries a prompt, a path outside the
// workspace root, a token or any plaintext (CONTRACT 6, 11).

// DefaultCallCap is how many calls one task may make before it ends.
const DefaultCallCap = 20

// EventKind says what happened. The kinds are fixed codes only.
type EventKind string

// The events a task reacts to. Every one of them can only end a task or spend a
// call; none of them can start one.
const (
	// EventHumanMessage is a new message from a person in a conversation.
	EventHumanMessage EventKind = "human_message"
	// EventAgentMessage is a message from an agent member in a conversation.
	EventAgentMessage EventKind = "agent_message"
	// EventRequesterCancel is the requester cancelling the turn.
	EventRequesterCancel EventKind = "requester_cancel"
	// EventStreamCancel is the stream being cancelled.
	EventStreamCancel EventKind = "stream_cancel"
	// EventOtherConversation is a turn by the same session in another conversation.
	EventOtherConversation EventKind = "session_other_conversation"
	// EventSessionEnd is the session ending.
	EventSessionEnd EventKind = "session_end"
	// EventCall is one tool call by the task's own agent in its own conversation.
	EventCall EventKind = "call"
	// EventExpiryPassed is the caller's own expiry fact saying it has passed.
	EventExpiryPassed EventKind = "expiry_passed"
)

// EndReason is the fixed code saying why a task ended. Empty means it has not.
type EndReason string

// The end reasons. No reason carries any text from the event.
const (
	EndNone              EndReason = ""
	EndHumanMessage      EndReason = "human_message"
	EndAgentMessage      EndReason = "agent_message"
	EndRequesterCancel   EndReason = "requester_cancel"
	EndStreamCancel      EndReason = "stream_cancel"
	EndOtherConversation EndReason = "session_other_conversation"
	EndSessionEnd        EndReason = "session_end"
	EndCallCap           EndReason = "call_cap"
	EndExpiryPassed      EndReason = "expiry_passed"
)

// Event is one thing that happened to a task. Conversation, Agent and Session
// are ids only: a conversation id, an agent member id and a session id. The
// caller fills them from facts it already has; the task never looks anything up.
type Event struct {
	Kind         EventKind
	Conversation string
	Agent        string
	Session      string
}

// Task is one agent member's run of calls in one conversation and root. It is a
// value with no pointer, no channel, no timer and no clock, so copying it is
// free and comparing it is meaningful.
type Task struct {
	id           string
	agent        string
	conversation string
	root         string
	session      string
	cap          int
	calls        int
	ended        bool
	reason       EndReason
}

// NewTask builds a live task. maxCalls of zero or less takes DefaultCallCap: a
// caller can only ever lower the cap, never raise it past the default, and never
// remove it.
func NewTask(id, agent, conversation, root, session string, maxCalls int) Task {
	limit := maxCalls
	if limit <= 0 {
		limit = DefaultCallCap
	}
	return Task{
		id:           id,
		agent:        agent,
		conversation: conversation,
		root:         root,
		session:      session,
		cap:          limit,
	}
}

// ID is the task's own id, never a conversation name.
func (t Task) ID() string { return t.id }

// Agent is the one agent member this task belongs to.
func (t Task) Agent() string { return t.agent }

// Conversation is the conversation this task runs in.
func (t Task) Conversation() string { return t.conversation }

// Root is the workspace root every path of this task is kept under.
func (t Task) Root() string { return t.root }

// Session is the session that asked for this task.
func (t Task) Session() string { return t.session }

// Cap is how many calls this task may make.
func (t Task) Cap() int { return t.cap }

// Calls is how many calls this task has spent.
func (t Task) Calls() int { return t.calls }

// Live reports whether the task may still make calls. Once false, always false.
func (t Task) Live() bool { return !t.ended }

// Reason is why the task ended, or EndNone while it is live.
func (t Task) Reason() EndReason { return t.reason }

// endedWith returns a copy of the task marked ended with reason. It never
// un-ends a task and never changes the reason of an ended task: the first end
// wins and power is only taken away.
func (t Task) endedWith(reason EndReason) Task {
	if t.ended {
		return t
	}
	t.ended = true
	t.reason = reason
	return t
}

// Apply returns the task after one event. It is pure: the receiver is not
// changed, no clock is read and no state is kept, so the same task and the same
// event always give the same result. An event that does not concern this task,
// or an unknown kind, returns the task unchanged.
func (t Task) Apply(ev Event) Task {
	if t.ended {
		return t
	}
	switch ev.Kind {
	case EventCall:
		// Only this agent's own call in its own conversation spends a call. A
		// call by anyone else is not this task's business, and an agent message
		// from another member ends the task through EventAgentMessage.
		if ev.Agent != t.agent || ev.Conversation != t.conversation {
			return t
		}
		next := t
		next.calls++
		if next.cap > 0 && next.calls >= next.cap {
			return next.endedWith(EndCallCap)
		}
		return next
	case EventHumanMessage:
		if ev.Conversation == t.conversation {
			return t.endedWith(EndHumanMessage)
		}
	case EventAgentMessage:
		// Any other agent member's message in this conversation ends it. The
		// task's own agent is not "another agent member".
		if ev.Conversation == t.conversation && ev.Agent != "" && ev.Agent != t.agent {
			return t.endedWith(EndAgentMessage)
		}
	case EventRequesterCancel:
		if ev.Conversation == t.conversation {
			return t.endedWith(EndRequesterCancel)
		}
	case EventStreamCancel:
		if ev.Conversation == t.conversation {
			return t.endedWith(EndStreamCancel)
		}
	case EventOtherConversation:
		if ev.Session == t.session && ev.Conversation != t.conversation {
			return t.endedWith(EndOtherConversation)
		}
	case EventSessionEnd:
		if ev.Session == t.session {
			return t.endedWith(EndSessionEnd)
		}
	case EventExpiryPassed:
		// The caller's fact, not a clock: the task never asks the time.
		return t.endedWith(EndExpiryPassed)
	}
	return t
}
