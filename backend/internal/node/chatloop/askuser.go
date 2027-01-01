package chatloop

// ask_user: a bot asks the person a multiple-choice question and waits for
// the answer. The question is shown as a choice card in the chat. Answering
// is not an approval: it runs nothing and changes nothing, so a password
// sign-in may answer. The wait ends on an answer, a cancel, the question
// timeout, or the end of the turn.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/engines"
)

// ToolAskUser is the question tool offered to chat bots.
const ToolAskUser = "ask_user"

// AskUserTimeout bounds how long a question waits for an answer.
const AskUserTimeout = 5 * time.Minute

const (
	askMinOptions = 2
	askMaxOptions = 6
	askMaxText    = 500
)

// AskUserSchema is the JSON schema of ask_user arguments.
const AskUserSchema = `{"type":"object","properties":{"question":{"type":"string","description":"The question to ask the person."},"options":{"type":"array","items":{"type":"string"},"minItems":2,"maxItems":6,"description":"2 to 6 short answers the person can click."},"allow_custom":{"type":"boolean","description":"Also let the person type their own answer."}},"required":["question","options"]}`

// AskUserArgs is the stored shape of one question (canonical JSON in the call record).
type AskUserArgs struct {
	Question    string   `json:"question"`
	Options     []string `json:"options"`
	AllowCustom bool     `json:"allow_custom,omitempty"`
}

// AskAnswer is what the person picked.
type AskAnswer struct {
	// Option is the 0-based index of the chosen option, or -1 for a typed answer.
	Option int
	Text   string
	By     string
	Cancel bool
}

type askPending struct {
	turnID    string
	requester string
	args      AskUserArgs
	ch        chan AskAnswer
}

// AskBroker holds the questions waiting for an answer.
type AskBroker struct {
	mu      sync.Mutex
	pending map[string]*askPending
	timeout time.Duration
}

// NewAskBroker makes an empty broker.
func NewAskBroker() *AskBroker {
	return &AskBroker{pending: map[string]*askPending{}, timeout: AskUserTimeout}
}

func askKey(turnID, callID string) string { return turnID + "/" + callID }

// ParseAskUser validates ask_user arguments and returns their canonical form.
func ParseAskUser(raw string) (AskUserArgs, string, error) {
	var in struct {
		Question    string   `json:"question"`
		Options     []string `json:"options"`
		AllowCustom bool     `json:"allow_custom"`
	}
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return AskUserArgs{}, "", fmt.Errorf("ask_user arguments must be a JSON object")
	}
	q := strings.TrimSpace(in.Question)
	if q == "" {
		return AskUserArgs{}, "", fmt.Errorf("ask_user needs a question")
	}
	if len(q) > askMaxText {
		q = q[:askMaxText]
	}
	opts := make([]string, 0, len(in.Options))
	for _, o := range in.Options {
		o = strings.TrimSpace(o)
		if o == "" {
			continue
		}
		if len(o) > 200 {
			o = o[:200]
		}
		opts = append(opts, o)
	}
	if len(opts) < askMinOptions || len(opts) > askMaxOptions {
		return AskUserArgs{}, "", fmt.Errorf("ask_user needs 2 to 6 options")
	}
	a := AskUserArgs{Question: q, Options: opts, AllowCustom: in.AllowCustom}
	c, _ := json.Marshal(a)
	return a, string(c), nil
}

func (b *AskBroker) add(turnID, callID, requester string, args AskUserArgs) *askPending {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := &askPending{turnID: turnID, requester: requester, args: args, ch: make(chan AskAnswer, 1)}
	b.pending[askKey(turnID, callID)] = p
	return p
}

// Hold puts a question in the waiting set. Tests of the answer route use it.
func (b *AskBroker) Hold(turnID, callID, requester string, args AskUserArgs) {
	b.add(turnID, callID, requester, args)
}

func (b *AskBroker) remove(turnID, callID string) {
	b.mu.Lock()
	delete(b.pending, askKey(turnID, callID))
	b.mu.Unlock()
}

// Requester returns who may answer a waiting question.
func (b *AskBroker) Requester(turnID, callID string) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.pending[askKey(turnID, callID)]
	if !ok {
		return "", false
	}
	return p.requester, true
}

// Chan returns the answer channel of a waiting question (used by prompt intake,
// which asks its questions through the same broker and answer route).
func (b *AskBroker) Chan(turnID, callID string) (<-chan AskAnswer, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.pending[askKey(turnID, callID)]
	if !ok {
		return nil, false
	}
	return p.ch, true
}

// Answer delivers the person's pick to the waiting turn.
func (b *AskBroker) Answer(turnID, callID string, ans AskAnswer) error {
	b.mu.Lock()
	p, ok := b.pending[askKey(turnID, callID)]
	if ok {
		delete(b.pending, askKey(turnID, callID))
	}
	b.mu.Unlock()
	if !ok {
		return fmt.Errorf("that question is no longer waiting for an answer")
	}
	if !ans.Cancel {
		if ans.Option >= 0 {
			if ans.Option >= len(p.args.Options) {
				b.mu.Lock()
				b.pending[askKey(turnID, callID)] = p
				b.mu.Unlock()
				return fmt.Errorf("that option was not offered")
			}
			ans.Text = p.args.Options[ans.Option]
		} else {
			ans.Text = strings.TrimSpace(ans.Text)
			if !p.args.AllowCustom {
				b.mu.Lock()
				b.pending[askKey(turnID, callID)] = p
				b.mu.Unlock()
				return fmt.Errorf("this question only accepts one of its options")
			}
			if ans.Text == "" {
				b.mu.Lock()
				b.pending[askKey(turnID, callID)] = p
				b.mu.Unlock()
				return fmt.Errorf("type an answer first")
			}
			if len(ans.Text) > askMaxText {
				ans.Text = ans.Text[:askMaxText]
			}
		}
	}
	p.ch <- ans
	return nil
}

// askUser runs one ask_user call: show the card, wait, return the answer to the model.
func (t *turnRun) askUser(ctx context.Context, pc engines.ParsedToolCall, base AuditEntry) string {
	args, canonical, err := ParseAskUser(pc.Arguments)
	if err != nil {
		e := base
		e.Kind, e.Outcome, e.Reason = "tool.blocked", "blocked", "invalid_arguments"
		t.l.audit(e)
		t.record(pc, "blocked", "invalid_arguments")
		return "ERROR: " + err.Error()
	}
	pc.Arguments = canonical
	b := t.l.Ask
	if b == nil {
		t.record(pc, "blocked", "questions_unavailable")
		return "ERROR: questions are not available"
	}
	p := b.add(t.in.TurnID, pc.ID, t.in.RequesterID, args)
	defer b.remove(t.in.TurnID, pc.ID)
	e := base
	e.Kind = "question.asked"
	t.l.audit(e)
	t.record(pc, "waiting", "")

	timeout := b.timeout
	if timeout <= 0 {
		timeout = AskUserTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	finish := func(status, reason, result, outcome string) string {
		e := base
		e.Kind, e.Outcome, e.Reason = "question.closed", outcome, reason
		t.l.audit(e)
		t.recordResult(pc, status, reason, result, 0)
		return result
	}
	select {
	case ans := <-p.ch:
		if ans.Cancel {
			return finish("cancelled", "canceled", "The person dismissed the question without answering.", "canceled")
		}
		e := base
		e.Kind, e.Actor, e.Outcome = "question.answered", ans.By, "answered"
		t.l.audit(e)
		out, _ := json.Marshal(map[string]any{"answered": true, "answer": ans.Text, "option": ans.Option, "typed": ans.Option < 0})
		t.recordResult(pc, "ok", "", string(out), 0)
		return string(out)
	case <-timer.C:
		return finish("expired", "question_timeout", "No answer: the question timed out. Continue with your best judgment or ask again in plain text.", "timeout")
	case <-ctx.Done():
		return finish("interrupted", "canceled", "No answer: the turn was canceled.", "canceled")
	}
}

