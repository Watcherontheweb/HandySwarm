package toolpolicy

// G5-05: the approval card record of plan 6.3.
//
// NewProposal is pure. It reads no clock, opens no file, starts no process and
// holds no state, so the same Outcome, Request, initiating message and last
// approved call always give the same Proposal (CONTRACT R5). Nothing here
// approves anything: a card is a question put to the human, and only a signed
// action lifts a restriction. No option is ever chosen by a timer, by an agent
// or by the server, and "deny" is always offered and needs no passkey.
//
// Privacy (CONTRACT 6, 11): the card carries the argv the human is being asked
// about and nothing else. Reasons are the fixed codes G5-01 and G5-04 already
// produced; no path, no secret, no message body and no free text is added. The
// summary is a fixed template.
//
// Per-agent history: a diff is only ever built against the last approved call
// of the same agent member for the same tool. A proposal for agent-1 never
// shows agent-2's history, and a person's own turn (empty agent id) never
// shows an agent's history. Default deny: an unknown or missing history gives
// no diff at all.
//
// Reachability: the Gate 5 dispatch slice builds the card from the outcome of
// Decide by calling NewProposal; this slice adds no server, no route and no
// storage of its own.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// The options a card offers, in the order they are shown.
const (
	OptionOnce     = "once"
	OptionTime     = "time"
	OptionAlways   = "always"
	OptionModified = "modified"
	OptionDeny     = "deny"
)

// The kinds of one diff item.
const (
	DiffAdded   = "added"
	DiffRemoved = "removed"
	DiffChanged = "changed"
)

// summaryTemplate is the fixed shape of the card summary. It carries the agent
// member id, the tool name, the risk class and the fixed reason codes only.
const summaryTemplate = "%s wants to run %s (%s risk). Reasons: %s."

// Approved is the last approved call of one agent member for one tool. It is
// the history a card diffs against. Agent is the member id of the agent that
// made the approved call, empty for a call made on a person's own turn; the id
// is part of the record so a history can never be shown to another member.
type Approved struct {
	Agent string
	Tool  string
	Argv  []string
}

// ArgMark is one argument value of the card and whether it is shown red. An
// argument value that does not appear in the initiating human message is red:
// the human did not ask for it, so the card puts it in front of them.
//
// It is called ArgMark, not Mark, because Mark is already the content mark of
// G5-03 in this package; the two are unrelated.
type ArgMark struct {
	Index int
	Arg   string
	Red   bool
}

// DiffItem is one difference between the proposed argv and the last approved
// argv of the same agent member for the same tool. Before is empty for an
// added item and After is empty for a removed one.
type DiffItem struct {
	Index  int
	Kind   string
	Before string
	After  string
}

// Proposal is the card record. ID binds the call to the agent and the root:
// the same tool, agent, root and argv always give the same ID, and any change
// to any of them gives a different one, so an approval can never be carried
// across to another shape, another agent or another workspace.
type Proposal struct {
	ID      string
	Agent   string
	Tool    string
	Argv    []string
	Class   string
	Reasons []string
	Diff    []DiffItem
	Marks   []ArgMark
	Options []string
	Summary string
}

// NewProposal builds the card record for one call.
//
// out is the outcome Decide already reached; its class and fixed reason codes
// are carried through unchanged. req is the call as it arrived. initiating is
// the human message that started the turn: argument values that do not appear
// in it are marked red. last is that agent member's last approved call for
// this tool, or nil when there is none; a history belonging to another agent
// member or to another tool is ignored, so no agent ever sees another agent's
// history.
//
// standingEnabled is the standing-approvals flag G5-14 passes. It is false by
// default: "always" and "modified" are offered only when it is true. It is
// variadic so a caller that does not pass it gets the default-deny set.
func NewProposal(out Outcome, req Request, initiating string, last *Approved, standingEnabled ...bool) Proposal {
	standing := len(standingEnabled) > 0 && standingEnabled[0]
	argv := append([]string(nil), req.Raw...)
	p := Proposal{
		ID:      ProposalID(req.Tool, req.Agent, req.Root, argv),
		Agent:   req.Agent,
		Tool:    req.Tool,
		Argv:    argv,
		Class:   out.Class,
		Reasons: append([]string(nil), out.Reasons...),
		Diff:    diffAgainst(last, req.Agent, req.Tool, argv),
		Marks:   argMarksFor(argv, initiating),
		Options: optionsFor(req.Context, standing),
	}
	p.Summary = summaryFor(p.Class, p.Tool, p.Agent, p.Reasons)
	return p
}

// ProposalID is the hash of the canonical call, the agent and the root. Every
// field is length-prefixed, so no two different inputs can produce the same
// byte string and therefore the same ID.
func ProposalID(tool, agent, root string, argv []string) string {
	h := sha256.New()
	writeHashField(h, tool)
	writeHashField(h, agent)
	writeHashField(h, root)
	for _, a := range argv {
		writeHashField(h, a)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeHashField(h interface{ Write([]byte) (int, error) }, s string) {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(len(s)))
	h.Write(buf[:])
	h.Write([]byte(s))
}

// optionsFor applies the option rules of plan 6.3.
//
// A tainted context, an untrusted workspace or a dirty workspace narrows the
// card to "once" and "deny": nothing that outlives this call may be offered
// while the context is not clean. "always" and "modified" need the
// standing-approvals flag as well. "deny" is always offered and needs no
// passkey.
func optionsFor(ctx Context, standing bool) []string {
	if ctx.ContextTainted || !ctx.WorkspaceTrusted || !ctx.WorkspaceClean {
		return []string{OptionOnce, OptionDeny}
	}
	out := []string{OptionOnce, OptionTime}
	if standing {
		out = append(out, OptionAlways, OptionModified)
	}
	return append(out, OptionDeny)
}

// NeedsPasskey reports whether choosing an option needs a signed passkey
// action. "deny" needs none: refusing is always available without one, and an
// unknown option needs one: default deny.
func NeedsPasskey(option string) bool {
	switch option {
	case OptionDeny:
		return false
	default:
		return true
	}
}

// argMarksFor marks every argument value. An argument that does not appear in
// the initiating human message is red, and so is an empty one: default deny.
func argMarksFor(argv []string, initiating string) []ArgMark {
	out := make([]ArgMark, 0, len(argv))
	for i, a := range argv {
		out = append(out, ArgMark{Index: i, Arg: a, Red: !askedFor(initiating, a)})
	}
	return out
}

func askedFor(initiating, arg string) bool {
	if arg == "" {
		return false
	}
	return strings.Contains(initiating, arg)
}

// diffAgainst diffs the proposed argv against one agent member's last approved
// call for the same tool. A nil history, a history of another agent member and
// a history of another tool all give no diff: a proposal for agent-1 never
// shows agent-2's history.
func diffAgainst(last *Approved, agent, tool string, argv []string) []DiffItem {
	if last == nil || last.Agent != agent || last.Tool != tool {
		return nil
	}
	n := len(last.Argv)
	if len(argv) > n {
		n = len(argv)
	}
	var out []DiffItem
	for i := 0; i < n; i++ {
		switch {
		case i >= len(last.Argv):
			out = append(out, DiffItem{Index: i, Kind: DiffAdded, After: argv[i]})
		case i >= len(argv):
			out = append(out, DiffItem{Index: i, Kind: DiffRemoved, Before: last.Argv[i]})
		case last.Argv[i] != argv[i]:
			out = append(out, DiffItem{Index: i, Kind: DiffChanged, Before: last.Argv[i], After: argv[i]})
		}
	}
	return out
}

// summaryFor builds the fixed summary. It carries no argument text at all: the
// argv is shown in its own field of the card and never leaks into the summary.
func summaryFor(class, tool, agent string, reasons []string) string {
	who := agent
	if who == "" {
		who = "a person's own turn"
	}
	why := "none"
	if len(reasons) > 0 {
		why = strings.Join(reasons, ", ")
	}
	return fmt.Sprintf(summaryTemplate, who, tool, class, why)
}
