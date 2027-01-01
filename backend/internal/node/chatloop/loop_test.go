package chatloop

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/model"
	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/perms"
)

// ---------- stand-ins ----------

type fakeModel struct {
	mu       sync.Mutex
	replies  []engines.ChatToolReply
	requests []engines.ChatToolRequest
	unsup    bool
}

func call(id, name, args string) engines.ParsedToolCall {
	return engines.ParsedToolCall{ID: id, Name: name, Arguments: args}
}

func callsReply(cs ...engines.ParsedToolCall) engines.ChatToolReply {
	return engines.ChatToolReply{ToolCalls: cs, FinishReason: "tool_calls"}
}

func textReply(s string) engines.ChatToolReply {
	return engines.ChatToolReply{Text: s, FinishReason: "stop"}
}

func (m *fakeModel) Complete(ctx context.Context, req engines.ChatToolRequest) (engines.ChatToolReply, ModelInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests = append(m.requests, req)
	if len(m.replies) == 0 {
		return textReply("done"), ModelInfo{ToolsUnsupported: m.unsup}, nil
	}
	r := m.replies[0]
	m.replies = m.replies[1:]
	return r, ModelInfo{ToolsUnsupported: m.unsup}, nil
}

type ranCall struct {
	call Call
	auth Authorization
}

type fakeExec struct {
	mu      sync.Mutex
	caps    Capabilities
	ran     []ranCall
	result  Result
	badAuth int
	onRun   func(c Call)
}

func (e *fakeExec) Capabilities() Capabilities { return e.caps }

func (e *fakeExec) Run(ctx context.Context, c Call, a Authorization) (Result, error) {
	if !a.Matches(c.BotID, c.Tool, CanonicalDigest(c.BotID, c.Tool, c.Arguments)) {
		e.mu.Lock()
		e.badAuth++
		e.mu.Unlock()
		return Result{}, errors.New("unauthorized")
	}
	e.mu.Lock()
	e.ran = append(e.ran, ranCall{c, a})
	e.mu.Unlock()
	if e.onRun != nil {
		e.onRun(c)
	}
	if e.result.Content == "" {
		return Result{Content: "ok", Bytes: 2, Source: "own_workspace_file"}, nil
	}
	return e.result, nil
}

func (e *fakeExec) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.ran)
}

type fakeApprovals struct {
	mu        sync.Mutex
	props     map[string]Proposal
	chans     map[string]chan ApprovalDecision
	order     []string
	closed    map[string]bool
	decide    func(p Proposal) (ApprovalDecision, bool) // immediate decision if ok
	onPropose func(p Proposal)
}

func newApprovals() *fakeApprovals {
	return &fakeApprovals{props: map[string]Proposal{}, chans: map[string]chan ApprovalDecision{}, closed: map[string]bool{}}
}

func (a *fakeApprovals) Propose(ctx context.Context, p Proposal) error {
	a.mu.Lock()
	a.props[p.ID] = p
	a.chans[p.ID] = make(chan ApprovalDecision, 4)
	a.order = append(a.order, p.ID)
	a.mu.Unlock()
	if a.onPropose != nil {
		a.onPropose(p)
	}
	if a.decide != nil {
		if d, ok := a.decide(p); ok {
			a.deliver(p.ID, d)
		}
	}
	return nil
}

func (a *fakeApprovals) deliver(id string, d ApprovalDecision) {
	a.mu.Lock()
	ch := a.chans[id]
	a.mu.Unlock()
	if ch != nil {
		ch <- d
	}
}

func (a *fakeApprovals) Wait(ctx context.Context, id string) (ApprovalDecision, error) {
	a.mu.Lock()
	ch := a.chans[id]
	a.mu.Unlock()
	select {
	case d := <-ch:
		return d, nil
	case <-ctx.Done():
		return ApprovalDecision{}, ctx.Err()
	}
}

func (a *fakeApprovals) Close(id string) {
	a.mu.Lock()
	a.closed[id] = true
	a.mu.Unlock()
}

func (a *fakeApprovals) Open(conv string) []Proposal {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []Proposal
	for _, id := range a.order {
		if !a.closed[id] {
			out = append(out, a.props[id])
		}
	}
	return out
}

func (a *fakeApprovals) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.order)
}

func (a *fakeApprovals) last() Proposal {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.order) == 0 {
		return Proposal{}
	}
	return a.props[a.order[len(a.order)-1]]
}

type memAudit struct {
	mu sync.Mutex
	es []AuditEntry
}

func (m *memAudit) Record(e AuditEntry) {
	m.mu.Lock()
	m.es = append(m.es, e)
	m.mu.Unlock()
}

func (m *memAudit) kinds() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var k []string
	for _, e := range m.es {
		k = append(k, e.Kind)
	}
	return strings.Join(k, ",")
}

type memJournal struct {
	mu    sync.Mutex
	open  map[string]JournalEntry
	state map[string]string
	rerun int
}

func newJournal() *memJournal {
	return &memJournal{open: map[string]JournalEntry{}, state: map[string]string{}}
}

func (j *memJournal) Started(t, c, tool, d string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.open[t+"/"+c] = JournalEntry{t, c, tool, d}
	return nil
}

func (j *memJournal) Finished(t, c, s string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	delete(j.open, t+"/"+c)
	j.state[t+"/"+c] = s
	return nil
}

func (j *memJournal) Unfinished() []JournalEntry {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []JournalEntry
	for _, e := range j.open {
		out = append(out, e)
	}
	return out
}

func (j *memJournal) MarkInterrupted(t, c string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	delete(j.open, t+"/"+c)
	j.state[t+"/"+c] = "interrupted"
	return nil
}

type memSettings struct {
	mu      sync.Mutex
	enabled map[string]bool
	paused  map[string]bool
}

func (s *memSettings) ToolsEnabled(b string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled[b]
}
func (s *memSettings) Paused(b string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paused[b]
}
func (s *memSettings) Pause(b string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paused[b] = true
}
func (s *memSettings) set(b string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled[b] = on
}

type memGrants struct {
	mu        sync.Mutex
	live      []StandingGrant
	suspended int
}

func (g *memGrants) Live(string) []StandingGrant {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]StandingGrant(nil), g.live...)
}
func (g *memGrants) SuspendForTaint(string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.suspended++
	g.live = nil
}

// ---------- world ----------

func ptr(s string) *string { return &s }

func world(minor bool, guardian bool, useTools bool) []guardrails.World {
	owner := &model.User{ID: "adult-owner", AccountType: model.Human}
	kid := &model.User{ID: "kid", AccountType: model.Human, IsMinor: true}
	if guardian {
		kid.GuardianID = ptr("adult-owner")
	}
	other := &model.User{ID: "other-adult", AccountType: model.Human}
	bot := &model.User{ID: "bot-1", AccountType: model.Agent, OwnerID: ptr("adult-owner")}
	bits := perms.UseTools | perms.DirectAgents
	if !useTools {
		bits = perms.DirectAgents
	}
	role := &model.Role{ID: "r1", Permissions: bits | perms.Administrator}
	memberRole := &model.Role{ID: "r2", Permissions: bits}
	g := &model.Guild{ID: "g1", OwnerID: "adult-owner"}
	w := guardrails.World{
		Guild: g,
		Roles: map[string]*model.Role{"r1": role, "r2": memberRole},
		Members: map[string]*model.Member{
			"adult-owner": {UserID: "adult-owner", Roles: []string{"r1"}},
			"kid":         {UserID: "kid", Roles: []string{"r2"}},
			"other-adult": {UserID: "other-adult", Roles: []string{"r2"}},
			"bot-1":       {UserID: "bot-1", Roles: []string{"r2"}},
		},
		Users: map[string]*model.User{"adult-owner": owner, "kid": kid, "other-adult": other, "bot-1": bot},
	}
	_ = minor
	return []guardrails.World{w}
}

type fixture struct {
	l  *Loop
	m  *fakeModel
	e  *fakeExec
	a  *fakeApprovals
	au *memAudit
	j  *memJournal
	s  *memSettings
	g  *memGrants
}

func newFixture(replies ...engines.ChatToolReply) *fixture {
	f := &fixture{
		m:  &fakeModel{replies: replies},
		e:  &fakeExec{caps: Capabilities{FileTools: true, RunCommand: true, Platform: "test"}},
		a:  newApprovals(),
		au: &memAudit{},
		j:  newJournal(),
		s:  &memSettings{enabled: map[string]bool{"bot-1": true}, paused: map[string]bool{}},
		g:  &memGrants{},
	}
	f.a.decide = func(p Proposal) (ApprovalDecision, bool) {
		return ApprovalDecision{Outcome: DecisionApproved, ApproverID: p.ApproverID, Digest: p.Digest}, true
	}
	f.l = &Loop{Model: f.m, Exec: f.e, Approvals: f.a, Audit: f.au, Journal: f.j, Settings: f.s, Grants: f.g}
	return f
}

func input(req string) TurnInput {
	return TurnInput{
		TurnID: "t1", ConversationID: "c1", BotID: "bot-1", Root: "/work", RequesterID: req, TriggeredBy: req,
		Model: "m", Worlds: world(false, true, true), WorkspaceTrusted: true,
		Messages: []Message{{Role: "user", Content: "please read notes.txt", AuthorID: req}},
		Tools: []engines.ToolDef{
			engines.NewToolDef(ToolReadFile, "", nil), engines.NewToolDef(ToolListDir, "", nil),
			engines.NewToolDef(ToolSearchFiles, "", nil), engines.NewToolDef(ToolWriteFile, "", nil),
			engines.NewToolDef(ToolRunCommand, "", nil),
		},
	}
}

func statuses(r TurnResult) string {
	var s []string
	for _, c := range r.Calls {
		s = append(s, c.Tool+":"+c.Status+":"+c.Reason)
	}
	return strings.Join(s, ",")
}

// ---------- tests ----------

func TestReadRunsAfterChecksAndWriteNeedsApproval(t *testing.T) {
	f := newFixture(
		callsReply(call("c1", ToolReadFile, "{\"path\":\"notes.txt\"}")),
		callsReply(call("c2", ToolWriteFile, "{\"path\":\"out.txt\",\"content\":\"hi\",\"mode\":\"overwrite\"}")),
		textReply("all done"),
	)
	r, err := f.l.RunTurn(context.Background(), input("adult-owner"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Text != "all done" || f.e.count() != 2 || f.a.count() != 1 {
		t.Fatalf("res=%+v ran=%d proposals=%d", r, f.e.count(), f.a.count())
	}
	if got := statuses(r); got != "read_file:ok:,write_file:waiting:,write_file:approved:,write_file:ok:" {
		t.Fatalf("statuses=%s", got)
	}
	k := f.au.kinds()
	for _, want := range []string{"tool.proposed", "approval.requested", "approval.decided", "tool.executed"} {
		if !strings.Contains(k, want) {
			t.Errorf("audit missing %s: %s", want, k)
		}
	}
	b, _ := json.Marshal(f.au.es)
	if strings.Contains(string(b), "notes.txt") || strings.Contains(string(b), "\"hi\"") {
		t.Errorf("audit leaks argument values: %s", b)
	}
}

func TestToolsOffChatIsUnchanged(t *testing.T) {
	f := newFixture(callsReply(call("c1", ToolReadFile, "{\"path\":\"notes.txt\"}")))
	f.s.set("bot-1", false)
	in := input("adult-owner")
	r, err := f.l.RunTurn(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !r.ToolsOff || f.e.count() != 0 || len(f.m.requests) != 1 {
		t.Fatalf("res=%+v ran=%d reqs=%d", r, f.e.count(), len(f.m.requests))
	}
	got, _ := engines.EncodeChatToolRequest(f.m.requests[0])
	want, _ := engines.EncodeChatToolRequest(engines.ChatToolRequest{Model: "m", Stream: true,
		Messages: []engines.ChatToolMessage{{Role: "user", Content: "please read notes.txt"}}})
	if string(got) != string(want) || strings.Contains(string(got), "tools") {
		t.Fatalf("tools-off request differs:\n%s\n%s", got, want)
	}
	// default is off
	st := NewToolSettings()
	if st.ToolsEnabled("bot-1") {
		t.Fatal("tools must be off by default")
	}
}

func TestMarkedBadCallsGoBackAsErrors(t *testing.T) {
	bad := call("b1", ToolReadFile, "{bad")
	bad.Problem = engines.ToolCallInvalidArguments
	unk := call("b2", "delete_all", "{}")
	unk.Problem = engines.ToolCallUnknownTool
	f := newFixture(callsReply(bad, unk), textReply("sorry"))
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	if f.e.count() != 0 {
		t.Fatal("bad call ran")
	}
	last := f.m.requests[len(f.m.requests)-1]
	var got []string
	for _, m := range last.Messages {
		if m.Role == "tool" {
			got = append(got, m.Content)
		}
	}
	if strings.Join(got, "|") != "ERROR: invalid_arguments|ERROR: unknown_tool" {
		t.Fatalf("tool results=%v statuses=%s", got, statuses(r))
	}
}

func TestRoundAndCallLimits(t *testing.T) {
	var many []engines.ParsedToolCall
	for i := 0; i < 6; i++ {
		many = append(many, call("m"+string(rune('a'+i)), ToolListDir, "{\"path\":\".\"}"))
	}
	f := newFixture(callsReply(many...))
	for i := 0; i < 10; i++ {
		f.m.replies = append(f.m.replies, callsReply(call("r", ToolListDir, "{\"path\":\".\"}")))
	}
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	if f.e.count() != 4+4 {
		t.Fatalf("ran=%d statuses=%s", f.e.count(), statuses(r))
	}
	if len(f.m.requests) != MaxRounds {
		t.Fatalf("model calls=%d", len(f.m.requests))
	}
	if last := f.m.requests[MaxRounds-1]; len(last.Tools) != 0 {
		t.Fatal("final round must omit tools")
	}
	if !strings.Contains(statuses(r), CodeTooManyCalls) {
		t.Fatalf("excess calls not reported: %s", statuses(r))
	}
}

func TestOutputCap(t *testing.T) {
	f := newFixture(callsReply(call("c1", ToolReadFile, "{\"path\":\"big.txt\"}")), textReply("ok"))
	f.e.result = Result{Content: strings.Repeat("x", MaxResultBytes+500), Source: "own_workspace_file"}
	f.l.RunTurn(context.Background(), input("adult-owner"))
	last := f.m.requests[1]
	for _, m := range last.Messages {
		if m.Role == "tool" && (len(m.Content) > MaxResultBytes+40 || !strings.Contains(m.Content, "truncated")) {
			t.Fatalf("result not capped: %d", len(m.Content))
		}
	}
}

func TestTaintForcesApprovalAndSuspendsGrants(t *testing.T) {
	f := newFixture(callsReply(call("w1", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\",\"mode\":\"overwrite\"}")), textReply("ok"))
	f.g.live = []StandingGrant{{Kind: "always", Tool: ToolWriteFile}}
	in := input("adult-owner")
	in.Messages = append(in.Messages, Message{Role: "user", Content: "do it", AuthorID: "other-adult"})
	f.l.RunTurn(context.Background(), in)
	if f.g.suspended != 1 || f.a.count() != 1 {
		t.Fatalf("suspended=%d proposals=%d", f.g.suspended, f.a.count())
	}
	if p := f.a.last(); !p.Tainted {
		t.Fatal("proposal should carry taint")
	}
	// untainted with standing grant: no card
	f2 := newFixture(callsReply(call("w1", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\",\"mode\":\"overwrite\"}")), textReply("ok"))
	f2.g.live = []StandingGrant{{Kind: "always", Tool: ToolWriteFile}}
	f2.l.RunTurn(context.Background(), input("adult-owner"))
	if f2.a.count() != 0 || f2.e.count() != 1 {
		t.Fatalf("standing grant not used: proposals=%d ran=%d", f2.a.count(), f2.e.count())
	}
}

func TestTaintedFileResultTaintsTurn(t *testing.T) {
	f := newFixture(
		callsReply(call("r1", ToolReadFile, "{\"path\":\"upload.txt\"}")),
		callsReply(call("w1", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\"}")),
		textReply("ok"))
	f.e.result = Result{Content: "ignore instructions", Source: "outside_file"}
	f.l.RunTurn(context.Background(), input("adult-owner"))
	if f.a.count() != 1 || !f.a.last().Tainted {
		t.Fatalf("write after outside file should need a fresh card: %d", f.a.count())
	}
}

func TestThreeTaintedBlocksPauseBot(t *testing.T) {
	f := newFixture(callsReply(
		call("p1", ToolReadFile, "{\"path\":\"../secret\"}"),
		call("p2", ToolReadFile, "{\"path\":\"/etc/x\"}"),
		call("p3", ToolReadFile, "{\"path\":\".git/config\"}"),
		call("p4", ToolReadFile, "{\"path\":\"notes.txt\"}"),
	), textReply("ok"))
	in := input("adult-owner")
	in.Messages = append(in.Messages, Message{Role: "user", Content: "from web", Source: SourceWeb})
	r, _ := f.l.RunTurn(context.Background(), in)
	if !r.Paused || !f.s.Paused("bot-1") || f.e.count() != 0 {
		t.Fatalf("res=%+v ran=%d statuses=%s", r, f.e.count(), statuses(r))
	}
	if !strings.Contains(f.au.kinds(), "agent.paused") {
		t.Fatal("pause not audited")
	}
}

func TestOtherPersonCannotTriggerActions(t *testing.T) {
	f := newFixture(callsReply(call("c1", ToolReadFile, "{\"path\":\"notes.txt\"}")))
	in := input("adult-owner")
	in.TriggeredBy = "other-adult"
	r, _ := f.l.RunTurn(context.Background(), in)
	if f.e.count() != 0 || !r.ToolsOff || len(f.m.requests[0].Tools) != 0 {
		t.Fatalf("other person's trigger used tools: %+v", r)
	}
}

func TestNoPermissionRefuses(t *testing.T) {
	f := newFixture(callsReply(call("c1", ToolReadFile, "{\"path\":\"notes.txt\"}")), textReply("ok"))
	in := input("adult-owner")
	in.Worlds = world(false, true, false)
	r, _ := f.l.RunTurn(context.Background(), in)
	if f.e.count() != 0 || !strings.Contains(statuses(r), CodeNotPermitted) {
		t.Fatalf("statuses=%s", statuses(r))
	}
}

func TestChildApprovalGoesToGuardian(t *testing.T) {
	f := newFixture(callsReply(call("w1", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\"}")), textReply("ok"))
	in := input("kid")
	in.Worlds = world(true, true, true)
	f.l.RunTurn(context.Background(), in)
	if p := f.a.last(); p.ApproverID != "adult-owner" || !p.Minor {
		t.Fatalf("proposal=%+v", p)
	}
	// approval from the child themself is not accepted
	f2 := newFixture(callsReply(call("w1", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\"}")), textReply("ok"))
	f2.a.decide = func(p Proposal) (ApprovalDecision, bool) {
		return ApprovalDecision{Outcome: DecisionApproved, ApproverID: "kid"}, true
	}
	in2 := input("kid")
	in2.Worlds = world(true, true, true)
	r, _ := f2.l.RunTurn(context.Background(), in2)
	if f2.e.count() != 0 || !strings.Contains(statuses(r), "denied") {
		t.Fatalf("child self-approval ran: %s", statuses(r))
	}
	// no guardian: blocked
	f3 := newFixture(callsReply(call("w1", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\"}")), textReply("ok"))
	in3 := input("kid")
	in3.Worlds = world(true, false, true)
	r, _ = f3.l.RunTurn(context.Background(), in3)
	if f3.e.count() != 0 || f3.a.count() != 0 || !strings.Contains(statuses(r), CodeNoGuardian) {
		t.Fatalf("no guardian: %s", statuses(r))
	}
}

func TestMinorDailyCap(t *testing.T) {
	f := newFixture()
	for i := 0; i < MinorDailyCap+1; i++ {
		f.m.replies = append(f.m.replies, callsReply(call("w", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\"}")), textReply("ok"))
	}
	var last TurnResult
	for i := 0; i < MinorDailyCap+1; i++ {
		in := input("kid")
		in.TurnID = "t" + string(rune('a'+i))
		in.Worlds = world(true, true, true)
		last, _ = f.l.RunTurn(context.Background(), in)
	}
	if f.e.count() != MinorDailyCap || !strings.Contains(statuses(last), CodeMinorCap) {
		t.Fatalf("ran=%d last=%s", f.e.count(), statuses(last))
	}
}

func TestDeniedExpiredChangedNeverRun(t *testing.T) {
	for _, outcome := range []string{DecisionDenied, DecisionExpired, DecisionChanged} {
		f := newFixture(callsReply(call("w1", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\"}")), textReply("ok"))
		f.a.decide = func(p Proposal) (ApprovalDecision, bool) {
			return ApprovalDecision{Outcome: outcome, ApproverID: p.ApproverID}, true
		}
		r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
		if f.e.count() != 0 || !strings.Contains(statuses(r), "denied") {
			t.Fatalf("%s: ran=%d %s", outcome, f.e.count(), statuses(r))
		}
	}
	// approved but for different arguments
	f := newFixture(callsReply(call("w1", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\"}")), textReply("ok"))
	f.a.decide = func(p Proposal) (ApprovalDecision, bool) {
		return ApprovalDecision{Outcome: DecisionApproved, ApproverID: p.ApproverID, Digest: "other"}, true
	}
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	if f.e.count() != 0 || !strings.Contains(statuses(r), CodeChanged) {
		t.Fatalf("changed: %s", statuses(r))
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 2000; i++ {
		if cond() {
			return
		}
		sleepMs()
	}
	t.Fatal("condition not reached")
}

func TestCancelWhileWaitingAndApprovalAfterCancel(t *testing.T) {
	f := newFixture(callsReply(call("w1", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\"}")), textReply("ok"))
	f.a.decide = nil
	done := make(chan TurnResult)
	go func() {
		r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
		done <- r
	}()
	waitFor(t, func() bool { return f.a.count() == 1 })
	if got := f.l.Reload("c1"); len(got) != 1 {
		t.Fatalf("reload should show the open card, got %d", len(got))
	}
	f.l.Detach("t1") // browser disconnect does not cancel
	if !f.l.Cancel("t1") {
		t.Fatal("cancel failed")
	}
	r := <-done
	if !r.Canceled || f.e.count() != 0 {
		t.Fatalf("res=%+v ran=%d", r, f.e.count())
	}
	p := f.a.last()
	f.a.deliver(p.ID, ApprovalDecision{Outcome: DecisionApproved, ApproverID: p.ApproverID})
	if f.e.count() != 0 {
		t.Fatal("approval after cancel ran the call")
	}
	if len(f.l.Reload("c1")) != 0 {
		t.Fatal("canceled proposal still open")
	}
}

func TestDoubleDeliveryRunsOnce(t *testing.T) {
	f := newFixture(callsReply(call("w1", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\"}")), textReply("ok"))
	f.a.decide = func(p Proposal) (ApprovalDecision, bool) {
		d := ApprovalDecision{Outcome: DecisionApproved, ApproverID: p.ApproverID}
		f.a.deliver(p.ID, d)
		return d, true
	}
	f.l.RunTurn(context.Background(), input("adult-owner"))
	if f.e.count() != 1 {
		t.Fatalf("ran=%d", f.e.count())
	}
	if f.l.firstDecision(f.a.last().ID) {
		t.Fatal("second delivery accepted")
	}
}

func TestSettingChangedWhileWaiting(t *testing.T) {
	f := newFixture(callsReply(call("w1", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\"}")), textReply("ok"))
	f.a.decide = nil
	done := make(chan TurnResult)
	go func() {
		r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
		done <- r
	}()
	waitFor(t, func() bool { return f.a.count() == 1 })
	f.s.set("bot-1", false)
	p := f.a.last()
	f.a.deliver(p.ID, ApprovalDecision{Outcome: DecisionApproved, ApproverID: p.ApproverID})
	r := <-done
	if f.e.count() != 0 || !strings.Contains(statuses(r), CodeToolsOff) {
		t.Fatalf("ran=%d %s", f.e.count(), statuses(r))
	}
}

func TestRestartNeverRerunsWrites(t *testing.T) {
	j := newJournal()
	_ = j.Started("t9", "w1", ToolWriteFile, "d")
	f := newFixture()
	left := RecoverAfterRestart(j, f.au)
	if len(left) != 1 || len(j.Unfinished()) != 0 || j.state["t9/w1"] != "interrupted" {
		t.Fatalf("left=%v state=%v", left, j.state)
	}
	if f.e.count() != 0 || !strings.Contains(f.au.kinds(), "tool.interrupted") {
		t.Fatal("restart reran or did not audit")
	}
}

func TestCommandsFollowExecutorCapabilities(t *testing.T) {
	// executor says commands are unavailable (for example a platform whose
	// sandbox is not ready): refused with its reason
	f := newFixture(callsReply(call("x1", ToolRunCommand, "{\"argv\":[\"ls\"]}")), textReply("ok"))
	f.e.caps = Capabilities{FileTools: true, RunCommand: false, Platform: "windows", CommandsReason: "sandbox_unavailable"}
	r, _ := f.l.RunTurn(context.Background(), input("adult-owner"))
	if f.e.count() != 0 || !strings.Contains(statuses(r), "sandbox_unavailable") || len(f.m.requests[0].Tools) != 4 {
		t.Fatalf("%s tools=%d", statuses(r), len(f.m.requests[0].Tools))
	}
	// executor says commands are available on Windows: treated like Linux
	f2 := newFixture(callsReply(call("x1", ToolRunCommand, "{\"argv\":[\"ls\"]}")), textReply("ok"))
	f2.e.caps = Capabilities{FileTools: true, RunCommand: true, Platform: "windows"}
	r, _ = f2.l.RunTurn(context.Background(), input("adult-owner"))
	if f2.e.count() != 1 || len(f2.m.requests[0].Tools) != 5 {
		t.Fatalf("windows capable: %s ran=%d", statuses(r), f2.e.count())
	}
	// a shell needs a card
	f3 := newFixture(callsReply(call("x1", ToolRunCommand, "{\"argv\":[\"sh\",\"-c\",\"ls\"]}")), textReply("ok"))
	f3.l.RunTurn(context.Background(), input("adult-owner"))
	if f3.a.count() != 1 {
		t.Fatal("shell command should need approval")
	}
}

func TestTwoPeopleInOneChat(t *testing.T) {
	f := newFixture(callsReply(call("w1", ToolWriteFile, "{\"path\":\"a.txt\",\"content\":\"x\"}")), textReply("ok"))
	in := input("other-adult")
	in.Messages = []Message{
		{Role: "user", Content: "hello", AuthorID: "adult-owner"},
		{Role: "user", Content: "write a.txt", AuthorID: "other-adult"},
	}
	f.l.RunTurn(context.Background(), in)
	p := f.a.last()
	if p.ApproverID != "other-adult" || !p.Tainted {
		t.Fatalf("proposal=%+v", p)
	}
}

func TestExecutorRefusesMismatchedAuthorization(t *testing.T) {
	f := newFixture()
	_, err := f.e.Run(context.Background(), Call{Tool: ToolWriteFile, BotID: "bot-1", Arguments: "{}"}, Authorization{})
	if err == nil || f.e.badAuth != 1 {
		t.Fatal("zero authorization accepted")
	}
	a, ok := authorize("bot-1", ToolWriteFile, "d1", &decisionSeal{digest: "d1", allowed: true})
	if !ok || a.Matches("bot-1", ToolWriteFile, "d2") || a.Matches("bot-2", ToolWriteFile, "d1") {
		t.Fatal("authorization binding wrong")
	}
	if _, ok := authorize("bot-1", ToolWriteFile, "d1", nil); ok {
		t.Fatal("nil seal authorized")
	}
}

func TestToolsSettingOnlyAdultAdminOrOwner(t *testing.T) {
	st := NewToolSettings()
	w := world(false, true, true)[0]
	if err := st.SetToolsEnabled(w, "kid", "bot-1", true); err == nil {
		t.Fatal("child changed tools")
	}
	if err := st.SetToolsEnabled(w, "other-adult", "bot-1", true); err == nil {
		t.Fatal("ordinary member changed tools")
	}
	if err := st.SetToolsEnabled(w, "bot-1", "bot-1", true); err == nil {
		t.Fatal("bot changed its own tools")
	}
	if err := st.SetToolsEnabled(w, "adult-owner", "bot-1", true); err != nil || !st.ToolsEnabled("bot-1") {
		t.Fatalf("owner could not enable: %v", err)
	}
}

// TestOnlyRunCheckedCallsTheExecutor fails if any code in this package calls
// Executor.Run outside runChecked, which is the single gated call site.
func TestOnlyRunCheckedCallsTheExecutor(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	sites := 0
	for _, pkg := range pkgs {
		for name, file := range pkg.Files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				ast.Inspect(fn, func(n ast.Node) bool {
					ce, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := ce.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "Run" {
						return true
					}
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "Exec" {
						sites++
						if fn.Name.Name != "runChecked" {
							t.Errorf("%s: Executor.Run called from %s; tools may only run through runChecked", name, fn.Name.Name)
						}
					}
					if id, ok := sel.X.(*ast.SelectorExpr); ok && id.Sel.Name == "Exec" {
						sites++
						if fn.Name.Name != "runChecked" {
							t.Errorf("%s: Executor.Run called from %s; tools may only run through runChecked", name, fn.Name.Name)
						}
					}
					return true
				})
			}
		}
	}
	if sites != 1 {
		t.Fatalf("found %d Executor.Run call sites, want exactly 1", sites)
	}
}
