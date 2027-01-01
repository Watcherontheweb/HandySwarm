package chatloop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/winsandbox"
)

type turnRun struct {
	l         *Loop
	in        TurnInput
	tainted   bool
	taintSet  bool
	blocks    int
	budget    int
	proposals map[string]string
	res       TurnResult
	msgs      []engines.ChatToolMessage
}

// RunTurn runs one bot turn. With tools off for the bot it makes one plain
// model call with no tools, exactly as chat does today.
func (l *Loop) RunTurn(ctx context.Context, in TurnInput) (TurnResult, error) {
	ctx, cancel := context.WithTimeout(ctx, TurnActiveLimit)
	defer cancel()
	l.mu.Lock()
	if l.turns == nil {
		l.turns = map[string]*turnState{}
	}
	l.turns[in.TurnID] = &turnState{cancel: cancel}
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.turns, in.TurnID)
		l.mu.Unlock()
	}()

	t := &turnRun{l: l, in: in, budget: MaxTurnResultBytes}
	for _, m := range in.Messages {
		role := m.Role
		if role == "" {
			role = "user"
		}
		t.msgs = append(t.msgs, engines.ChatToolMessage{Role: role, Content: m.Content})
	}

	enabled := l.Settings != nil && l.Settings.ToolsEnabled(in.BotID) && len(in.Tools) > 0
	if in.TriggeredBy != "" && in.TriggeredBy != in.RequesterID {
		enabled = false
	}
	if !enabled {
		t.res.ToolsOff = true
		return t.plain(ctx)
	}
	t.tainted = taintOf(in)
	if t.tainted {
		t.noteTaint()
	}
	return t.loop(ctx)
}

func (t *turnRun) plain(ctx context.Context) (TurnResult, error) {
	req := engines.ChatToolRequest{Model: t.in.Model, Messages: t.msgs, Stream: true}
	reply, info, err := t.l.model().Complete(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			t.res.Canceled = true
		}
		return t.res, err
	}
	t.res.Text = reply.Text
	t.res.ToolsUnsupported = info.ToolsUnsupported
	t.res.Rounds = 1
	return t.res, nil
}

func (t *turnRun) noteTaint() {
	if t.taintSet {
		return
	}
	t.taintSet = true
	if t.l.Grants != nil {
		t.l.Grants.SuspendForTaint(t.in.BotID)
	}
	t.l.audit(AuditEntry{Kind: "policy.taint_set", TurnID: t.in.TurnID, BotID: t.in.BotID})
}

func (t *turnRun) loop(ctx context.Context) (TurnResult, error) {
	caps := Capabilities{}
	if t.l.Exec != nil {
		caps = t.l.Exec.Capabilities()
	}
	defs := toolDefs(t.in, caps)
	for round := 0; round < MaxRounds; round++ {
		if ctx.Err() != nil {
			t.res.Canceled = true
			return t.res, ctx.Err()
		}
		req := engines.ChatToolRequest{Model: t.in.Model, Messages: t.msgs, Stream: true}
		last := round == MaxRounds-1
		if !last && len(defs) > 0 {
			req.Tools = defs
			req.ToolChoice = "auto"
		}
		reply, info, err := t.l.model().Complete(ctx, req)
		t.res.Rounds = round + 1
		if err != nil {
			if ctx.Err() != nil {
				t.res.Canceled = true
			}
			return t.res, err
		}
		if info.ToolsUnsupported {
			t.res.ToolsUnsupported = true
			t.res.Notice = engines.ToolsUnsupportedNotice
		}
		if len(reply.ToolCalls) == 0 || last || info.ToolsUnsupported {
			t.res.Text = reply.Text
			if len(reply.ToolCalls) == 0 && !info.ToolsUnsupported && t.writtenCallOutsideRealResults(reply.Text) {
				t.res.Notice = FakeToolCallNotice
				if turnRanTool(t.res.Calls) {
					t.res.Notice = FakeToolCallAfterRunNotice
				}
				t.l.audit(AuditEntry{Kind: "tool.written_as_text", TurnID: t.in.TurnID, BotID: t.in.BotID, Outcome: "not_run"})
			}
			if len(reply.ToolCalls) == 0 && !info.ToolsUnsupported && t.res.Notice == "" && len(defs) > 0 &&
				!turnRanTool(t.res.Calls) && !t.in.EarlierRealToolResult && looksLikeInventedToolResult(reply.Text) {
				t.res.Notice = InventedResultNotice
				t.l.audit(AuditEntry{Kind: "tool.result_invented", TurnID: t.in.TurnID, BotID: t.in.BotID, Outcome: "not_run"})
			}
			return t.res, nil
		}
		t.msgs = append(t.msgs, engines.AssistantToolCallMessage(reply.Text, reply.ToolCalls))
		for i, pc := range reply.ToolCalls {
			var content string
			if i >= MaxCallsPerRound {
				content = "ERROR: " + CodeTooManyCalls
				t.res.Calls = append(t.res.Calls, CallRecord{ID: pc.ID, Tool: pc.Name, Status: "blocked", Reason: CodeTooManyCalls})
			} else {
				content = t.handle(ctx, round, pc, knownNames(defs))
			}
			if ctx.Err() != nil {
				t.res.Canceled = true
				return t.res, ctx.Err()
			}
			if t.l.Settings.Paused(t.in.BotID) {
				t.res.Paused = true
				return t.res, nil
			}
			content = t.spend(content)
			t.msgs = append(t.msgs, engines.ToolResultMessage(pc.ID, pc.Name, content))
		}
		if reply.DroppedCalls > 0 {
			t.l.audit(AuditEntry{Kind: "tool.blocked", TurnID: t.in.TurnID, BotID: t.in.BotID, Reason: CodeTooManyCalls})
		}
	}
	return t.res, nil
}

func (t *turnRun) spend(content string) string {
	if t.budget <= 0 {
		return "ERROR: " + CodeBudgetExhausted
	}
	limit := MaxResultBytes
	if t.budget < limit {
		limit = t.budget
	}
	out := capText(content, limit)
	t.budget -= len(content)
	if t.budget < 0 {
		t.budget = 0
	}
	return out
}

func (t *turnRun) record(pc engines.ParsedToolCall, status, reason string) {
	t.recordResult(pc, status, reason, "", 0)
}

// recordResult records a call with the output it produced, if any.
func (t *turnRun) recordResult(pc engines.ParsedToolCall, status, reason, result string, exitCode int) {
	rec := CallRecord{ID: pc.ID, Tool: pc.Name, Status: status, Reason: reason, Tainted: t.tainted, Arguments: pc.Arguments,
		Result: capText(result, MaxCardResultBytes), ExitCode: exitCode}
	if c, _, err := canonicalArgs(pc.Arguments); err == nil {
		rec.Arguments = c
	}
	if approver, minor, _ := routeApprover(t.in.Worlds, t.in.RequesterID); approver != "" {
		rec.ApproverID, rec.Minor = approver, minor
	}
	rec.ProposalID = t.proposals[pc.ID]
	t.res.Calls = append(t.res.Calls, rec)
	progress := t.l.progress()
	if progress != nil {
		progress(t.in, rec)
	}
}

// taintedBlock counts blocked or held calls in a tainted turn and pauses
// the bot at the limit.
func (t *turnRun) taintedBlock() {
	if !t.tainted {
		return
	}
	t.blocks++
	if t.l.hourExceeded(t.in.BotID) || t.blocks >= TaintedBlockPause {
		t.l.Settings.Pause(t.in.BotID)
		t.res.Paused = true
		t.l.audit(AuditEntry{Kind: "agent.paused", TurnID: t.in.TurnID, BotID: t.in.BotID, Reason: "tainted_blocks"})
	}
}

func (l *Loop) hourExceeded(botID string) bool {
	if l.Counters != nil {
		return l.Counters.TaintedBlock(botID, l.now()) >= 5
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hourBlocks == nil {
		l.hourBlocks = map[string][]time.Time{}
	}
	now := l.now()
	var keep []time.Time
	for _, ts := range l.hourBlocks[botID] {
		if now.Sub(ts) < time.Hour {
			keep = append(keep, ts)
		}
	}
	keep = append(keep, now)
	l.hourBlocks[botID] = keep
	return len(keep) >= 5
}

func (t *turnRun) handle(ctx context.Context, round int, pc engines.ParsedToolCall, known []string) string {
	base := AuditEntry{TurnID: t.in.TurnID, BotID: t.in.BotID, CallID: pc.ID, Tool: pc.Name}
	if pc.Problem != "" {
		e := base
		e.Kind, e.Outcome, e.Reason = "tool.blocked", "blocked", pc.Problem
		t.l.audit(e)
		t.record(pc, "blocked", pc.Problem)
		return engines.ToolCallErrorContent(pc.Problem)
	}
	canonical, obj, err := canonicalArgs(pc.Arguments)
	_ = known
	if err != nil {
		e := base
		e.Kind, e.Outcome, e.Reason = "tool.blocked", "blocked", engines.ToolCallInvalidArguments
		t.l.audit(e)
		t.record(pc, "blocked", engines.ToolCallInvalidArguments)
		return "ERROR: " + engines.ToolCallInvalidArguments
	}
	if pc.Name == ToolAskUser {
		return t.askUser(ctx, pc, base)
	}
	digest := CanonicalDigest(t.in.BotID, pc.Name, canonical)
	base.ArgDigest = digest
	e := base
	e.Kind = "tool.proposed"
	t.l.audit(e)

	d := t.l.decide(t.in, pc.Name, digest, obj, t.tainted)
	switch d.verdict {
	case "refuse":
		e := base
		e.Kind, e.Outcome, e.Reason = "tool.blocked", "blocked", d.reason
		t.l.audit(e)
		t.record(pc, "blocked", d.reason)
		t.taintedBlock()
		return "ERROR: blocked (" + d.reason + ")"
	case "card":
		seal, msg, ok := t.awaitApproval(ctx, pc, canonical, digest, base)
		if !ok {
			return msg
		}
		d.seal = seal
	}
	auth, ok := authorize(t.in.BotID, pc.Name, digest, d.seal)
	if !ok {
		e := base
		e.Kind, e.Outcome, e.Reason = "tool.blocked", "blocked", "not_authorized"
		t.l.audit(e)
		t.record(pc, "blocked", "not_authorized")
		return "ERROR: blocked (not_authorized)"
	}
	// The setting or permissions may have changed while waiting.
	// Also after an approval, a standing grant or a plain allow: the
	// setting, pause state or permissions may have changed meanwhile.
	again := t.l.decide(t.in, pc.Name, digest, obj, t.tainted)
	if again.verdict == "refuse" || (d.verdict == "allow" && again.verdict != "allow") {
		e := base
		e.Kind, e.Outcome, e.Reason = "tool.blocked", "blocked", again.reason
		t.l.audit(e)
		t.record(pc, "blocked", again.reason)
		return "ERROR: blocked (" + again.reason + ")"
	}
	if ctx.Err() != nil {
		t.record(pc, "interrupted", "canceled")
		return "ERROR: canceled"
	}
	if d.permission != "" {
		if t.l.SignedPermission == nil || t.l.SignedPermission(t.in, pc.Name, obj, true, d.permission) == "" {
			e := base
			e.Kind, e.Outcome, e.Reason = "tool.blocked", "blocked", "permission_no_longer_available"
			t.l.audit(e)
			t.record(pc, "blocked", "permission_no_longer_available")
			return "ERROR: blocked (permission_no_longer_available)"
		}
	}
	mutating := isAction(pc.Name)
	if mutating && t.l.Journal != nil {
		if err := t.l.Journal.Started(t.in.TurnID, pc.ID, pc.Name, digest); err != nil {
			t.record(pc, "error", "journal_unavailable")
			return "ERROR: journal_unavailable"
		}
	}
	timeout := FileToolTimeout
	if pc.Name == ToolRunCommand || IsWebBotTool(pc.Name) {
		timeout = CommandTimeout
	}
	if pc.Name == ToolGenerateImage {
		timeout = ImageToolTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	start := t.l.now()
	res, err := t.l.runChecked(cctx, Call{ID: pc.ID, Tool: pc.Name, Arguments: canonical, BotID: t.in.BotID, BotDisplayName: t.in.BotDisplayName}, auth)
	cancel()
	if mutating && t.l.Journal != nil {
		st := "ok"
		if err != nil {
			st = "error"
		}
		_ = t.l.Journal.Finished(t.in.TurnID, pc.ID, st)
	}
	e = base
	e.Kind = "tool.executed"
	e.Bytes = res.Bytes
	e.ExitCode = res.ExitCode
	e.DurationMs = t.l.now().Sub(start).Milliseconds()
	if err != nil {
		e.Outcome = "error"
		e.Reason = "execution_failed"
		t.l.audit(e)
		t.record(pc, "error", "execution_failed")
		return "ERROR: execution_failed"
	}
	e.Outcome = "ok"
	t.l.audit(e)
	// A command that ran but exited non-zero is shown as failed, with its output.
	status := "ok"
	if pc.Name == ToolRunCommand && res.ExitCode != 0 {
		status = "error"
	}
	t.recordResult(pc, status, "", res.Content, res.ExitCode)
	if res.Source != "" && res.Source != "own_workspace_file" {
		if !t.tainted {
			t.tainted = true
			t.noteTaint()
		}
	}
	return res.Content
}

// awaitApproval proposes a card and waits for the decision.
func (t *turnRun) awaitApproval(ctx context.Context, pc engines.ParsedToolCall, canonical, digest string, base AuditEntry) (*decisionSeal, string, bool) {
	deny := func(status, code string) (*decisionSeal, string, bool) {
		t.record(pc, status, code)
		t.taintedBlock()
		return nil, "ERROR: " + code, false
	}
	approvals := t.l.approvals()
	if approvals == nil {
		return deny("blocked", "approval_unavailable")
	}
	approver, minor, why := routeApprover(t.in.Worlds, t.in.RequesterID)
	if approver == "" {
		e := base
		e.Kind, e.Outcome, e.Reason = "tool.blocked", "blocked", CodeNoGuardian
		t.l.audit(e)
		_ = why
		return deny("blocked", CodeNoGuardian)
	}
	if minor && !t.l.minorAllowed(t.in.RequesterID) {
		e := base
		e.Kind, e.Outcome, e.Reason = "tool.blocked", "blocked", CodeMinorCap
		t.l.audit(e)
		return deny("blocked", CodeMinorCap)
	}
	id := fmt.Sprintf("%s/%s/%d", t.in.TurnID, pc.ID, t.l.now().UnixNano())
	p := Proposal{
		ID: id, TurnID: t.in.TurnID, ConversationID: t.in.ConversationID, Preview: proposalPreviewFor(pc.Name, canonical, t.platform()), BotID: t.in.BotID, RequesterID: t.in.RequesterID,
		ApproverID: approver, Minor: minor, Tool: pc.Name, Canonical: canonical, Digest: digest,
		Tainted: t.tainted, ExpiresAt: t.l.now().Add(ProposalTTL),
	}
	if err := approvals.Propose(ctx, p); err != nil {
		return deny("blocked", "approval_unavailable")
	}
	if minor {
		t.l.minorAdd(t.in.RequesterID)
		defer t.l.minorDone(t.in.RequesterID)
		if t.l.Counters != nil {
			t.l.Counters.MinorAdd(id, t.in.RequesterID, t.l.now().Format("2006-01-02"))
			defer t.l.Counters.MinorDone(id)
		}
	}
	e := base
	e.Kind, e.Actor = "approval.requested", approver
	t.l.audit(e)
	if t.proposals == nil {
		t.proposals = map[string]string{}
	}
	t.proposals[pc.ID] = id
	t.record(pc, "waiting", "")
	dec, err := approvals.Wait(ctx, id)
	approvals.Close(id)
	if err != nil || ctx.Err() != nil {
		t.record(pc, "interrupted", "canceled")
		return nil, "ERROR: canceled", false
	}
	if !t.l.firstDecision(id) {
		// A second delivery of the same decision never runs anything.
		return deny("denied", CodeDenied)
	}
	if dec.Digest != "" && dec.Digest != digest {
		dec.Outcome = DecisionChanged
	}
	if dec.Outcome == DecisionApproved && dec.ApproverID != "" && dec.ApproverID != approver {
		// Only the routed approver may approve: the requester, or the
		// guardian for a minor.
		dec.Outcome = DecisionDenied
	}
	e = base
	e.Kind, e.Actor, e.Outcome, e.GrantKind = "approval.decided", dec.ApproverID, dec.Outcome, dec.GrantKind
	t.l.audit(e)
	switch dec.Outcome {
	case DecisionApproved:
		t.record(pc, "approved", "")
		return &decisionSeal{digest: digest, allowed: true}, "", true
	case DecisionExpired:
		return deny("denied", CodeExpired)
	case DecisionChanged:
		return deny("denied", CodeChanged)
	default:
		return deny("denied", CodeDenied)
	}
}

func routeApprover(worlds []guardrails.World, requester string) (string, bool, string) {
	minor := isMinorRequester(worlds, requester)
	chosen := ""
	for _, w := range worlds {
		u, why := guardrails.RouteApproval(w, requester)
		if u == nil {
			if minor {
				return "", true, why
			}
			continue
		}
		if chosen == "" {
			chosen = u.ID
		} else if chosen != u.ID {
			// Most restrictive: disagreement between workspaces blocks.
			return "", minor, "approver differs between workspaces"
		}
	}
	return chosen, minor, ""
}

func (l *Loop) minorAllowed(minor string) bool {
	if l.Counters != nil {
		p, d := l.Counters.MinorUsage(minor, l.now().Format("2006-01-02"))
		return p < MinorPendingCap && d < MinorDailyCap
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	day := l.now().Format("2006-01-02")
	return l.minorPend[minor] < MinorPendingCap && l.minorDay[minor][day] < MinorDailyCap
}

func (l *Loop) minorAdd(minor string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.minorPend == nil {
		l.minorPend = map[string]int{}
		l.minorDay = map[string]map[string]int{}
	}
	if l.minorDay[minor] == nil {
		l.minorDay[minor] = map[string]int{}
	}
	l.minorPend[minor]++
	l.minorDay[minor][l.now().Format("2006-01-02")]++
}

func (l *Loop) minorDone(minor string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.minorPend[minor] > 0 {
		l.minorPend[minor]--
	}
}

func (l *Loop) firstDecision(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.decided == nil {
		l.decided = map[string]bool{}
	}
	if l.decided[id] {
		return false
	}
	l.decided[id] = true
	return true
}

var errNoModel = errors.New("chatloop: no model")

var _ = errNoModel

// proposalPreview describes a call in plain words, with the content a write
// would save, so the approver sees exactly what is approved.
func proposalPreview(tool, canonical string) string {
	var a struct {
		Path    string   `json:"path"`
		Content string   `json:"content"`
		Mode    string   `json:"mode"`
		Argv    []string `json:"argv"`
	}
	_ = json.Unmarshal([]byte(canonical), &a)
	switch tool {
	case ToolWriteFile:
		verb := "Save"
		if a.Mode == "append" {
			verb = "Add to the end of"
		}
		content := a.Content
		if len(content) > 2000 {
			content = content[:2000] + "…"
		}
		return fmt.Sprintf("%s %s (%d bytes):\n%s", verb, a.Path, len(a.Content), content)
	case ToolRunCommand:
		b, _ := json.Marshal(a.Argv)
		return "Run " + string(b)
	case ToolGenerateImage:
		var g struct {
			Prompt string `json:"prompt"`
		}
		_ = json.Unmarshal([]byte(canonical), &g)
		return "Make an image: " + g.Prompt
	}
	if IsWebBotTool(tool) {
		var w struct {
			Bot     string `json:"bot"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal([]byte(canonical), &w)
		msg := w.Message
		if len(msg) > 2000 {
			msg = msg[:2000] + "…"
		}
		return "Send to web bot " + w.Bot + ":\n" + msg
	}
	return ""
}

// FakeToolCallNotice is shown when the model wrote a tool call as plain text.
const FakeToolCallNotice = "The bot wrote a tool request as text, so nothing was done."

// FakeToolCallAfterRunNotice is shown instead when tools did run this turn:
// their results are real, and only the request written as text was not done.
const FakeToolCallAfterRunNotice = "The bot also wrote a tool request as text; that request was not done. The tool results above are real."

// writtenCallOutsideRealResults reports a tool call written as text, ignoring
// matches on lines the bot quoted from a real tool result (for example git
// output such as "git rm --cached <file>"), so a real result is never
// relabelled as not done.
func (t *turnRun) writtenCallOutsideRealResults(text string) bool {
	for _, m := range writtenCallRe.FindAllStringIndex(text, -1) {
		start := strings.LastIndex(text[:m[0]], "\n") + 1
		end := len(text)
		if i := strings.Index(text[m[1]:], "\n"); i >= 0 {
			end = m[1] + i
		}
		line := strings.TrimSpace(text[start:end])
		if line != "" && t.realResultHas(line) {
			continue
		}
		return true
	}
	return false
}

// realResultHas reports whether a line appears in a real tool result fed
// back to the model.
func (t *turnRun) realResultHas(line string) bool {
	for _, m := range t.msgs {
		if m.Role != "tool" || strings.HasPrefix(m.Content, "ERROR:") {
			continue
		}
		if strings.Contains(m.Content, line) {
			return true
		}
	}
	return false
}

var writtenCallRe = regexp.MustCompile(`(?si)(<tool_call>|<(list|listed|lists|read|reads|file|files)\b|\[/?(tool_call|function)\]|"(name|tool)"\s*:\s*"(read_file|list_dir|search_files|write_file|run_command)"|\[\s*(read_file|list_dir|search_files|write_file|run_command)\b|(^|\n)\s*(read_file|list_dir|search_files|write_file|run_command)\s*[({])`)

// looksLikeWrittenToolCall reports clear cases of a tool call written as text.
func looksLikeWrittenToolCall(text string) bool {
	return writtenCallRe.MatchString(text)
}

func (t *turnRun) platform() string {
	if t.l.Exec == nil {
		return ""
	}
	return t.l.Exec.Capabilities().Platform
}

// proposalPreviewFor adds a plain description for a git command on Windows.
func proposalPreviewFor(tool, canonical, platform string) string {
	base := proposalPreview(tool, canonical)
	if tool != ToolRunCommand || platform != "windows" {
		return base
	}
	var a struct {
		Argv []string `json:"argv"`
	}
	_ = json.Unmarshal([]byte(canonical), &a)
	if d := gitPreview(a.Argv); d != "" {
		return d + "\n" + base
	}
	return base
}

func gitPreview(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	name := strings.ToLower(argv[0])
	if i := strings.LastIndexAny(name, "/\\"); i >= 0 {
		name = name[i+1:]
	}
	name = strings.TrimSuffix(name, ".exe")
	if name != "git" {
		return ""
	}
	sub := ""
	for i := 1; i < len(argv); i++ {
		if argv[i] == "-C" {
			i++
			continue
		}
		if strings.HasPrefix(argv[i], "-") {
			continue
		}
		sub = argv[i]
		break
	}
	if sub == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("Run git " + sub + ". ")
	if winsandbox.GitCommandReadOnly(argv) {
		b.WriteString("This reads the repository and changes nothing. ")
	} else {
		b.WriteString("This changes the repository. ")
		switch sub {
		case "commit":
			b.WriteString("A commit saves the staged changes. ")
		case "switch", "checkout", "merge", "restore":
			b.WriteString("Switch, merge and restore can change files in the bot folder. ")
		}
	}
	b.WriteString("It runs inside the bot's sandbox, only in the bot's own folder, with no network. Hooks, filters and other programs are never run.")
	return b.String()
}
