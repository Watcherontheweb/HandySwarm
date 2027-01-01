package chatloop

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/guardrails"
	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/toolpolicy"
	"skeinworks/shim/internal/node/winsandbox"
	"skeinworks/shim/internal/perms"
)

// Limits from the design.
const (
	MaxRounds          = 6
	MaxCallsPerRound   = 4
	FileToolTimeout    = 10 * time.Second
	CommandTimeout     = 60 * time.Second
	ImageToolTimeout   = 15 * time.Minute
	TurnActiveLimit    = 10 * time.Minute
	ProposalTTL        = 15 * time.Minute
	MaxResultBytes     = 64 << 10
	MaxTurnResultBytes = 128 << 10
	MinorPendingCap    = 3
	MinorDailyCap      = 10
	TaintedBlockPause  = 3
)

// Fixed result and refusal codes fed back to the model or recorded.
const (
	CodeToolsOff          = "tools_disabled"
	CodeNotPermitted      = "not_permitted"
	CodeNotRequester      = "not_directed_by_requester"
	CodePaused            = "bot_paused"
	CodeTooManyCalls      = "too_many_calls_in_round"
	CodeDenied            = "denied by user"
	CodeExpired           = "approval_expired"
	CodeChanged           = "approval_changed"
	CodeMinorCap          = "minor_approval_cap"
	CodeNoGuardian        = "no_guardian"
	CodeCommandUnavail    = "sandbox_unavailable"
	CodeInterrupted       = "interrupted"
	CodeBudgetExhausted   = "tool_result_budget_exhausted"
	CodeTurnTimeExhausted = "turn_time_exhausted"
)

// Source kinds for messages and results.
const (
	SourceRequester  = "requester"
	SourceOtherHuman = "foreign_human"
	SourceOtherAgent = "other_agent"
	SourceFile       = "untrusted_file"
	SourceWeb        = "untrusted_web"
)

// Message is one chat message with its author, used for taint tracking.
type Message struct {
	Role          string
	Content       string
	AuthorID      string
	AuthorIsAgent bool
	Source        string // Source* above; empty means requester/assistant text
}

// TurnInput starts one bot turn.
type TurnInput struct {
	TurnID           string
	ConversationID   string
	BotID            string
	Root             string // workspace root label used by policy
	RequesterID      string // the person whose message started this turn
	TriggeredBy      string // who caused the turn to start; must equal RequesterID
	Model            string
	Messages         []Message
	Tools            []engines.ToolDef
	Worlds           []guardrails.World
	WorkspaceTrusted bool
	// BotDisplayName is the bot's display name, used as the default git commit name on Windows.
	BotDisplayName string
	// EarlierRealToolResult is true when an earlier reply in this chat came
	// from a tool that really ran. A later reply may quote that real result,
	// so the invented-result note is not added in that case.
	EarlierRealToolResult bool
}

// CallRecord is what happened to one call, for the chat cards.
type CallRecord struct {
	ID     string
	Tool   string
	Status string // ok, error, blocked, denied, waiting, interrupted
	Reason string
	// Arguments is the canonical JSON argument object, for the card preview.
	Arguments string
	// Tainted is true when outside text influenced the turn by this call.
	Tainted bool
	// ApproverID is who a waiting or decided approval was routed to.
	ApproverID string
	Minor      bool
	// ProposalID is the approval proposal for a call that asked for one.
	ProposalID string
	// Result is the bounded output of a call that ran, shown on its card so a
	// real result is never hidden. ExitCode is a command's exit code.
	Result   string
	ExitCode int
}

// MaxCardResultBytes bounds the output kept on a call's card.
const MaxCardResultBytes = 4000

// TurnResult is the outcome of a turn.
type TurnResult struct {
	Text             string
	Calls            []CallRecord
	ToolsOff         bool
	ToolsUnsupported bool
	Notice           string
	Paused           bool
	Canceled         bool
	Interrupted      bool
	Rounds           int
}

// Loop runs bot turns with tools.
type Loop struct {
	Model     Model
	Exec      Executor
	Approvals Approvals
	Audit     Audit
	Journal   Journal
	Settings  Settings
	Grants    Grants
	// SignedPermission finds or spends a permission the requester signed.
	SignedPermission func(in TurnInput, tool string, obj map[string]any, consume bool, id string) string
	Now              func() time.Time
	// Worlds, when set, returns the current permission worlds for a turn.
	// It is read again before every call, so a permission change mid-turn
	// takes effect on the next call.
	Worlds func(in TurnInput) []guardrails.World
	// Counters, when set, keeps the child approval caps and the hourly
	// tainted-block count in persistent storage, so a restart does not
	// clear them. When nil, the counters live in memory only.
	Counters CounterStore
	// Ask, when set, holds ask_user questions waiting for the person's answer.
	Ask *AskBroker

	// Progress, when set, is told about every call status change as it
	// happens, so waiting cards can appear before the turn ends.
	Progress func(in TurnInput, rec CallRecord)

	mu         sync.Mutex
	depsMu     sync.RWMutex // guards Approvals, Progress and Model, which the server may replace between turns
	minorPend  map[string]int
	minorDay   map[string]map[string]int
	hourBlocks map[string][]time.Time
	decided    map[string]bool
	turns      map[string]*turnState
}

type turnState struct {
	cancel   context.CancelFunc
	detached bool
}

func (l *Loop) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *Loop) audit(e AuditEntry) {
	if l.Audit != nil {
		l.Audit.Record(e)
	}
}

// CanonicalDigest returns the digest of a canonical JSON argument object.
func CanonicalDigest(botID, tool, canonical string) string {
	h := sha256.New()
	for _, s := range []string{botID, tool, canonical} {
		h.Write([]byte(fmt.Sprintf("%d:", len(s))))
		h.Write([]byte(s))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// canonicalArgs parses arguments and re-encodes them with sorted keys.
func canonicalArgs(args string) (string, map[string]any, error) {
	t := strings.TrimSpace(args)
	if t == "" {
		t = "{}"
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(t))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return "", nil, errors.New("invalid_arguments")
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return "", nil, errors.New("invalid_arguments")
	}
	return string(b), obj, nil
}

func knownTool(name string) bool {
	switch name {
	case ToolReadFile, ToolListDir, ToolSearchFiles, ToolWriteFile, ToolRunCommand, ToolAskUser, ToolSendToWebBot, ToolSendToGrokBot, ToolGenerateImage:
		return true
	}
	return false
}

func isAction(tool string) bool {
	return tool == ToolWriteFile || tool == ToolRunCommand || IsWebBotTool(tool) || tool == ToolGenerateImage
}

// IsWebBotTool reports whether tool sends a message to a saved web bot.
func IsWebBotTool(tool string) bool {
	return tool == ToolSendToWebBot || tool == ToolSendToGrokBot
}

// policyArgv turns canonical arguments into the argv shape toolpolicy reads.
func policyArgv(tool string, obj map[string]any) []string {
	switch tool {
	case ToolRunCommand:
		var out []string
		if arr, ok := obj["argv"].([]any); ok {
			for _, a := range arr {
				s, ok := a.(string)
				if !ok {
					return []string{""}
				}
				out = append(out, s)
			}
		}
		if len(out) == 0 {
			return []string{""}
		}
		return out
	case ToolGenerateImage:
		// An image request has no file path. Use the bot folder itself so the
		// policy check does not refuse it as an empty path.
		return []string{tool, "."}
	case ToolListDir, ToolSearchFiles:
		p, _ := obj["path"].(string)
		if p == "" {
			p = "."
		}
		return []string{tool, p}
	default:
		p, _ := obj["path"].(string)
		return []string{tool, p}
	}
}

func toolSet(botID string, caps Capabilities) toolpolicy.ToolSet {
	m := map[string]toolpolicy.ToolEntry{}
	for _, t := range []string{ToolReadFile, ToolListDir, ToolSearchFiles, ToolWriteFile} {
		if caps.FileTools {
			m[t] = toolpolicy.ToolEntry{Spec: toolpolicy.ToolSpec{Allowed: true}, Schema: toolpolicy.ToolSchema{Name: t}}
		}
	}
	if caps.RunCommand {
		m[ToolRunCommand] = toolpolicy.ToolEntry{Spec: toolpolicy.ToolSpec{Allowed: true}, Schema: toolpolicy.ToolSchema{Name: ToolRunCommand}}
	}
	// Making an image does not use the bot's file tools, so it is offered
	// whenever chat tools are on.
	m[ToolGenerateImage] = toolpolicy.ToolEntry{Spec: toolpolicy.ToolSpec{Allowed: true}, Schema: toolpolicy.ToolSchema{Name: ToolGenerateImage}}
	return toolpolicy.ToolSet{ByAgent: map[string]map[string]toolpolicy.ToolEntry{botID: m}}
}

// decision is the loop's own verdict for one call.
type decision struct {
	permission string
	verdict    string // allow, card, refuse
	reason     string
	seal       *decisionSeal
}

// decisionSeal proves a decision was made by decide. Only allow decisions
// and approved cards carry a seal that authorizes execution.
type decisionSeal struct {
	digest  string
	allowed bool
}

func isMinorRequester(worlds []guardrails.World, requester string) bool {
	for _, w := range worlds {
		if u := w.Users[requester]; u != nil && u.IsMinor {
			return true
		}
	}
	return false
}

// decide runs every check for one call: who asked, the tools switch, pause,
// permissions and guardrails, capabilities, and toolpolicy.
func (l *Loop) decide(in TurnInput, tool, digest string, obj map[string]any, tainted bool) decision {
	refuse := func(r string) decision { return decision{verdict: "refuse", reason: r} }
	if l.Worlds != nil {
		in.Worlds = l.Worlds(in)
	}
	if in.TriggeredBy != "" && in.TriggeredBy != in.RequesterID {
		return refuse(CodeNotRequester)
	}
	if l.Settings == nil || !l.Settings.ToolsEnabled(in.BotID) {
		return refuse(CodeToolsOff)
	}
	if l.Settings.Paused(in.BotID) {
		return refuse(CodePaused)
	}
	jd := guardrails.CheckAgentJob(in.Worlds, in.RequesterID, in.BotID, perms.UseTools, false)
	if jd.Verdict != nil {
		return refuse(CodeNotPermitted)
	}
	if !knownTool(tool) {
		return refuse(engines.ToolCallUnknownTool)
	}
	if IsWebBotTool(tool) {
		// Sending to an outside bot always asks the person first.
		return decision{verdict: "card"}
	}
	caps := Capabilities{}
	if l.Exec != nil {
		caps = l.Exec.Capabilities()
	}
	if tool == ToolRunCommand && !caps.RunCommand {
		if caps.CommandsReason != "" {
			return refuse(caps.CommandsReason)
		}
		return refuse(CodeCommandUnavail)
	}
	if tool != ToolRunCommand && tool != ToolGenerateImage && !caps.FileTools {
		return refuse("file_tools_unavailable")
	}
	root := in.Root
	if root == "" {
		root = "/work"
	}
	argv := policyArgv(tool, obj)
	if tool == ToolRunCommand {
		// Command arguments are not paths. Put them after "--" so flags
		// are plain words; the executor and sandbox confine the command.
		argv = append([]string{"--"}, argv...)
	}
	req := toolpolicy.Request{
		Raw:   argv,
		Tool:  tool,
		Agent: in.BotID,
		Root:  root,
		Fresh: true,
		Context: toolpolicy.Context{
			WorkspaceTrusted: in.WorkspaceTrusted,
			WorkspaceClean:   in.WorkspaceTrusted,
			ContextTainted:   tainted,
			Root:             root,
		},
	}
	out := toolpolicy.Decide(req, toolSet(in.BotID, caps), nil)
	if out.Verdict == toolpolicy.VerdictRefuse {
		r := "refused"
		if len(out.Reasons) > 0 {
			r = out.Reasons[0]
		}
		if hardRefusal(out.Reasons) {
			return refuse(r)
		}
		if tool != ToolRunCommand && pathProblem(policyArgv(tool, obj)[1:]) {
			return refuse(r)
		}
	}
	switch tool {
	case ToolReadFile, ToolListDir, ToolSearchFiles:
		// Reads inside the bot's own workspace are allowed, even when the
		// turn is tainted.
		if pathProblem(policyArgv(tool, obj)[1:]) {
			return refuse("path_outside_workspace")
		}
		return decision{verdict: "allow", seal: &decisionSeal{digest: digest, allowed: true}}
	case ToolWriteFile:
		if pathProblem(policyArgv(tool, obj)[1:]) {
			return refuse("path_outside_workspace")
		}
		if !tainted && l.standingAllows(in.BotID, tool, digest, false) {
			return decision{verdict: "allow", seal: &decisionSeal{digest: digest, allowed: true}}
		}
		if !tainted {
			return l.signedPermission(in, tool, digest, obj)
		}
		return decision{verdict: "card"}
	case ToolGenerateImage:
		// Making an image uses a model server and saves a file, so it asks
		// for approval like a file write, unless a standing grant covers it.
		if !tainted && l.standingAllows(in.BotID, tool, digest, false) {
			return decision{verdict: "allow", seal: &decisionSeal{digest: digest, allowed: true}}
		}
		if !tainted {
			return l.signedPermission(in, tool, digest, obj)
		}
		return decision{verdict: "card"}
	default: // run_command
		if caps.Platform == "windows" {
			if err := winsandbox.CheckCommand(argvOf(obj)); err != nil {
				if why := winsandbox.RefusalReason(err); why != "" {
					return refuse(why)
				}
				return refuse("this command cannot run inside the Windows sandbox, so it was not run and no approval was asked")
			}
		}
		// The bot sandbox has no network, so a command that names a web
		// address can never succeed. Refuse it before any approval card.
		if containsWebAddress(argvOf(obj)) {
			return refuse(ReasonNoNetwork)
		}
		interp := interpreterOrShell(obj)
		if tainted {
			return decision{verdict: "card"}
		}
		if l.standingAllows(in.BotID, tool, digest, interp) {
			return decision{verdict: "allow", seal: &decisionSeal{digest: digest, allowed: true}}
		}
		if !interp {
			if d := l.signedPermission(in, tool, digest, obj); d.verdict == "allow" {
				return d
			}
		}
		if !interp && in.WorkspaceTrusted && (readOnlyCommand(obj) || (caps.Platform == "windows" && windowsGitReadOnly(obj))) {
			return decision{verdict: "allow", seal: &decisionSeal{digest: digest, allowed: true}}
		}
		return decision{verdict: "card"}
	}
}

func hardRefusal(reasons []string) bool {
	for _, r := range reasons {
		switch r {
		case toolpolicy.ReasonWriteOutsideRoot, toolpolicy.ReasonWriteVCSConfig, toolpolicy.ReasonWriteGitdirPointer,
			toolpolicy.ReasonWriteWorktreeMetadata, toolpolicy.ReasonStaleSession, toolpolicy.ReasonToolNotInEffectiveSet,
			toolpolicy.ReasonToolNotAllowed:
			return true
		}
		if strings.Contains(r, "escape") || strings.Contains(r, "outside") || strings.Contains(r, "vcs") || strings.Contains(r, "git") {
			return true
		}
	}
	return false
}

// pathProblem refuses absolute paths, parent escapes and version-control
// metadata. The executor checks again with the real filesystem.
func pathProblem(parts []string) bool {
	for _, p := range parts {
		p = strings.ReplaceAll(p, "\\", "/")
		if p == "" {
			return true
		}
		if strings.HasPrefix(p, "/") || (len(p) > 1 && p[1] == ':') {
			return true
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == ".." || strings.EqualFold(seg, ".git") {
				return true
			}
		}
	}
	return false
}

// ReasonNoNetwork is told to the bot when a command names a web address.
const ReasonNoNetwork = "this command includes a web address, but commands in the bot's sandbox have no internet access, so it was not run and no approval was asked"

var webAddressRe = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://|\bwww\.)`)

func containsWebAddress(argv []string) bool {
	for _, a := range argv {
		if webAddressRe.MatchString(a) {
			return true
		}
	}
	return false
}

func argvOf(obj map[string]any) []string {
	var out []string
	if arr, ok := obj["argv"].([]any); ok {
		for _, a := range arr {
			if s, ok := a.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

var shellsAndInterpreters = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "cmd": true, "cmd.exe": true, "powershell": true,
	"powershell.exe": true, "pwsh": true, "python": true, "python3": true, "node": true, "perl": true, "ruby": true,
	"go": true, "npm": true, "make": true, "xargs": true, "env": true,
}

func interpreterOrShell(obj map[string]any) bool {
	a := argvOf(obj)
	if len(a) == 0 {
		return true
	}
	name := strings.ToLower(a[0])
	if i := strings.LastIndexAny(name, "/\\"); i >= 0 {
		name = name[i+1:]
	}
	return shellsAndInterpreters[name]
}

var readOnlyCommands = map[string]bool{"ls": true, "cat": true, "head": true, "wc": true, "grep": true}

func readOnlyCommand(obj map[string]any) bool {
	a := argvOf(obj)
	return len(a) > 0 && readOnlyCommands[a[0]]
}

// standingAllows checks live standing grants. The caller never asks here in
// a tainted turn. Interpreters and shells are never covered by time or
// always grants.
func (l *Loop) standingAllows(botID, tool, digest string, interp bool) bool {
	if l.Grants == nil {
		return false
	}
	for _, g := range l.Grants.Live(botID) {
		if g.Tool != tool {
			continue
		}
		if g.Digest != "" && g.Digest != digest {
			continue
		}
		if interp && (g.Kind == "time" || g.Kind == "always") {
			continue
		}
		return true
	}
	return false
}

// authorize turns an allowing decision into an Authorization. It is the
// only place an Authorization is created.
func authorize(botID, tool, digest string, seal *decisionSeal) (Authorization, bool) {
	if seal == nil || !seal.allowed || seal.digest != digest {
		return Authorization{}, false
	}
	return Authorization{tool: tool, botID: botID, digest: digest, valid: true}, true
}

// runChecked is the only call site of Executor.Run in this package.
func (l *Loop) runChecked(ctx context.Context, call Call, auth Authorization) (Result, error) {
	if !auth.Matches(call.BotID, call.Tool, CanonicalDigest(call.BotID, call.Tool, call.Arguments)) {
		return Result{}, errors.New("chatloop: call is not authorized")
	}
	if l.Exec == nil {
		return Result{}, errors.New("chatloop: no executor")
	}
	return l.Exec.Run(ctx, call, auth)
}

func capText(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit] + fmt.Sprintf("...[truncated %d bytes]", len(s)-limit)
}

// taintOf reports whether the history carries content from other people,
// other agents, files or the web.
func taintOf(in TurnInput) bool {
	for _, m := range in.Messages {
		switch m.Source {
		case SourceOtherHuman, SourceOtherAgent, SourceFile, SourceWeb:
			return true
		}
		if m.AuthorIsAgent && m.AuthorID != in.BotID {
			return true
		}
		if m.AuthorID != "" && !m.AuthorIsAgent && m.AuthorID != in.RequesterID && m.Role != "assistant" {
			return true
		}
	}
	return false
}

func toolDefs(in TurnInput, caps Capabilities) []engines.ToolDef {
	var out []engines.ToolDef
	for _, d := range in.Tools {
		if d.Function.Name == ToolRunCommand && !caps.RunCommand {
			continue
		}
		out = append(out, d)
	}
	return out
}

func knownNames(defs []engines.ToolDef) []string {
	out := []string{}
	for _, d := range defs {
		out = append(out, d.Function.Name)
	}
	return out
}

// Cancel stops a running turn.
func (l *Loop) Cancel(turnID string) bool {
	l.mu.Lock()
	ts := l.turns[turnID]
	l.mu.Unlock()
	if ts == nil || ts.cancel == nil {
		return false
	}
	ts.cancel()
	return true
}

// Detach notes that the browser went away. The turn keeps running; a
// reload picks its open proposals up again.
func (l *Loop) Detach(turnID string) {
	l.mu.Lock()
	if ts := l.turns[turnID]; ts != nil {
		ts.detached = true
	}
	l.mu.Unlock()
}

// SetTurnDeps replaces the approvals store, progress callback and model.
// The server calls it before each turn, possibly while another turn runs.
func (l *Loop) SetTurnDeps(a Approvals, p func(in TurnInput, rec CallRecord), m Model) {
	l.depsMu.Lock()
	l.Approvals, l.Progress, l.Model = a, p, m
	l.depsMu.Unlock()
}

func (l *Loop) approvals() Approvals {
	l.depsMu.RLock()
	defer l.depsMu.RUnlock()
	return l.Approvals
}

func (l *Loop) progress() func(in TurnInput, rec CallRecord) {
	l.depsMu.RLock()
	defer l.depsMu.RUnlock()
	return l.Progress
}

func (l *Loop) model() Model {
	l.depsMu.RLock()
	defer l.depsMu.RUnlock()
	return l.Model
}

// Reload returns the proposals still waiting in a conversation.
func (l *Loop) Reload(conversationID string) []Proposal {
	if l.approvals() == nil {
		return nil
	}
	return l.approvals().Open(conversationID)
}

// RecoverAfterRestart marks every started but unfinished call interrupted.
// It never runs anything again.
func RecoverAfterRestart(j Journal, a Audit) []JournalEntry {
	if j == nil {
		return nil
	}
	left := j.Unfinished()
	for _, e := range left {
		_ = j.MarkInterrupted(e.TurnID, e.CallID)
		if a != nil {
			a.Record(AuditEntry{Kind: "tool.interrupted", TurnID: e.TurnID, CallID: e.CallID, Tool: e.Tool, ArgDigest: e.Digest, Outcome: CodeInterrupted})
		}
	}
	return left
}

// CounterStore persists safety counters.
type CounterStore interface {
	// MinorUsage returns the child's pending approvals and approvals today.
	MinorUsage(minor, day string) (pending, daily int)
	MinorAdd(proposalID, minor, day string)
	MinorDone(proposalID string)
	// TaintedBlock records one blocked or held tainted call for a bot and
	// returns how many it has in the hour ending at now.
	TaintedBlock(bot string, now time.Time) int
}

// windowsGitReadOnly reports a direct git command that is certain to change nothing.
func windowsGitReadOnly(obj map[string]any) bool {
	return winsandbox.GitCommandReadOnly(argvOf(obj))
}

// InventedResultNotice is shown when the bot describes files or command
// output without running any tool in this turn.
const InventedResultNotice = "The bot described files or command results without using its tools, so this was not read from its folder."

var inventedResultRe = regexp.MustCompile("(?i)(contents? of\\s+\\x60?[\\w.-]+\\.[a-z0-9]{1,8}\\x60?|here(?:'s| is) (?:exactly )?what(?:'s| is) (?:on|in)\\b|files in (?:the|your|my) (?:workspace|folder)\\b[^.\\n]{0,40}(?:are|:)\\s|\\b(?:i|i've|i have) (?:read|listed|checked|opened|looked in)\\b[^.\\n]{0,60}\\b(?:file|folder|workspace)\\b|\\(exit code \\d+\\))")

func looksLikeInventedToolResult(text string) bool {
	return inventedResultRe.MatchString(text)
}

// turnRanTool reports whether any tool call in this turn actually ran.
func turnRanTool(calls []CallRecord) bool {
	for _, c := range calls {
		switch c.Status {
		case "blocked", "denied", "expired", "waiting", "cancelled", "canceled":
			continue
		}
		return true
	}
	return false
}
