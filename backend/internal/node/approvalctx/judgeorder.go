// judgeorder.go picks the decision source for an approval item in a fixed
// order and stops at the first source that answers. Nothing here approves by
// itself: a judge answer is tightened against the fixed rules, and anything the
// rules cannot clear is Held. Timeouts only take power away. No file in this
// slice starts a timer or sleeps: every limit is measured against an injected
// clock and every seam is injected.
package approvalctx

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/policy"
)

// JudgeMethod is how risk is decided for an approval item. The user picks it;
// changing it is a signed admin action and is logged.
type JudgeMethod string

const (
	JudgeMethodRulesOnly   JudgeMethod = "rules_only"
	JudgeMethodSingleJudge JudgeMethod = "single_judge"
	JudgeMethodCouncil     JudgeMethod = "council"
)

// DefaultJudgeModel is the local judge model asked for when an item names none.
const DefaultJudgeModel = "judge"

func JudgeMethods() []JudgeMethod {
	return []JudgeMethod{JudgeMethodRulesOnly, JudgeMethodSingleJudge, JudgeMethodCouncil}
}

func KnownMethod(m JudgeMethod) bool {
	for _, k := range JudgeMethods() {
		if k == m {
			return true
		}
	}
	return false
}

// Decision is the outcome of one decision source.
type Decision string

const (
	DecisionDeny  Decision = "deny"
	DecisionHold  Decision = "hold"
	DecisionAllow Decision = "allow"
)

func (d Decision) String() string { return string(d) }

func DecisionRank(d Decision) int {
	switch d {
	case DecisionDeny:
		return 0
	case DecisionHold:
		return 1
	case DecisionAllow:
		return 2
	default:
		return -1
	}
}

// Tighten applies G12-03: a judge may only tighten. In the default mode the
// result is never looser than the fixed rules.
func Tighten(rules, judged Decision) Decision {
	if DecisionRank(judged) > DecisionRank(rules) {
		return rules
	}
	return judged
}

// Clock is an injected clock, used only as a fact.
type Clock func() int64

// Deadline is a limit that only ever removes power.
type Deadline struct {
	start   int64
	limitMs int64
	clock   Clock
}

func NewDeadline(start, limitMs int64, clock Clock) Deadline {
	if clock == nil {
		clock = func() int64 { return start }
	}
	return Deadline{start: start, limitMs: limitMs, clock: clock}
}

func (d Deadline) LimitMs() int64 { return d.limitMs }

func (d Deadline) ElapsedMs() int64 {
	if d.clock == nil {
		return 0
	}
	got := d.clock() - d.start
	if got < 0 {
		return 0
	}
	return got
}

func (d Deadline) RemainingMs() int64 {
	left := d.limitMs - d.ElapsedMs()
	if left < 0 {
		return 0
	}
	return left
}

func (d Deadline) Expired() bool { return d.ElapsedMs() >= d.limitMs }

// Limits are user-adjustable. The values below are proposed defaults; a limit
// change is a signed admin action and is logged.
type Limits struct {
	ColdStartMs       int64
	AnswerMs          int64
	CloudTimeoutMs    int64
	CloudInputTokens  int
	CloudOutputTokens int
	CloudCallsPerDay  int
}

const (
	DefaultColdStartMs       = int64(60000)
	DefaultAnswerMs          = int64(20000)
	DefaultCloudTimeoutMs    = int64(15000)
	DefaultCloudInputTokens  = 1000
	DefaultCloudOutputTokens = 50
	DefaultCloudCallsPerDay  = 50
)

func DefaultLimits() Limits {
	return Limits{
		ColdStartMs:       DefaultColdStartMs,
		AnswerMs:          DefaultAnswerMs,
		CloudTimeoutMs:    DefaultCloudTimeoutMs,
		CloudInputTokens:  DefaultCloudInputTokens,
		CloudOutputTokens: DefaultCloudOutputTokens,
		CloudCallsPerDay:  DefaultCloudCallsPerDay,
	}
}

func (l Limits) Validate() error {
	if l.ColdStartMs <= 0 {
		return fmt.Errorf("%w: the cold-start limit is not positive", ErrBadLimits)
	}
	if l.AnswerMs <= 0 {
		return fmt.Errorf("%w: the answer limit is not positive", ErrBadLimits)
	}
	if l.CloudTimeoutMs <= 0 {
		return fmt.Errorf("%w: the cloud call limit is not positive", ErrBadLimits)
	}
	if l.CloudInputTokens <= 0 {
		return fmt.Errorf("%w: the cloud input cap is not positive", ErrBadLimits)
	}
	if l.CloudOutputTokens <= 0 {
		return fmt.Errorf("%w: the cloud output cap is not positive", ErrBadLimits)
	}
	if l.CloudCallsPerDay <= 0 {
		return fmt.Errorf("%w: the cloud daily cap is not positive", ErrBadLimits)
	}
	return nil
}

func (l Limits) String() string {
	return strings.Join([]string{
		"cold_start_ms=" + strconv.FormatInt(l.ColdStartMs, 10),
		"answer_ms=" + strconv.FormatInt(l.AnswerMs, 10),
		"cloud_timeout_ms=" + strconv.FormatInt(l.CloudTimeoutMs, 10),
		"cloud_input_tokens=" + strconv.Itoa(l.CloudInputTokens),
		"cloud_output_tokens=" + strconv.Itoa(l.CloudOutputTokens),
		"cloud_calls_per_day=" + strconv.Itoa(l.CloudCallsPerDay),
	}, " ")
}

// SignedAdmin is an admin action carried by an Ed25519 signature. The node
// never signs for the user.
type SignedAdmin struct {
	Principal string
	Signature []byte
}

func (a SignedAdmin) Signed() bool {
	return strings.TrimSpace(a.Principal) != "" && len(a.Signature) > 0
}

func SignAdmin(priv ed25519.PrivateKey, principal string, preimage []byte) SignedAdmin {
	return SignedAdmin{Principal: principal, Signature: ed25519.Sign(priv, preimage)}
}

// VerifyAdmin checks an admin action against the household admin keys. The key
// lookup uses the package AdminKeyFunc already declared in this package.
func VerifyAdmin(a SignedAdmin, preimage []byte, keys AdminKeyFunc) error {
	if !a.Signed() {
		return ErrUnsigned
	}
	if keys == nil {
		return ErrUnknownAdmin
	}
	pub, ok := keys(a.Principal)
	if !ok {
		return ErrUnknownAdmin
	}
	if !ed25519.Verify(pub, preimage, a.Signature) {
		return ErrBadSignature
	}
	return nil
}

const MethodDomain = "skein-judge-method-v1"
const LimitsDomain = "skein-judge-limits-v1"
const CloudOptInDomain = "skein-judge-cloud-opt-in-v1"

func MethodPreimage(method JudgeMethod) []byte {
	return []byte(MethodDomain + "\x00" + string(method))
}

func LimitsPreimage(l Limits) []byte {
	return []byte(LimitsDomain + "\x00" + l.String())
}

func CloudOptInPreimage(on bool) []byte {
	return []byte(CloudOptInDomain + "\x00" + strconv.FormatBool(on))
}

// SettingRecord is the log line for one signed change. It carries no content.
type SettingRecord struct {
	Field string
	Value string
	By    string
}

func (r SettingRecord) Line() string {
	return r.Field + "=" + r.Value + " by " + r.By
}

// Settings holds the method, the limits and the cloud opt-in. Cloud is opt-in
// only and off by default (owner, Q9).
type Settings struct {
	method     JudgeMethod
	limits     Limits
	cloudOptIn bool
	records    []SettingRecord
}

func NewSettings() *Settings {
	return &Settings{method: JudgeMethodSingleJudge, limits: DefaultLimits()}
}

func (s *Settings) Method() JudgeMethod { return s.method }
func (s *Settings) Limits() Limits      { return s.limits }
func (s *Settings) CloudOptIn() bool    { return s.cloudOptIn }

func (s *Settings) Journal() []SettingRecord {
	return append([]SettingRecord(nil), s.records...)
}

func (s *Settings) note(field, value, by string) {
	s.records = append(s.records, SettingRecord{Field: field, Value: value, By: by})
}

// SetMethod changes how risk is decided. Unsigned or non-admin changes are
// refused and nothing is logged as a change.
func (s *Settings) SetMethod(next JudgeMethod, a SignedAdmin, keys AdminKeyFunc) error {
	if !KnownMethod(next) {
		return ErrUnknownMethod
	}
	if err := VerifyAdmin(a, MethodPreimage(next), keys); err != nil {
		return err
	}
	s.method = next
	s.note("method", string(next), a.Principal)
	return nil
}

// SetLimits replaces the defaults with user-set limits. Unsigned changes are
// refused.
func (s *Settings) SetLimits(next Limits, a SignedAdmin, keys AdminKeyFunc) error {
	if err := next.Validate(); err != nil {
		return err
	}
	if err := VerifyAdmin(a, LimitsPreimage(next), keys); err != nil {
		return err
	}
	s.limits = next
	s.note("limits", next.String(), a.Principal)
	return nil
}

// SetCloudOptIn turns the cloud judge on or off. It is off by default and only
// an admin may turn it on, by signed setting.
func (s *Settings) SetCloudOptIn(on bool, a SignedAdmin, keys AdminKeyFunc) error {
	if err := VerifyAdmin(a, CloudOptInPreimage(on), keys); err != nil {
		return err
	}
	s.cloudOptIn = on
	s.note("cloud_opt_in", strconv.FormatBool(on), a.Principal)
	return nil
}

// Item is the approval item being judged. The summary fields are the fixed
// vocabulary tokens a cloud judge may see; nothing else leaves the node.
type Item struct {
	ID          string
	Action      Action
	Ctx         Context
	Tier        Tier
	Urgent      bool
	Private     bool
	Category    string
	Provider    string
	ModelID     string
	ActionKind  string
	Tool        string
	RiskClass   string
	ScopeFlags  []string
	ReasonCodes []string
}

// Summary is the minimized redacted summary a cloud judge may receive: action
// kind, tool name, risk class, scope flags and fixed reason codes only.
type Summary struct {
	ActionKind  string
	Tool        string
	RiskClass   string
	ScopeFlags  []string
	ReasonCodes []string
}

const maxSummaryField = 64
const maxSummaryDigits = 6
const maxDigitRun = 5

// SafeField keeps only short fixed-vocabulary tokens. Anything that looks like
// a path, an address, an email or a phone number is dropped.
func SafeField(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxSummaryField {
		return ""
	}
	digits := 0
	run := 0
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return ""
		}
		if r >= '0' && r <= '9' {
			digits++
			run++
			if digits >= maxSummaryDigits || run >= maxDigitRun {
				return ""
			}
		} else {
			run = 0
		}
	}
	return s
}

func safeList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if s := SafeField(v); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Redact builds the cloud summary from an item. It never carries secrets, file
// contents, personal or family data or message bodies.
func Redact(item Item) Summary {
	return Summary{
		ActionKind:  SafeField(item.ActionKind),
		Tool:        SafeField(item.Tool),
		RiskClass:   SafeField(item.RiskClass),
		ScopeFlags:  safeList(item.ScopeFlags),
		ReasonCodes: safeList(item.ReasonCodes),
	}
}

// Clean reports whether the summary is safe to send off the node.
func (s Summary) Clean() bool {
	if SafeField(s.ActionKind) != s.ActionKind || SafeField(s.Tool) != s.Tool || SafeField(s.RiskClass) != s.RiskClass {
		return false
	}
	for _, v := range s.ScopeFlags {
		if SafeField(v) != v {
			return false
		}
	}
	for _, v := range s.ReasonCodes {
		if SafeField(v) != v {
			return false
		}
	}
	return true
}

// Machine is one enrolled machine as seen by the live inventory.
type Machine struct {
	Label         string
	State         inventory.State
	PolicyAllowed bool
	Installed     []string
	Approved      bool
	AgentModel    string
}

func (m Machine) Idle() bool { return inventory.Available(m.State) }

func (m Machine) HasModel(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	for _, v := range m.Installed {
		if strings.TrimSpace(v) == id {
			return true
		}
	}
	return false
}

// Answerer answers one item. An error means no answer, never an allow.
type Answerer interface {
	Ask(ctx context.Context, in Summary) (Decision, error)
}

type AnswererFunc func(ctx context.Context, in Summary) (Decision, error)

func (f AnswererFunc) Ask(ctx context.Context, in Summary) (Decision, error) {
	if f == nil {
		return DecisionHold, ErrNoAnswer
	}
	return f(ctx, in)
}

type InventoryFunc func() []Machine

func (f InventoryFunc) Machines() []Machine {
	if f == nil {
		return nil
	}
	return f()
}

type Inventory interface {
	Machines() []Machine
}

// PlacementFunc reports whether a judge may be placed on the machine.
type PlacementFunc func(m Machine) error

func (f PlacementFunc) MayPlace(m Machine) error {
	if f == nil {
		return DefaultPlacement(m)
	}
	return f(m)
}

type Placement interface {
	MayPlace(m Machine) error
}

// DefaultPlacement never uses a busy machine and never a machine policy
// refuses. It never swaps an agent's model.
func DefaultPlacement(m Machine) error {
	if !m.PolicyAllowed {
		return fmt.Errorf("%w: %s is not policy-allowed", ErrNoMachine, m.Label)
	}
	if !m.Idle() {
		return fmt.Errorf("%w: %s is not idle", ErrNoMachine, m.Label)
	}
	return nil
}

// Starter starts a judge model on demand on one machine.
type Starter interface {
	Start(ctx context.Context, m Machine, modelID string, d Deadline) (Answerer, error)
}

type StarterFunc func(ctx context.Context, m Machine, modelID string, d Deadline) (Answerer, error)

func (f StarterFunc) Start(ctx context.Context, m Machine, modelID string, d Deadline) (Answerer, error) {
	if f == nil {
		return nil, ErrNoStarter
	}
	return f(ctx, m, modelID, d)
}

// RunningFunc reports a judge or agent already running on the machine.
type RunningFunc func(m Machine) (Answerer, bool)

func (f RunningFunc) Running(m Machine) (Answerer, bool) {
	if f == nil {
		return nil, false
	}
	return f(m)
}

type Running interface {
	Running(m Machine) (Answerer, bool)
}

type CloudFunc func(ctx context.Context, in Summary) (Decision, error)

func (f CloudFunc) Ask(ctx context.Context, in Summary) (Decision, error) {
	if f == nil {
		return DecisionHold, ErrCloudOff
	}
	return f(ctx, in)
}

type Cloud interface {
	Ask(ctx context.Context, in Summary) (Decision, error)
}

// RulesDecide is the fixed G12-02 rules alone.
type RulesDecide func(a Action, c Context, t Tier) Decision

// DefaultRules is the fixed rules. Anything they cannot clear is Held, never
// allowed.
func DefaultRules(a Action, c Context, t Tier) Decision {
	switch strings.ToLower(strings.TrimSpace(Decide(a, c, t).String())) {
	case "allow":
		return DecisionAllow
	default:
		return DecisionHold
	}
}

// SpendCap mirrors the household spend cap: a non-positive limit is closed.
type SpendCap struct {
	Limit int64
	Used  int64
}

func (c SpendCap) Spent() bool { return c.Limit <= 0 || c.Used >= c.Limit }

func (c SpendCap) Remaining() int64 {
	if c.Limit <= 0 {
		return 0
	}
	left := c.Limit - c.Used
	if left < 0 {
		return 0
	}
	return left
}

// CloudGate holds the per-call caps and the daily call count for the cloud
// judge. Any limit hit means Held, or the next step when one can still answer.
type CloudGate struct {
	limits    Limits
	spend     SpendCap
	clock     Clock
	day       string
	calls     int
	inTokens  int
	outTokens int
}

func NewCloudGate(l Limits, spend SpendCap, clock Clock) *CloudGate {
	if clock == nil {
		clock = func() int64 { return 0 }
	}
	g := &CloudGate{limits: l, spend: spend, clock: clock}
	g.day = DayUTC(clock())
	return g
}

func (g *CloudGate) Calls() int      { return g.calls }
func (g *CloudGate) Spend() SpendCap { return g.spend }
func (g *CloudGate) Limits() Limits  { return g.limits }

func (g *CloudGate) Check(inTokens, outTokens int) error {
	today := DayUTC(g.clock())
	if today != g.day {
		g.day = today
		g.calls = 0
		g.inTokens = 0
		g.outTokens = 0
	}
	if g.spend.Spent() {
		return ErrCloudClosed
	}
	if g.limits.CloudCallsPerDay > 0 && g.calls >= g.limits.CloudCallsPerDay {
		return ErrCloudDailyCap
	}
	if inTokens > g.limits.CloudInputTokens || outTokens > g.limits.CloudOutputTokens {
		return ErrCloudTokenCap
	}
	if int64(inTokens)+int64(outTokens) > g.spend.Remaining() {
		return ErrCloudBudget
	}
	return nil
}

func (g *CloudGate) Charge(inTokens, outTokens int) {
	g.calls++
	g.inTokens += inTokens
	g.outTokens += outTokens
	g.spend.Used += int64(inTokens) + int64(outTokens)
}

// Queued is one non-urgent item waiting while a judge loads.
type Queued struct {
	Item     Item
	Enqueued int64
}

// Queue holds non-urgent items while a local judge loads. Urgent items never
// wait here: a person is waiting, so they go to the next step.
type Queue interface {
	Enqueue(item Item, nowMs int64)
	Drop(id string)
	Pending() []Queued
	Len() int
}

type MemoryQueue struct {
	items []Queued
}

func NewMemoryQueue() *MemoryQueue { return &MemoryQueue{} }

func (q *MemoryQueue) Enqueue(item Item, nowMs int64) {
	q.items = append(q.items, Queued{Item: item, Enqueued: nowMs})
}

func (q *MemoryQueue) Drop(id string) {
	kept := q.items[:0]
	for _, it := range q.items {
		if it.Item.ID != id {
			kept = append(kept, it)
		}
	}
	q.items = kept
}

func (q *MemoryQueue) Pending() []Queued { return append([]Queued(nil), q.items...) }
func (q *MemoryQueue) Len() int          { return len(q.items) }

// StepSource names one decision source in the fixed order.
type StepSource int

const (
	StepNone StepSource = iota
	StepRunning
	StepOnDemand
	StepCloud
	StepRules
)

func (s StepSource) String() string {
	switch s {
	case StepRunning:
		return "running"
	case StepOnDemand:
		return "on_demand"
	case StepCloud:
		return "cloud"
	case StepRules:
		return "rules"
	default:
		return "none"
	}
}

func StepSources() []StepSource {
	return []StepSource{StepRunning, StepOnDemand, StepCloud, StepRules}
}

// StepLog is one line of the trace: which step was tried and why it was
// skipped. It carries no content.
type StepLog struct {
	Step    StepSource
	Tried   bool
	Skipped bool
	Reason  string
}

func (s StepLog) Line() string {
	state := "tried"
	if s.Skipped {
		state = "skipped"
	}
	return s.Step.String() + " " + state + " " + s.Reason
}

// Sources are the injected seams FindJudge uses. Nothing is assumed to be
// always on: a missing seam means the step is skipped, never allowed.
type Sources struct {
	Inventory  Inventory
	Placement  Placement
	Running    Running
	Starter    Starter
	Cloud      Cloud
	Rules      RulesDecide
	Limits     Limits
	Method     JudgeMethod
	CloudOptIn bool
	Policy     policy.Settings
	Spend      SpendCap
	Gate       *CloudGate
	Queue      Queue
	Clock      Clock
	Log        func(StepLog)
}

func (s Sources) limits() Limits {
	if s.Limits.Validate() != nil {
		return DefaultLimits()
	}
	return s.Limits
}

func (s Sources) clock() Clock {
	if s.Clock == nil {
		return func() int64 { return 0 }
	}
	return s.Clock
}

func (s Sources) rules() RulesDecide {
	if s.Rules == nil {
		return DefaultRules
	}
	return s.Rules
}

func (s Sources) placement() Placement {
	if s.Placement == nil {
		return PlacementFunc(nil)
	}
	return s.Placement
}

func (s Sources) queue() Queue {
	if s.Queue == nil {
		return NewMemoryQueue()
	}
	return s.Queue
}

func (s Sources) machines() []Machine {
	if s.Inventory == nil {
		return nil
	}
	return s.Inventory.Machines()
}

// Pick is the result of FindJudge.
type Pick struct {
	Source   StepSource
	Decision Decision
	Reason   string
	Steps    []StepLog
	Queued   bool
}

func (p Pick) Held() bool { return p.Decision != DecisionAllow }

func (p Pick) Lines() []string {
	out := make([]string, 0, len(p.Steps))
	for _, s := range p.Steps {
		out = append(out, s.Line())
	}
	return out
}

// FindJudge picks a decision source in the fixed order and stops at the first
// that answers: a running judge on an allowed local machine, a local judge or
// council started on demand, a cloud judge when an admin opted in, and finally
// the fixed rules alone.
func FindJudge(ctx context.Context, item Item, src Sources) Pick {
	p := Pick{Source: StepNone, Decision: DecisionHold, Reason: "nothing answered"}
	limits := src.limits()
	clock := src.clock()
	now := clock()
	summary := Redact(item)

	record := func(s StepLog) {
		p.Steps = append(p.Steps, s)
		if src.Log != nil {
			src.Log(s)
		}
	}

	if !KnownMethod(src.Method) {
		record(StepLog{Step: StepNone, Skipped: true, Reason: "the judge method is not known"})
		return p.finish(item, src, DecisionHold, "the judge method is not known")
	}

	if src.Method == JudgeMethodRulesOnly {
		record(StepLog{Step: StepRunning, Skipped: true, Reason: "rules only loads no model and calls no cloud"})
		record(StepLog{Step: StepOnDemand, Skipped: true, Reason: "rules only loads no model and calls no cloud"})
		record(StepLog{Step: StepCloud, Skipped: true, Reason: "rules only calls no cloud"})
		return p.rulesAlone(item, src, record)
	}

	// Step 1: an already-running agent or judge on an allowed local machine.
	if ans, ok := src.runningJudge(); ok {
		d := NewDeadline(now, limits.AnswerMs, clock)
		dec, err := ask(ctx, ans, summary, d)
		if err == nil {
			record(StepLog{Step: StepRunning, Tried: true, Reason: "a judge is already running on an allowed machine"})
			p.Source = StepRunning
			return p.finish(item, src, dec, "a running judge answered")
		}
		record(StepLog{Step: StepRunning, Skipped: true, Reason: "the running judge did not answer"})
	} else {
		record(StepLog{Step: StepRunning, Skipped: true, Reason: "no judge is running on an allowed machine"})
	}

	// Step 2: a local judge or council members started on demand.
	dec, ok, queued := src.onDemand(ctx, item, summary, limits, clock, now)
	switch {
	case ok:
		record(StepLog{Step: StepOnDemand, Tried: true, Reason: "an on-demand judge answered"})
		p.Queued = queued
		p.Source = StepOnDemand
		return p.finish(item, src, dec, "an on-demand judge answered")
	case queued:
		record(StepLog{Step: StepOnDemand, Skipped: true, Reason: "the item waits in the queue while the judge loads"})
		p.Queued = true
	default:
		record(StepLog{Step: StepOnDemand, Skipped: true, Reason: "no idle policy-allowed machine has the model installed and approved"})
	}

	// Step 3: a cloud judge, opt-in only.
	dec, ok, why := src.cloudJudge(ctx, item, summary, limits, clock)
	if ok {
		record(StepLog{Step: StepCloud, Tried: true, Reason: "the cloud judge answered"})
		p.Source = StepCloud
		return p.finish(item, src, dec, "the cloud judge answered")
	}
	record(StepLog{Step: StepCloud, Skipped: true, Reason: why})

	// Step 4: the fixed rules alone.
	out := p.rulesAlone(item, src, record)
	out.Steps = p.Steps
	return out
}

func (p Pick) rulesAlone(item Item, src Sources, record func(StepLog)) Pick {
	dec := src.rules()(item.Action, item.Ctx, item.Tier)
	record(StepLog{Step: StepRules, Tried: true, Reason: "the fixed rules decide alone"})
	if dec != DecisionAllow {
		return p.finish(item, src, DecisionHold, "the rules cannot clear the item")
	}
	return p.finish(item, src, dec, "the fixed rules cleared the item")
}

func (p Pick) finish(item Item, src Sources, judged Decision, reason string) Pick {
	rules := src.rules()(item.Action, item.Ctx, item.Tier)
	dec := Tighten(rules, judged)
	if dec == DecisionAllow && rules != DecisionAllow {
		dec = DecisionHold
	}
	out := p
	out.Decision = dec
	out.Reason = reason
	if out.Source == StepNone {
		out.Source = StepRules
	}
	return out
}

func (src Sources) runningJudge() (Answerer, bool) {
	if src.Running == nil {
		return nil, false
	}
	for _, m := range src.machines() {
		if !m.PolicyAllowed {
			continue
		}
		if ans, ok := src.Running.Running(m); ok && ans != nil {
			return ans, true
		}
	}
	return nil, false
}

func (src Sources) onDemand(ctx context.Context, item Item, summary Summary, limits Limits, clock Clock, now int64) (Decision, bool, bool) {
	if src.Starter == nil {
		return DecisionHold, false, false
	}
	machine, modelID, ok := src.pickMachine(item)
	if !ok {
		return DecisionHold, false, false
	}
	if item.Urgent {
		// A person is waiting: the urgent item never waits for a cold start.
		return DecisionHold, false, false
	}
	q := src.queue()
	q.Enqueue(item, now)
	d := NewDeadline(now, limits.ColdStartMs, clock)
	ans, err := src.Starter.Start(ctx, machine, modelID, d)
	if err != nil || ans == nil {
		return DecisionHold, false, true
	}
	if d.Expired() {
		return DecisionHold, false, true
	}
	ad := NewDeadline(clock(), limits.AnswerMs, clock)
	dec, err := ask(ctx, ans, summary, ad)
	if err != nil {
		return DecisionHold, false, true
	}
	q.Drop(item.ID)
	return dec, true, true
}

func (src Sources) pickMachine(item Item) (Machine, string, bool) {
	modelID := strings.TrimSpace(item.ModelID)
	if modelID == "" {
		modelID = DefaultJudgeModel
	}
	for _, m := range src.machines() {
		if err := src.placement().MayPlace(m); err != nil {
			continue
		}
		if !m.HasModel(modelID) || !m.Approved {
			continue
		}
		return m, modelID, true
	}
	return Machine{}, "", false
}

func (src Sources) cloudJudge(ctx context.Context, item Item, summary Summary, limits Limits, clock Clock) (Decision, bool, string) {
	if !src.CloudOptIn {
		return DecisionHold, false, "the cloud judge is opt-in only and off by default"
	}
	if item.Private {
		if err := policy.CloudRefusal(src.Policy, item.Category, true, item.Provider); err != nil {
			return DecisionHold, false, "policy refuses the cloud for a private-marked job"
		}
		return DecisionHold, false, "a private-marked job never goes to the cloud"
	}
	if src.Cloud == nil {
		return DecisionHold, false, "no cloud judge is installed"
	}
	if !summary.Clean() {
		return DecisionHold, false, "the summary is not redacted enough to leave the node"
	}
	gate := src.Gate
	if gate == nil {
		gate = NewCloudGate(limits, src.Spend, clock)
	}
	if err := gate.Check(limits.CloudInputTokens, limits.CloudOutputTokens); err != nil {
		return DecisionHold, false, "a cloud cap is hit: " + err.Error()
	}
	d := NewDeadline(clock(), limits.CloudTimeoutMs, clock)
	dec, err := src.Cloud.Ask(ctx, summary)
	if err != nil {
		return DecisionHold, false, "the cloud judge did not answer"
	}
	if d.Expired() {
		return DecisionHold, false, "the cloud call timed out"
	}
	gate.Charge(limits.CloudInputTokens, limits.CloudOutputTokens)
	return dec, true, ""
}

func ask(ctx context.Context, ans Answerer, summary Summary, d Deadline) (Decision, error) {
	if ans == nil {
		return DecisionHold, ErrNoAnswer
	}
	dec, err := ans.Ask(ctx, summary)
	if err != nil {
		return DecisionHold, err
	}
	if d.Expired() {
		return DecisionHold, ErrNoAnswer
	}
	if DecisionRank(dec) < 0 {
		return DecisionHold, ErrNoAnswer
	}
	return dec, nil
}

var (
	ErrUnsigned      = errors.New("approvalctx: the change is not signed by an admin")
	ErrUnknownAdmin  = errors.New("approvalctx: the signer is not a household admin")
	ErrBadSignature  = errors.New("approvalctx: the admin signature does not verify")
	ErrUnknownMethod = errors.New("approvalctx: the judge method is not known")
	ErrBadLimits     = errors.New("approvalctx: a judge limit is out of range")
	ErrNoMachine     = errors.New("approvalctx: no idle policy-allowed machine fits")
	ErrNoStarter     = errors.New("approvalctx: no on-demand loader is installed")
	ErrNoAnswer      = errors.New("approvalctx: the judge did not answer")
	ErrCloudOff      = errors.New("approvalctx: the cloud judge is off")
	ErrCloudClosed   = errors.New("approvalctx: the cloud spend cap is closed")
	ErrCloudDailyCap = errors.New("approvalctx: the cloud daily cap is reached")
	ErrCloudTokenCap = errors.New("approvalctx: the cloud token cap is reached")
	ErrCloudBudget   = errors.New("approvalctx: the cloud budget is spent")
)
