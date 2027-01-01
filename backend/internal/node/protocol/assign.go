package protocol

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Gate 8 addendum, section 4.3: per-task-type protocol assignment.
//
// The assignment map is a signed setting. It maps a task category to a
// protocol id. Resolve() answers which protocol a task runs under, and falls
// back to a larger-fitting preset when the assigned one cannot run on the
// models and machines that are actually available.
//
// The injection guard is mandatory in every protocol. Nothing here can turn it
// off, weaken it or drop it during a fallback. Default deny: when no protocol
// fits, Resolve returns an error instead of running anything.
//
// Refusal errors for a non-admin actor and for a missing signature are the
// package-level ErrNotAdmin and ErrUnsigned already declared in editor.go;
// this file reuses them rather than declaring its own.
//
// Wiring: the next slice (the task router in cmd/skein-node) calls
// protocol.ResolveTask with the task category and the node's model and machine
// inventory. This slice adds no HTTP surface and no store kind.

// Protocol identifiers used by the assignment map.
const (
	ProtocolAdversarialReview = "adversarial_review"
	ProtocolDraftAndVerify    = "draft_verify"
	ProtocolCouncilVote       = "council_vote"
	ProtocolMajorityVote      = "majority_vote"
	ProtocolSingleModel       = "single_model"
)

// Task categories named by the Gate 8 addendum.
const (
	CategoryCoding           = "coding"
	CategoryCodeReview       = "code_review"
	CategoryConfiguration    = "configuration"
	CategorySystemChanges    = "system_changes"
	CategoryWriting          = "writing"
	CategoryExtraction       = "extraction"
	CategoryStructuredOutput = "structured_output"
	CategoryResearch         = "research"
	CategoryComparison       = "comparison"
	CategoryReasoning        = "reasoning"
	CategoryMath             = "math"
	CategoryGeneralChat      = "general_chat"
	CategoryClassification   = "classification"
	CategorySummarization    = "summarization"
)

// Admin levels. A map change needs an equal-or-higher admin signature.
const (
	AdminLevelMember = 0
	AdminLevelAdmin  = 1
	AdminLevelOwner  = 2
)

var (
	ErrNoProtocol      = errors.New("protocol: no protocol fits the available models and machines")
	ErrEmptyMap        = errors.New("protocol: the assignment map is empty")
	ErrEmptyCategory   = errors.New("protocol: an assignment map entry has no category")
	ErrUnknownProtocol = errors.New("protocol: unknown protocol id")
	ErrLevelTooLow     = errors.New("protocol: the signature is not from an equal-or-higher admin")
)

// KnownProtocols lists every protocol id in a stable order.
func KnownProtocols() []string {
	return []string{
		ProtocolAdversarialReview,
		ProtocolDraftAndVerify,
		ProtocolCouncilVote,
		ProtocolMajorityVote,
		ProtocolSingleModel,
	}
}

// KnownCategories lists every category the defaults name, sorted.
func KnownCategories() []string {
	return []string{
		CategoryClassification,
		CategoryCodeReview,
		CategoryCoding,
		CategoryComparison,
		CategoryConfiguration,
		CategoryExtraction,
		CategoryGeneralChat,
		CategoryMath,
		CategoryReasoning,
		CategoryResearch,
		CategoryStructuredOutput,
		CategorySummarization,
		CategorySystemChanges,
		CategoryWriting,
	}
}

// KnownProtocol reports whether id is a protocol this node knows.
func KnownProtocol(id string) bool {
	for _, p := range KnownProtocols() {
		if p == id {
			return true
		}
	}
	return false
}

// KnownCategory reports whether category is one the defaults name.
func KnownCategory(category string) bool {
	c := normalizeCategory(category)
	for _, k := range KnownCategories() {
		if k == c {
			return true
		}
	}
	return false
}

func normalizeCategory(category string) string {
	return strings.ToLower(strings.TrimSpace(category))
}

// Requirement says how many model roles and machines a protocol needs.
type Requirement struct {
	Protocol string
	Roles    int
	Machines int
}

// RequirementFor returns what a protocol needs, or false for an unknown id.
func RequirementFor(id string) (Requirement, bool) {
	switch id {
	case ProtocolSingleModel:
		return Requirement{Protocol: id, Roles: 1, Machines: 1}, true
	case ProtocolDraftAndVerify:
		return Requirement{Protocol: id, Roles: 2, Machines: 1}, true
	case ProtocolMajorityVote:
		return Requirement{Protocol: id, Roles: 3, Machines: 1}, true
	case ProtocolAdversarialReview:
		return Requirement{Protocol: id, Roles: 3, Machines: 2}, true
	case ProtocolCouncilVote:
		return Requirement{Protocol: id, Roles: 3, Machines: 3}, true
	}
	return Requirement{}, false
}

// Requirements lists what every known protocol needs, in KnownProtocols order.
func Requirements() []Requirement {
	out := make([]Requirement, 0, len(KnownProtocols()))
	for _, id := range KnownProtocols() {
		r, ok := RequirementFor(id)
		if !ok {
			continue
		}
		out = append(out, r)
	}
	return out
}

// Availability is what the node can actually run right now.
type Availability struct {
	Models   int
	Machines int
}

func (a Availability) normalized() Availability {
	n := Availability{}
	if a.Models > 0 {
		n.Models = a.Models
	}
	if a.Machines > 0 {
		n.Machines = a.Machines
	}
	return n
}

// fits reports whether every role of r has a model and a machine.
func (a Availability) fits(r Requirement) bool {
	n := a.normalized()
	return n.Models >= r.Roles && n.Machines >= r.Machines
}

// Guard is the injection guard. It is always on: there is no way to build a
// guard that is off, and no protocol path drops it.
type Guard struct{}

// GuardOn returns the only guard this package can produce.
func GuardOn() Guard { return Guard{} }

// Enabled reports that the guard is on. It is always true.
func (g Guard) Enabled() bool { return true }

// GuardRequired reports that no protocol may run without the guard.
func GuardRequired() bool { return true }

// presetGuardOK refuses a preset whose guard has been weakened. An id with no
// preset file is judged by the requirement table alone.
func presetGuardOK(id string) bool {
	f, ok := Preset(id)
	if !ok {
		return true
	}
	return CheckPresetGuard(f) == nil
}

// Task is what the caller wants to run.
type Task struct {
	Category        string
	ChangesFiles    bool
	ChangesSettings bool
}

// ChangesState reports whether the task touches files or settings.
func (t Task) ChangesState() bool { return t.ChangesFiles || t.ChangesSettings }

// UnknownDefault is the protocol an unknown category gets: adversarial review
// when the task changes files or settings, single model otherwise.
func UnknownDefault(t Task) string {
	if t.ChangesState() {
		return ProtocolAdversarialReview
	}
	return ProtocolSingleModel
}

// Assignment is the answer to a resolve.
type Assignment struct {
	protocol string
	req      Requirement
	fallback bool
	reason   string
}

// Protocol is the assigned protocol id.
func (a Assignment) Protocol() string { return a.protocol }

// Requirement is what the chosen protocol needs.
func (a Assignment) Requirement() Requirement { return a.req }

// Fallback reports whether the assigned protocol could not run.
func (a Assignment) Fallback() bool { return a.fallback }

// Reason is the plain explanation shown to the user.
func (a Assignment) Reason() string { return a.reason }

// Explain is an alias of Reason.
func (a Assignment) Explain() string { return a.reason }

// Guard is always the on guard, assigned protocol or fallback alike.
func (a Assignment) Guard() Guard { return GuardOn() }

// Map is the signed category -> protocol setting.
type Map struct {
	byCategory map[string]string
}

// DefaultMap is the P1 default assignment.
func DefaultMap() Map {
	return Map{byCategory: map[string]string{
		CategoryCoding:           ProtocolAdversarialReview,
		CategoryCodeReview:       ProtocolAdversarialReview,
		CategoryConfiguration:    ProtocolAdversarialReview,
		CategorySystemChanges:    ProtocolAdversarialReview,
		CategoryWriting:          ProtocolDraftAndVerify,
		CategoryExtraction:       ProtocolDraftAndVerify,
		CategoryStructuredOutput: ProtocolDraftAndVerify,
		CategoryResearch:         ProtocolCouncilVote,
		CategoryComparison:       ProtocolCouncilVote,
		CategoryReasoning:        ProtocolMajorityVote,
		CategoryMath:             ProtocolMajorityVote,
		CategoryGeneralChat:      ProtocolSingleModel,
		CategoryClassification:   ProtocolSingleModel,
		CategorySummarization:    ProtocolSingleModel,
	}}
}

// NewMap builds a map from a category -> protocol table. Every value must be a
// known protocol id; unknown category keys are allowed and resolve through
// UnknownDefault only when they are absent.
func NewMap(assign map[string]string) (Map, error) {
	if len(assign) == 0 {
		return Map{}, ErrEmptyMap
	}
	out := make(map[string]string, len(assign))
	for k, v := range assign {
		cat := normalizeCategory(k)
		if cat == "" {
			return Map{}, ErrEmptyCategory
		}
		if !KnownProtocol(v) {
			return Map{}, fmt.Errorf("%w: %s", ErrUnknownProtocol, v)
		}
		out[cat] = v
	}
	return Map{byCategory: out}, nil
}

// Protocol returns the assigned protocol for a category, if the map names it.
func (m Map) Protocol(category string) (string, bool) {
	id, ok := m.byCategory[normalizeCategory(category)]
	return id, ok
}

// Categories returns the named categories, sorted.
func (m Map) Categories() []string {
	out := make([]string, 0, len(m.byCategory))
	for k := range m.byCategory {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Clone returns a copy that the caller may hand to NewMap-style edits.
func (m Map) Clone() Map {
	out := make(map[string]string, len(m.byCategory))
	for k, v := range m.byCategory {
		out[k] = v
	}
	return Map{byCategory: out}
}

// Equal reports whether two maps assign the same protocol to the same
// categories.
func (m Map) Equal(other Map) bool {
	if len(m.byCategory) != len(other.byCategory) {
		return false
	}
	for k, v := range m.byCategory {
		if other.byCategory[k] != v {
			return false
		}
	}
	return true
}

// Resolve answers which protocol a category runs under.
func (m Map) Resolve(category string, available Availability) (Assignment, error) {
	return m.ResolveTask(Task{Category: category}, available)
}

// ResolveTask answers which protocol a task runs under, including the unknown
// category branches.
func (m Map) ResolveTask(t Task, available Availability) (Assignment, error) {
	avail := available.normalized()
	cat := normalizeCategory(t.Category)
	assigned, known := m.byCategory[cat]
	if !known {
		assigned = UnknownDefault(t)
	}
	for _, id := range fallbackOrder(assigned) {
		req, ok := RequirementFor(id)
		if !ok {
			continue
		}
		if !avail.fits(req) {
			continue
		}
		if !presetGuardOK(id) {
			continue
		}
		return Assignment{
			protocol: id,
			req:      req,
			fallback: id != assigned,
			reason:   explain(cat, known, assigned, id, avail),
		}, nil
	}
	return Assignment{}, fmt.Errorf("%w: %d model(s) and %d machine(s) are available",
		ErrNoProtocol, avail.Models, avail.Machines)
}

// fallbackOrder is the assigned protocol first, then adversarial review mode,
// then single model, with duplicates removed.
func fallbackOrder(assigned string) []string {
	order := []string{assigned}
	for _, id := range []string{ProtocolAdversarialReview, ProtocolSingleModel} {
		if id != assigned {
			order = append(order, id)
		}
	}
	return order
}

func explain(cat string, known bool, assigned, chosen string, avail Availability) string {
	if chosen == assigned {
		name := protocolLabel(assigned)
		if known {
			return fmt.Sprintf("%s runs under %s, which needs %d model roles on %d machines; %d model(s) and %d machine(s) are available.",
				categoryLabel(cat), name, roleCount(assigned), machineCount(assigned), avail.Models, avail.Machines)
		}
		return fmt.Sprintf("%s is not in the assignment map, so it runs under %s; the injection guard stays on.",
			categoryLabel(cat), name)
	}
	return fmt.Sprintf("%s is assigned to %s, which needs more than the %d model(s) and %d machine(s) available, so %s runs instead; the injection guard stays on and no limit is relaxed.",
		categoryLabel(cat), protocolLabel(assigned), avail.Models, avail.Machines, protocolLabel(chosen))
}

func categoryLabel(cat string) string {
	if cat == "" {
		return "this task"
	}
	return cat
}

func roleCount(id string) int {
	r, ok := RequirementFor(id)
	if !ok {
		return 0
	}
	return r.Roles
}

func machineCount(id string) int {
	r, ok := RequirementFor(id)
	if !ok {
		return 0
	}
	return r.Machines
}

func protocolLabel(id string) string {
	switch id {
	case ProtocolAdversarialReview:
		return "adversarial review mode"
	case ProtocolDraftAndVerify:
		return "draft and verify"
	case ProtocolCouncilVote:
		return "council vote"
	case ProtocolMajorityVote:
		return "majority vote"
	case ProtocolSingleModel:
		return "single model"
	}
	return id
}

// Resolve answers which protocol a category runs under the default map.
func Resolve(category string, available Availability) (Assignment, error) {
	return DefaultMap().Resolve(category, available)
}

// ResolveTask answers which protocol a task runs under the default map.
func ResolveTask(t Task, available Availability) (Assignment, error) {
	return DefaultMap().ResolveTask(t, available)
}

// ChangeRequest describes who is asking to change the map and with what
// signature.
type ChangeRequest struct {
	Actor         string
	ActorIsAdmin  bool
	ActorLevel    int
	RequiredLevel int
	Signed        bool
	Solo          bool
}

// Allowed applies the refusal rules. A non-admin is refused with the
// package-level ErrNotAdmin. An admin below the required level is refused. An
// unsigned change is refused with the package-level ErrUnsigned unless the
// household is single-user and the actor is the admin, who then acts directly.
func (r ChangeRequest) Allowed() error {
	if !r.ActorIsAdmin {
		return ErrNotAdmin
	}
	if r.ActorLevel < r.RequiredLevel {
		return ErrLevelTooLow
	}
	if !r.Signed && !r.Solo {
		return ErrUnsigned
	}
	return nil
}

// ApplyChange validates a proposed map under a change request. The current map
// is only read, so a refused change leaves it untouched.
func ApplyChange(cur Map, req ChangeRequest, next map[string]string) (Map, error) {
	if err := req.Allowed(); err != nil {
		return Map{}, err
	}
	m, err := NewMap(next)
	if err != nil {
		return Map{}, err
	}
	return m, nil
}
