package approvalctx

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"
)

// DirectionPreimageDomain and DirectionRevokePreimageDomain separate the two
// signed payloads a direction grant needs. Nothing here reads a clock: a grant
// changes only when a signed human acts or a task or project end event lands.
const (
	DirectionPreimageDomain       = "skein-direction-grant-v1"
	DirectionRevokePreimageDomain = "skein-direction-revoke-v1"
)

var (
	ErrDirectionUnsigned        = errors.New("approvalctx: a direction grant needs a signed human approval")
	ErrDirectionNotHuman        = errors.New("approvalctx: a direction grant is never created by a model or an agent")
	ErrDirectionUnknownApprover = errors.New("approvalctx: the approver is not a known human")
	ErrDirectionBadSignature    = errors.New("approvalctx: the direction approval signature does not verify")
	ErrDirectionHardGate        = errors.New("approvalctx: a hard gate is never covered by a direction grant")
	ErrDirectionTainted         = errors.New("approvalctx: a tainted context voids the direction grant")
	ErrDirectionBadScope        = errors.New("approvalctx: the direction scope is malformed")
	ErrDirectionScopeMismatch   = errors.New("approvalctx: the approved scope is not the scope on the card")
	ErrDirectionTaskEnded       = errors.New("approvalctx: the task has ended")
	ErrDirectionProjectEnded    = errors.New("approvalctx: the project has ended")
	ErrDirectionNotFound        = errors.New("approvalctx: no such direction grant")
	ErrDirectionRevoked         = errors.New("approvalctx: the direction grant is revoked")
	ErrDirectionNotCovered      = errors.New("approvalctx: the action is not covered by the grant")
)

// DirectionScopeKind says how far a direction grant reaches. The card offers
// this task first; the user may widen it to a project or to standing.
type DirectionScopeKind int

const (
	DirectionTask DirectionScopeKind = iota
	DirectionProject
	DirectionStanding
)

func (k DirectionScopeKind) String() string {
	switch k {
	case DirectionTask:
		return "task"
	case DirectionProject:
		return "project"
	case DirectionStanding:
		return "standing"
	default:
		return "unknown"
	}
}

// DirectionScopeKinds lists the choices in the order the card shows them.
func DirectionScopeKinds() []DirectionScopeKind {
	return []DirectionScopeKind{DirectionTask, DirectionProject, DirectionStanding}
}

// DirectionOrigin marks who produced an approval. Only a human may produce one.
type DirectionOrigin string

const (
	DirectionOriginHuman DirectionOrigin = "human"
	DirectionOriginAgent DirectionOrigin = "agent"
	DirectionOriginModel DirectionOrigin = "model"
)

// DirectionScope is the tool plus one scope: canonical relative paths under the
// task workspace, or one named domain. Never both.
type DirectionScope struct {
	Kind      DirectionScopeKind
	TaskID    string
	ProjectID string
	Tool      string
	Paths     []string
	Domain    string
}

// Clone copies the scope so a caller cannot mutate a stored grant.
func (s DirectionScope) Clone() DirectionScope {
	out := s
	out.Paths = append([]string(nil), s.Paths...)
	return out
}

// Validate refuses a scope that names no tool, names both a path list and a
// domain, carries a non-canonical or absolute path, or names a malformed domain.
func (s DirectionScope) Validate() error {
	if s.Tool == "" {
		return fmt.Errorf("%w: the scope names no tool", ErrDirectionBadScope)
	}
	if len(s.Paths) > 0 && s.Domain != "" {
		return fmt.Errorf("%w: a scope is paths or one domain, not both", ErrDirectionBadScope)
	}
	if len(s.Paths) == 0 && s.Domain == "" {
		return fmt.Errorf("%w: the scope names no paths and no domain", ErrDirectionBadScope)
	}
	for _, p := range s.Paths {
		if !canonicalDirectionPath(p) {
			return fmt.Errorf("%w: the scope path is not a canonical relative path", ErrDirectionBadScope)
		}
	}
	if s.Domain != "" && !validDirectionDomain(s.Domain) {
		return fmt.Errorf("%w: the scope does not name one domain", ErrDirectionBadScope)
	}
	switch s.Kind {
	case DirectionTask:
		if s.TaskID == "" {
			return fmt.Errorf("%w: a task scope names no task", ErrDirectionBadScope)
		}
	case DirectionProject:
		if s.ProjectID == "" {
			return fmt.Errorf("%w: a project scope names no project", ErrDirectionBadScope)
		}
	case DirectionStanding:
	default:
		return fmt.Errorf("%w: the scope kind is unknown", ErrDirectionBadScope)
	}
	return nil
}

func canonicalDirectionPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
		return false
	}
	clean := path.Clean(p)
	if clean != p {
		return false
	}
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return false
	}
	return true
}

func validDirectionDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return false
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// AskCard is the Ask card a direction grant is created from. ScopeChoice is the
// scope the user picked; the zero value is this task, which is the default.
type AskCard struct {
	ID            string
	Tool          string
	Tier          Tier
	TaskID        string
	ProjectID     string
	WorkspaceRoot string
	Paths         []string
	Domain        string
	ScopeChoice   DirectionScopeKind
	Tainted       bool
}

// CardDirectionScope is the scope the card offers. With no explicit choice it
// is this task, which is the default the card shows.
func CardDirectionScope(card AskCard) DirectionScope {
	s := DirectionScope{
		Kind:      card.ScopeChoice,
		TaskID:    card.TaskID,
		ProjectID: card.ProjectID,
		Tool:      card.Tool,
	}
	if card.Domain != "" {
		s.Domain = card.Domain
		return s
	}
	s.Paths = append([]string(nil), card.Paths...)
	return s
}

// DirectionApproval is the signed human approval on the card.
type DirectionApproval struct {
	CardID    string
	Principal string
	Origin    DirectionOrigin
	Scope     DirectionScope
	Signature []byte
}

// DirectionGrant is a stored grant. It carries no time field of any kind.
type DirectionGrant struct {
	ID        string
	Scope     DirectionScope
	Principal string
	Revoked   bool
	Voided    bool
	Ended     bool
}

// DirectionRequest is a later action a grant may cover.
type DirectionRequest struct {
	TaskID    string
	ProjectID string
	Tool      string
	Paths     []string
	Domain    string
	Tier      Tier
	Tainted   bool
}

// DirectionEventKind marks a line on the review journal.
type DirectionEventKind string

const (
	DirectionEventGrant  DirectionEventKind = "direction.grant"
	DirectionEventRevoke DirectionEventKind = "direction.revoke"
	DirectionEventEnd    DirectionEventKind = "direction.end"
	DirectionEventVoid   DirectionEventKind = "direction.void"
)

// DirectionEvent is one logged line. It never carries a secret.
type DirectionEvent struct {
	Kind      DirectionEventKind
	GrantID   string
	Principal string
	Reason    string
}

// DirectionHumanKeyFunc maps a principal to the human key that signs for it.
type DirectionHumanKeyFunc func(principal string) (ed25519.PublicKey, bool)

// DirectionRegistry holds direction grants and their journal. Default deny:
// nothing is covered unless a signed grant says so.
type DirectionRegistry struct {
	mu            sync.RWMutex
	humans        DirectionHumanKeyFunc
	agentCheck    func(principal string) bool
	agents        map[string]bool
	tasks         map[string]string
	endedTasks    map[string]bool
	taintedTasks  map[string]bool
	endedProjects map[string]bool
	projectTasks  map[string][]string
	grants        map[string]DirectionGrant
	order         []string
	journal       []DirectionEvent
}

// NewDirectionRegistry builds an empty registry. It never approves anything by
// itself and never reads a clock.
func NewDirectionRegistry(humans DirectionHumanKeyFunc) *DirectionRegistry {
	return &DirectionRegistry{
		humans:        humans,
		agents:        map[string]bool{},
		tasks:         map[string]string{},
		endedTasks:    map[string]bool{},
		taintedTasks:  map[string]bool{},
		endedProjects: map[string]bool{},
		projectTasks:  map[string][]string{},
		grants:        map[string]DirectionGrant{},
	}
}

// SetAgentCheck installs the check that keeps agents and models out.
func (r *DirectionRegistry) SetAgentCheck(fn func(principal string) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.agents = map[string]bool{}
	r.agentCheck = fn
}

// MarkAgent records a principal that is never a human approver.
func (r *DirectionRegistry) MarkAgent(principal string) {
	if principal == "" {
		return
	}
	r.mu.Lock()
	r.agents[principal] = true
	r.mu.Unlock()
}

// StartTask records a live task and the project it belongs to.
func (r *DirectionRegistry) StartTask(taskID, projectID string) error {
	if taskID == "" {
		return fmt.Errorf("%w: a task needs an id", ErrDirectionBadScope)
	}
	r.mu.Lock()
	r.tasks[taskID] = projectID
	if projectID != "" {
		r.projectTasks[projectID] = append(r.projectTasks[projectID], taskID)
	}
	r.mu.Unlock()
	return nil
}

// StartProject records a live project.
func (r *DirectionRegistry) StartProject(projectID string) error {
	if projectID == "" {
		return fmt.Errorf("%w: a project needs an id", ErrDirectionBadScope)
	}
	r.mu.Lock()
	r.endedProjects[projectID] = false
	r.mu.Unlock()
	return nil
}

// EndTask is the task end event. It ends every task grant for that task.
func (r *DirectionRegistry) EndTask(taskID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.endedTasks[taskID] = true
	for id, g := range r.grants {
		if g.Ended || g.Revoked || g.Voided {
			continue
		}
		if g.Scope.Kind == DirectionTask && g.Scope.TaskID == taskID {
			g.Ended = true
			r.grants[id] = g
			r.note(DirectionEvent{Kind: DirectionEventEnd, GrantID: id, Reason: "the task ended"})
		}
	}
}

// EndProject is the project end event. It ends every project grant of it.
func (r *DirectionRegistry) EndProject(projectID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.endedProjects[projectID] = true
	for id, g := range r.grants {
		if g.Ended || g.Revoked || g.Voided {
			continue
		}
		if g.Scope.Kind == DirectionProject && g.Scope.ProjectID == projectID {
			g.Ended = true
			r.grants[id] = g
			r.note(DirectionEvent{Kind: DirectionEventEnd, GrantID: id, Reason: "the project ended"})
		}
	}
}

// TaintTask voids the grants scoped to that task and taints the task, so no
// grant covers an action taken in it afterwards.
func (r *DirectionRegistry) TaintTask(taskID string) {
	if taskID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.taintedTasks[taskID] = true
	for id, g := range r.grants {
		if g.Voided || g.Revoked {
			continue
		}
		if g.Scope.TaskID == taskID {
			g.Voided = true
			r.grants[id] = g
			r.note(DirectionEvent{Kind: DirectionEventVoid, GrantID: id, Reason: "the context is tainted"})
		}
	}
}

// Grant creates a direction grant from a signed human approval on the card.
func (r *DirectionRegistry) Grant(card AskCard, ap DirectionApproval) (DirectionGrant, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if card.Tier.Hard() {
		return DirectionGrant{}, ErrDirectionHardGate
	}
	if card.Tainted {
		return DirectionGrant{}, ErrDirectionTainted
	}
	if card.Domain != "" && len(card.Paths) > 0 {
		return DirectionGrant{}, fmt.Errorf("%w: the card names a domain and paths", ErrDirectionBadScope)
	}
	if ap.Origin != DirectionOriginHuman {
		return DirectionGrant{}, ErrDirectionNotHuman
	}
	if ap.Principal == "" || len(ap.Signature) == 0 {
		return DirectionGrant{}, ErrDirectionUnsigned
	}
	if r.agentCheck != nil && r.agentCheck(ap.Principal) {
		return DirectionGrant{}, ErrDirectionNotHuman
	}
	if r.agents[ap.Principal] {
		return DirectionGrant{}, ErrDirectionNotHuman
	}
	if r.humans == nil {
		return DirectionGrant{}, ErrDirectionUnknownApprover
	}
	pub, ok := r.humans(ap.Principal)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return DirectionGrant{}, ErrDirectionUnknownApprover
	}
	if ap.CardID != "" && ap.CardID != card.ID {
		return DirectionGrant{}, ErrDirectionScopeMismatch
	}
	scope := ap.Scope.Clone()
	if err := scope.Validate(); err != nil {
		return DirectionGrant{}, err
	}
	if err := cardScopeMatches(card, scope); err != nil {
		return DirectionGrant{}, err
	}
	if scope.TaskID != "" && r.endedTasks[scope.TaskID] {
		return DirectionGrant{}, ErrDirectionTaskEnded
	}
	if scope.TaskID != "" && r.taintedTasks[scope.TaskID] {
		return DirectionGrant{}, ErrDirectionTainted
	}
	if scope.ProjectID != "" && r.endedProjects[scope.ProjectID] {
		return DirectionGrant{}, ErrDirectionProjectEnded
	}
	pre := DirectionGrantPreimage(card, ap.Principal, scope)
	if !ed25519.Verify(pub, pre, ap.Signature) {
		return DirectionGrant{}, ErrDirectionBadSignature
	}
	id := directionID(pre)
	if _, dup := r.grants[id]; dup {
		return DirectionGrant{}, ErrDirectionScopeMismatch
	}
	g := DirectionGrant{ID: id, Scope: scope, Principal: ap.Principal}
	r.grants[id] = g
	r.order = append(r.order, id)
	r.note(DirectionEvent{Kind: DirectionEventGrant, GrantID: id, Principal: ap.Principal, Reason: "the user approved this direction"})
	return g, nil
}

// Revoke ends a grant. Only a signed human may do it, and it is logged.
func (r *DirectionRegistry) Revoke(grantID, principal string, sig []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	g, ok := r.grants[grantID]
	if !ok {
		return ErrDirectionNotFound
	}
	if g.Revoked {
		return ErrDirectionRevoked
	}
	if principal == "" || len(sig) == 0 {
		return ErrDirectionUnsigned
	}
	if r.agentCheck != nil && r.agentCheck(principal) {
		return ErrDirectionNotHuman
	}
	if r.agents[principal] {
		return ErrDirectionNotHuman
	}
	if r.humans == nil {
		return ErrDirectionUnknownApprover
	}
	pub, ok := r.humans(principal)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return ErrDirectionUnknownApprover
	}
	pre := DirectionRevokePreimage(grantID, principal)
	if !ed25519.Verify(pub, pre, sig) {
		return ErrDirectionBadSignature
	}
	g.Revoked = true
	r.grants[grantID] = g
	r.note(DirectionEvent{Kind: DirectionEventRevoke, GrantID: grantID, Principal: principal, Reason: "the user revoked the grant"})
	return nil
}

// Covers reports whether a live grant covers a later matching action.
func (r *DirectionRegistry) Covers(g DirectionGrant, req DirectionRequest) (bool, string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cur, ok := r.grants[g.ID]
	if !ok {
		return false, "the grant is not on the review list"
	}
	if cur.Revoked {
		return false, "the grant is revoked"
	}
	if cur.Voided {
		return false, "the grant is void"
	}
	if cur.Ended {
		return false, "the grant has ended"
	}
	if req.Tier.Hard() {
		return false, "a hard gate is never covered by a direction grant"
	}
	if req.Tainted {
		return false, "a tainted context voids the grant"
	}
	if req.TaskID != "" && r.taintedTasks[req.TaskID] {
		return false, "the task is tainted and the grant is void"
	}
	if cur.Scope.Tool != req.Tool {
		return false, "the tool is not the granted tool"
	}
	switch cur.Scope.Kind {
	case DirectionTask:
		if req.TaskID == "" || req.TaskID != cur.Scope.TaskID {
			return false, "the action is in another task"
		}
		if r.endedTasks[req.TaskID] {
			return false, "the task has ended"
		}
	case DirectionProject:
		if req.ProjectID == "" || req.ProjectID != cur.Scope.ProjectID {
			return false, "the action is in another project"
		}
		if r.endedProjects[req.ProjectID] {
			return false, "the project has ended"
		}
		if req.TaskID != "" && r.endedTasks[req.TaskID] {
			return false, "the task has ended"
		}
	case DirectionStanding:
		// A standing grant lasts until the user revokes it. No clock is read.
	default:
		return false, "the grant scope is unknown"
	}
	if cur.Scope.Domain != "" {
		if req.Domain != cur.Scope.Domain {
			return false, "the action names another domain"
		}
		if len(req.Paths) > 0 {
			return false, "the action names paths and a domain"
		}
	} else {
		if req.Domain != "" {
			return false, "the action names a domain and the grant names paths"
		}
		if len(req.Paths) == 0 {
			return false, "the action names no path"
		}
		for _, p := range req.Paths {
			if !canonicalDirectionPath(p) {
				return false, "the action path is not a canonical relative path"
			}
			if !directionPathCovered(cur.Scope.Paths, p) {
				return false, "the path is outside the granted scope"
			}
		}
	}
	return true, ""
}

// Review lists the grants that are still live, in the order they were made.
func (r *DirectionRegistry) Review() []DirectionGrant {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]DirectionGrant, 0, len(r.order))
	for _, id := range r.order {
		g, ok := r.grants[id]
		if !ok || g.Revoked || g.Voided || g.Ended {
			continue
		}
		g.Scope = g.Scope.Clone()
		out = append(out, g)
	}
	return out
}

// Journal returns the logged lines, oldest first.
func (r *DirectionRegistry) Journal() []DirectionEvent {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]DirectionEvent(nil), r.journal...)
}

// GrantByID returns a stored grant by id.
func (r *DirectionRegistry) GrantByID(id string) (DirectionGrant, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	g, ok := r.grants[id]
	if ok {
		g.Scope = g.Scope.Clone()
	}
	return g, ok
}

func (r *DirectionRegistry) note(e DirectionEvent) {
	r.journal = append(r.journal, e)
}

func cardScopeMatches(card AskCard, scope DirectionScope) error {
	if scope.Tool != card.Tool {
		return fmt.Errorf("%w: the approved tool is not the tool on the card", ErrDirectionScopeMismatch)
	}
	if card.Domain != "" {
		if scope.Domain != card.Domain || len(scope.Paths) > 0 {
			return fmt.Errorf("%w: the approved scope is not the scope on the card", ErrDirectionScopeMismatch)
		}
	} else {
		if scope.Domain != "" || len(scope.Paths) != len(card.Paths) {
			return fmt.Errorf("%w: the approved scope is not the scope on the card", ErrDirectionScopeMismatch)
		}
		for i, p := range card.Paths {
			if scope.Paths[i] != p {
				return fmt.Errorf("%w: the approved scope is not the scope on the card", ErrDirectionScopeMismatch)
			}
		}
	}
	switch scope.Kind {
	case DirectionTask:
		if scope.TaskID != card.TaskID {
			return fmt.Errorf("%w: a task grant stays in the card's task", ErrDirectionScopeMismatch)
		}
	case DirectionProject:
		if card.ProjectID == "" || scope.ProjectID != card.ProjectID {
			return fmt.Errorf("%w: a project grant needs the card's project", ErrDirectionScopeMismatch)
		}
	case DirectionStanding:
	default:
		return fmt.Errorf("%w: the scope kind is unknown", ErrDirectionScopeMismatch)
	}
	return nil
}

func directionPathCovered(scope []string, p string) bool {
	for _, s := range scope {
		if p == s || strings.HasPrefix(p, s+"/") {
			return true
		}
	}
	return false
}

// DirectionGrantPreimage is what the human signs to create the grant.
func DirectionGrantPreimage(card AskCard, principal string, scope DirectionScope) []byte {
	var b strings.Builder
	b.WriteString(DirectionPreimageDomain)
	writeDirectionField(&b, card.ID)
	writeDirectionField(&b, card.Tool)
	writeDirectionField(&b, principal)
	writeDirectionField(&b, scope.Kind.String())
	writeDirectionField(&b, scope.TaskID)
	writeDirectionField(&b, scope.ProjectID)
	writeDirectionField(&b, scope.Tool)
	writeDirectionField(&b, scope.Domain)
	for _, p := range scope.Paths {
		writeDirectionField(&b, p)
	}
	return []byte(b.String())
}

// DirectionRevokePreimage is what the human signs to end the grant.
func DirectionRevokePreimage(grantID, principal string) []byte {
	var b strings.Builder
	b.WriteString(DirectionRevokePreimageDomain)
	writeDirectionField(&b, grantID)
	writeDirectionField(&b, principal)
	return []byte(b.String())
}

func writeDirectionField(b *strings.Builder, s string) {
	fmt.Fprintf(b, "%d:%s", len(s), s)
}

func directionID(pre []byte) string {
	sum := sha256.Sum256(pre)
	return hex.EncodeToString(sum[:])[:32]
}
