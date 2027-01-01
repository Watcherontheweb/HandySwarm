package swarmboard

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	boardStateFile       = "swarmboard.json"
	defaultTokenBudget   = 12000
	defaultRoundBudget   = 24
	defaultIdleTimeout   = 120
	maxPersistedSessions = 64
)

type persistedState struct {
	Rules    TeamRulesConfig `json:"rules"`
	Sessions []*BoardSession `json:"sessions"`
}

// Store manages plan-then-approve team board sessions, unseen cursors,
// verifier sign-offs, scoped agent tokens, and deterministic auto-stop.
type Store struct {
	mu       sync.Mutex
	dir      string
	now      func() time.Time
	rules    TeamRulesConfig
	sessions map[string]*BoardSession
	tokens   map[string][]storedAgentToken // in-memory only; never written to disk
}

// OpenStore initializes a board store, loading persisted sessions if dir is non-empty.
func OpenStore(dir string) (*Store, error) {
	s := &Store{
		dir:      dir,
		now:      func() time.Time { return time.Now().UTC() },
		rules:    DefaultTeamRules(),
		sessions: map[string]*BoardSession{},
		tokens:   map[string][]storedAgentToken{},
	}
	if strings.TrimSpace(dir) != "" {
		raw, err := os.ReadFile(filepath.Join(dir, boardStateFile))
		if err == nil {
			var ps persistedState
			if json.Unmarshal(raw, &ps) == nil {
				if ps.Rules.Validate() == nil {
					s.rules = ps.Rules
				}
				for _, sess := range ps.Sessions {
					if sess != nil && sess.ID != "" {
						s.sessions[sess.ID] = sess
					}
				}
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	return s, nil
}

// SetClock overrides the clock for deterministic tests.
func (s *Store) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn != nil {
		s.now = fn
	}
}

// Rules returns the active team rules config and its local SHA-256 digest.
func (s *Store) Rules() (TeamRulesConfig, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rules, s.rules.Digest()
}

// SetRules updates the active team rules after strict validation.
func (s *Store) SetRules(cfg TeamRulesConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = cfg
	return s.saveLocked()
}

func newSessionID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "board-" + hex.EncodeToString(b[:])
}

func defaultRoster() []MemberSpec {
	return []MemberSpec{
		{AgentID: "coordinator-1", Role: RoleCoordinator, Brief: "Post initial plan, assign slices, and synthesize verified evidence."},
		{AgentID: "worker-1", Role: RoleWorker, Brief: "Investigate primary slice and post structured evidence with artifacts."},
		{AgentID: "verifier-1", Role: RoleVerifier, Brief: "Independently check claims with a separate method and sign off before close."},
	}
}

// CreatePlan drafts a team session in pending_approval status.
// No agent tokens are issued and no posts are accepted until ApproveSession runs.
func (s *Store) CreatePlan(req PlanRequest) (*BoardSession, error) {
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		return nil, errors.New("goal is required")
	}
	mode := req.Mode
	if mode == "" {
		mode = ModeEvidenceOnly
	}
	if mode != ModeEvidenceOnly && mode != ModeStructured {
		return nil, fmt.Errorf("unsupported board mode %q", mode)
	}
	tokenBudget := req.TokenBudget
	if tokenBudget <= 0 {
		tokenBudget = defaultTokenBudget
	}
	roundBudget := req.RoundBudget
	if roundBudget <= 0 {
		roundBudget = defaultRoundBudget
	}
	idleTimeout := req.IdleTimeoutSec
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}

	specs := req.Members
	if len(specs) == 0 {
		specs = defaultRoster()
	}
	seen := map[string]bool{}
	hasVerifier := false
	hasNonVerifier := false
	members := make([]MemberState, 0, len(specs)+1)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, m := range specs {
		id := strings.TrimSpace(m.AgentID)
		if id == "" {
			return nil, errors.New("member agent_id cannot be empty")
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate member agent_id %q", id)
		}
		seen[id] = true
		role := m.Role
		if role == "" {
			role = RoleWorker
		}
		switch role {
		case RoleCoordinator, RoleWorker:
			hasNonVerifier = true
		case RoleVerifier:
			hasVerifier = true
		default:
			return nil, fmt.Errorf("unsupported member role %q", role)
		}
		members = append(members, MemberState{
			AgentID:       id,
			Role:          role,
			Brief:         strings.TrimSpace(m.Brief),
			Model:         strings.TrimSpace(m.Model),
			LastActiveAt:  now,
			ZeroTokenIdle: true,
		})
	}
	// Enforce a distinct verifier member when the rules require verifier sign-off.
	if s.rules.RequireVerifierGate && !hasVerifier {
		vid := "verifier-1"
		for seen[vid] {
			vid += "-v"
		}
		members = append(members, MemberState{
			AgentID:       vid,
			Role:          RoleVerifier,
			Brief:         "Independent verifier required to check artifacts and sign off before completion.",
			LastActiveAt:  now,
			ZeroTokenIdle: true,
		})
		hasVerifier = true
	}
	if s.rules.RequireVerifierGate && !hasNonVerifier {
		return nil, errors.New("team plan must include at least one worker or coordinator distinct from the verifier")
	}

	src := strings.TrimSpace(req.RulesSource)
	if src == "" {
		src = "default"
	}
	sess := &BoardSession{
		ID:             newSessionID(),
		Goal:           goal,
		Mode:           mode,
		Status:         StatusPendingApproval,
		CreatedAt:      now,
		TokenBudget:    tokenBudget,
		RoundBudget:    roundBudget,
		IdleTimeoutSec: idleTimeout,
		Members:        members,
		Posts:          []BoardPost{},
		RulesSource:    src,
		RulesHash:      s.rules.Digest(),
	}
	s.sessions[sess.ID] = sess
	s.pruneLocked()
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return cloneSession(sess), nil
}

// ApproveSession moves a pending_approval session to active and mints
// least-privilege scoped agent tokens (returned once, never persisted).
func (s *Store) ApproveSession(sessionID string) (*BoardSession, []IssuedAgentToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil, nil, errors.New("session_not_found")
	}
	if sess.Status != StatusPendingApproval {
		return nil, nil, fmt.Errorf("session is %s, not pending_approval", sess.Status)
	}
	now := s.now()
	issued := make([]IssuedAgentToken, 0, len(sess.Members))
	stored := make([]storedAgentToken, 0, len(sess.Members))
	for i := range sess.Members {
		sess.Members[i].LastActiveAt = now
		sess.Members[i].IdleSeconds = 0
		sess.Members[i].Stalled = false
		iss, st, err := mintAgentToken(sess.ID, sess.Members[i].AgentID, sess.Members[i].Role)
		if err != nil {
			return nil, nil, err
		}
		issued = append(issued, iss)
		stored = append(stored, st)
	}
	sess.Status = StatusActive
	sess.ApprovedAt = &now
	s.tokens[sess.ID] = stored
	if err := s.saveLocked(); err != nil {
		return nil, nil, err
	}
	return cloneSession(sess), issued, nil
}

// CancelSession cancels a pending or active session and revokes its agent tokens.
func (s *Store) CancelSession(sessionID, reason string) (*BoardSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil, errors.New("session_not_found")
	}
	if sess.Status != StatusPendingApproval && sess.Status != StatusActive {
		return nil, fmt.Errorf("cannot cancel session in status %s", sess.Status)
	}
	now := s.now()
	sess.Status = StatusCancelled
	sess.ClosedAt = &now
	if strings.TrimSpace(reason) == "" {
		reason = "cancelled_by_user"
	}
	sess.StopReason = strings.TrimSpace(reason)
	delete(s.tokens, sess.ID)
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return cloneSession(sess), nil
}

// Post validates and appends a structured entry to an active board session.
func (s *Store) Post(sessionID string, req PostRequest) (*BoardPost, *BoardSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil, nil, errors.New("session_not_found")
	}
	now := s.now()
	s.refreshAndAutoStopLocked(sess, now)
	if sess.Status != StatusActive {
		return nil, nil, fmt.Errorf("session is not active (status=%s)", sess.Status)
	}
	memberIdx := -1
	for i := range sess.Members {
		if sess.Members[i].AgentID == req.AuthorID {
			memberIdx = i
			break
		}
	}
	if memberIdx < 0 {
		return nil, nil, fmt.Errorf("unknown board member %q", req.AuthorID)
	}
	if err := ValidatePost(sess.Mode, s.rules, req); err != nil {
		return nil, nil, err
	}

	status := req.CheckStatus
	if status == "" {
		status = CheckNotChecked
	}
	seq := int64(len(sess.Posts) + 1)
	mentions := normalizeMentions(req.Mentions, sess.Members, req.AuthorID)
	post := BoardPost{
		Seq:         seq,
		AuthorID:    req.AuthorID,
		AuthorRole:  sess.Members[memberIdx].Role,
		Kind:        req.Kind,
		Claim:       strings.TrimSpace(req.Claim),
		Method:      strings.TrimSpace(req.Method),
		CheckStatus: status,
		CitedError:  strings.TrimSpace(req.CitedError),
		Artifact:    cloneArtifact(req.Artifact),
		Mentions:    mentions,
		TokensUsed:  req.TokensUsed,
		CreatedAt:   now,
	}
	sess.Posts = append(sess.Posts, post)
	sess.TokensUsed += req.TokensUsed
	sess.RoundsUsed++

	sess.Members[memberIdx].TokensUsed += req.TokensUsed
	sess.Members[memberIdx].LastPostSeq = seq
	sess.Members[memberIdx].LastCursor = seq
	sess.Members[memberIdx].LastActiveAt = now
	sess.Members[memberIdx].IdleSeconds = 0
	sess.Members[memberIdx].Stalled = false
	sess.Members[memberIdx].ZeroTokenIdle = false

	mentionSet := map[string]bool{}
	for _, m := range mentions {
		mentionSet[m] = true
	}
	for i := range sess.Members {
		if mentionSet[sess.Members[i].AgentID] {
			sess.Members[i].PendingMentions++
		}
	}

	s.refreshAndAutoStopLocked(sess, now)
	if err := s.saveLocked(); err != nil {
		return nil, nil, err
	}
	postCopy := post
	return &postCopy, cloneSession(sess), nil
}

// ReadUnread returns only posts after the agent's cursor and advances it.
// When no unseen posts mention the agent (and no new evidence landed),
// ShouldWake is false so the agent remains at zero-token idle.
func (s *Store) ReadUnread(sessionID, agentID string) (*ReadUnreadResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil, errors.New("session_not_found")
	}
	now := s.now()
	s.refreshAndAutoStopLocked(sess, now)
	memberIdx := -1
	for i := range sess.Members {
		if sess.Members[i].AgentID == agentID {
			memberIdx = i
			break
		}
	}
	if memberIdx < 0 {
		return nil, fmt.Errorf("unknown board member %q", agentID)
	}

	prev := sess.Members[memberIdx].LastCursor
	unseen := make([]BoardPost, 0)
	mentioned := false
	for _, p := range sess.Posts {
		if p.Seq <= prev {
			continue
		}
		unseen = append(unseen, p)
		for _, m := range p.Mentions {
			if m == agentID {
				mentioned = true
			}
		}
	}
	newCursor := prev
	if len(sess.Posts) > 0 {
		newCursor = sess.Posts[len(sess.Posts)-1].Seq
	}
	sess.Members[memberIdx].LastCursor = newCursor
	if sess.Members[memberIdx].PendingMentions > 0 {
		mentioned = true
		sess.Members[memberIdx].PendingMentions = 0
	}
	shouldWake := sess.Status == StatusActive && (mentioned || (len(unseen) > 0 && hasOtherAuthor(unseen, agentID)))
	sess.Members[memberIdx].ZeroTokenIdle = !shouldWake
	if shouldWake {
		sess.Members[memberIdx].LastActiveAt = now
		sess.Members[memberIdx].IdleSeconds = 0
		sess.Members[memberIdx].Stalled = false
	}
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	tokRem := sess.TokenBudget - sess.TokensUsed
	if tokRem < 0 {
		tokRem = 0
	}
	rndRem := sess.RoundBudget - sess.RoundsUsed
	if rndRem < 0 {
		rndRem = 0
	}
	return &ReadUnreadResult{
		SessionID:       sess.ID,
		AgentID:         agentID,
		PreviousCursor:  prev,
		NewCursor:       newCursor,
		Posts:           unseen,
		Mentioned:       mentioned,
		ShouldWake:      shouldWake,
		SessionStatus:   sess.Status,
		TokensRemaining: tokRem,
		RoundsRemaining: rndRem,
	}, nil
}

// SignOff records the separate verifier's check and sign-off.
// Enforces that the verifier has RoleVerifier, is distinct from the evidence
// author, and backs approval with a summary and artifact.
func (s *Store) SignOff(sessionID string, req SignOffRequest) (*BoardSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil, errors.New("session_not_found")
	}
	now := s.now()
	s.refreshAndAutoStopLocked(sess, now)
	if sess.Status != StatusActive {
		return nil, fmt.Errorf("session is not active (status=%s)", sess.Status)
	}
	var verifier *MemberState
	for i := range sess.Members {
		if sess.Members[i].AgentID == req.VerifierID {
			verifier = &sess.Members[i]
			break
		}
	}
	if verifier == nil {
		return nil, fmt.Errorf("unknown verifier %q", req.VerifierID)
	}
	if verifier.Role != RoleVerifier {
		return nil, errors.New("verifier_role_required: only a designated verifier member may sign off")
	}
	if strings.TrimSpace(req.Summary) == "" {
		return nil, errors.New("sign-off summary is required")
	}
	otherEvidence := false
	for _, p := range sess.Posts {
		if (p.Kind == KindEvidence || p.Kind == KindPlan || p.Kind == KindRevision) && p.AuthorID != req.VerifierID {
			otherEvidence = true
			break
		}
	}
	if req.Approved && len(sess.Posts) > 0 && !otherEvidence {
		return nil, errors.New("separate_verifier_required: verifier cannot self-approve its own work")
	}
	if req.Approved && !hasArtifact(req.Artifact) {
		return nil, errors.New("verifier_artifact_required: approving sign-off requires a local check/sandbox artifact")
	}

	sess.SignOff = VerifierSignOff{
		SignedOff:  true,
		VerifierID: req.VerifierID,
		Approved:   req.Approved,
		Summary:    strings.TrimSpace(req.Summary),
		Artifact:   cloneArtifact(req.Artifact),
		SignedAt:   &now,
	}
	verifier.LastActiveAt = now
	verifier.IdleSeconds = 0
	verifier.Stalled = false
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return cloneSession(sess), nil
}

// CompleteSession closes an active session as completed. Fails closed unless
// the separate verifier has signed off with Approved=true.
func (s *Store) CompleteSession(sessionID string) (*BoardSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil, errors.New("session_not_found")
	}
	now := s.now()
	s.refreshAndAutoStopLocked(sess, now)
	if sess.Status != StatusActive {
		return nil, fmt.Errorf("session is not active (status=%s)", sess.Status)
	}
	if s.rules.RequireVerifierGate && (!sess.SignOff.SignedOff || !sess.SignOff.Approved) {
		return nil, errors.New("verifier_signoff_required: cannot complete session without approved separate verifier sign-off")
	}
	sess.Status = StatusCompleted
	sess.ClosedAt = &now
	sess.StopReason = "verifier_approved"
	delete(s.tokens, sess.ID)
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return cloneSession(sess), nil
}

// GetSession returns a single session after refreshing idle/stall/auto-stop state.
func (s *Store) GetSession(sessionID string) (*BoardSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil, false
	}
	if s.refreshAndAutoStopLocked(sess, s.now()) {
		_ = s.saveLocked()
	}
	return cloneSession(sess), true
}

// ListSessions returns all sessions sorted newest-first after refreshing auto-stop.
func (s *Store) ListSessions() []*BoardSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	changed := false
	out := make([]*BoardSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		if s.refreshAndAutoStopLocked(sess, now) {
			changed = true
		}
		out = append(out, cloneSession(sess))
	}
	if changed {
		_ = s.saveLocked()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (s *Store) refreshAndAutoStopLocked(sess *BoardSession, now time.Time) bool {
	if sess.Status != StatusActive {
		return false
	}
	allIdle := len(sess.Members) > 0
	stallThreshold := sess.IdleTimeoutSec / 2
	if stallThreshold < 15 {
		stallThreshold = 15
	}
	for i := range sess.Members {
		idle := int(now.Sub(sess.Members[i].LastActiveAt).Seconds())
		if idle < 0 {
			idle = 0
		}
		sess.Members[i].IdleSeconds = idle
		sess.Members[i].Stalled = idle >= stallThreshold || (sess.Members[i].PendingMentions > 0 && idle >= stallThreshold/2)
		if idle < sess.IdleTimeoutSec {
			allIdle = false
		}
	}
	if sess.TokensUsed >= sess.TokenBudget {
		sess.Status = StatusStopped
		sess.ClosedAt = &now
		sess.StopReason = "token_budget_exhausted"
		delete(s.tokens, sess.ID)
		return true
	}
	if sess.RoundsUsed >= sess.RoundBudget {
		sess.Status = StatusStopped
		sess.ClosedAt = &now
		sess.StopReason = "round_budget_exhausted"
		delete(s.tokens, sess.ID)
		return true
	}
	if allIdle {
		sess.Status = StatusStopped
		sess.ClosedAt = &now
		sess.StopReason = "all_members_idle"
		delete(s.tokens, sess.ID)
		return true
	}
	return false
}

func (s *Store) pruneLocked() {
	if len(s.sessions) <= maxPersistedSessions {
		return
	}
	all := make([]*BoardSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		all = append(all, sess)
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].CreatedAt.Before(all[j].CreatedAt)
	})
	for len(s.sessions) > maxPersistedSessions && len(all) > 0 {
		old := all[0]
		all = all[1:]
		delete(s.sessions, old.ID)
		delete(s.tokens, old.ID)
	}
}

func (s *Store) saveLocked() error {
	if strings.TrimSpace(s.dir) == "" {
		return nil
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	all := make([]*BoardSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		all = append(all, cloneSession(sess))
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	raw, err := json.MarshalIndent(persistedState{Rules: s.rules, Sessions: all}, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	path := filepath.Join(s.dir, boardStateFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func normalizeMentions(raw []string, members []MemberState, authorID string) []string {
	valid := map[string]bool{}
	for _, m := range members {
		valid[m.AgentID] = true
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, m := range raw {
		id := strings.TrimPrefix(strings.TrimSpace(m), "@")
		if id == "" || id == authorID || !valid[id] || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func hasOtherAuthor(posts []BoardPost, agentID string) bool {
	for _, p := range posts {
		if p.AuthorID != agentID {
			return true
		}
	}
	return false
}

func cloneArtifact(a *EvidenceArtifact) *EvidenceArtifact {
	if a == nil {
		return nil
	}
	cp := *a
	if a.Passed != nil {
		v := *a.Passed
		cp.Passed = &v
	}
	return &cp
}

func cloneSession(src *BoardSession) *BoardSession {
	if src == nil {
		return nil
	}
	cp := *src
	if src.ApprovedAt != nil {
		t := *src.ApprovedAt
		cp.ApprovedAt = &t
	}
	if src.ClosedAt != nil {
		t := *src.ClosedAt
		cp.ClosedAt = &t
	}
	cp.Members = append([]MemberState(nil), src.Members...)
	cp.Posts = make([]BoardPost, len(src.Posts))
	for i, p := range src.Posts {
		p.Artifact = cloneArtifact(p.Artifact)
		p.Mentions = append([]string(nil), p.Mentions...)
		cp.Posts[i] = p
	}
	cp.SignOff.Artifact = cloneArtifact(src.SignOff.Artifact)
	if src.SignOff.SignedAt != nil {
		t := *src.SignOff.SignedAt
		cp.SignOff.SignedAt = &t
	}
	return &cp
}
