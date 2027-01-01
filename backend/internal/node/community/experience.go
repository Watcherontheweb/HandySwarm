package community

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Strictly local, untrusted-until-retested Experience/Lesson store (our local
// Go equivalent of an experience log). Every recorded lesson starts untrusted
// and is never auto-applied; it becomes locally verified only after a passing
// local idle-time test with structured before-and-after evidence, and can be
// marked stale when the local setup or model changes.

type LessonStatus string

const (
	LessonUntrusted     LessonStatus = "untrusted"
	LessonVerifiedLocal LessonStatus = "verified_local"
	LessonStale         LessonStatus = "stale"
)

var (
	ErrEmptyLessonID    = errors.New("community: a lesson needs an id")
	ErrEmptyLessonTitle = errors.New("community: a lesson needs a title")
	ErrDuplicateLesson  = errors.New("community: a lesson with that id already exists")
	ErrUnknownLesson    = errors.New("community: no lesson with that id")
	ErrLessonUnverified = errors.New("community: an untrusted or stale lesson cannot be applied without fresh local verification")
	ErrEvidenceRequired = errors.New("community: local lesson verification requires before-and-after evidence")
)

// Lesson is one strictly local harness/tuning lesson.
type Lesson struct {
	ID                string               `json:"id"`
	Title             string               `json:"title"`
	Summary           string               `json:"summary"`
	SetupProfileLabel string               `json:"setup_profile_label,omitempty"`
	SetupProfileHash  string               `json:"setup_profile_hash,omitempty"`
	Evidence          *BeforeAfterEvidence `json:"evidence,omitempty"`
	Status            LessonStatus         `json:"status"`
	CreatedAtMs       int64                `json:"created_at_ms,omitempty"`
	LastVerifiedAtMs  int64                `json:"last_verified_at_ms,omitempty"`
	LocalOnly         bool                 `json:"local_only"`
}

// ExperienceStore holds strictly local lessons. It never reaches the network
// and never auto-applies any lesson.
type ExperienceStore struct {
	lessons map[string]Lesson
}

// NewExperienceStore returns an empty local ExperienceStore.
func NewExperienceStore() *ExperienceStore {
	return &ExperienceStore{lessons: map[string]Lesson{}}
}

// Record stores a new local lesson. Regardless of any caller-supplied status,
// newly recorded lessons always start as LessonUntrusted and LocalOnly=true.
func (s *ExperienceStore) Record(l Lesson) error {
	id := strings.TrimSpace(l.ID)
	if id == "" {
		return ErrEmptyLessonID
	}
	title := SanitizeTipText(l.Title)
	if title == "" {
		return ErrEmptyLessonTitle
	}
	if _, dup := s.lessons[id]; dup {
		return ErrDuplicateLesson
	}
	s.lessons[id] = Lesson{
		ID:                id,
		Title:             title,
		Summary:           SanitizeTipText(l.Summary),
		SetupProfileLabel: SanitizeTipText(l.SetupProfileLabel),
		SetupProfileHash:  SanitizeTipText(l.SetupProfileHash),
		Status:            LessonUntrusted,
		CreatedAtMs:       l.CreatedAtMs,
		LocalOnly:         true,
	}
	return nil
}

// VerifyLocal promotes a lesson to LessonVerifiedLocal only when a local
// idle-time test passed with measured idle time and valid before-and-after
// evidence. Failed tests record failed evidence and keep the lesson untrusted.
func (s *ExperienceStore) VerifyLocal(id string, res TestResult, verifiedAtMs int64) error {
	id = strings.TrimSpace(id)
	l, ok := s.lessons[id]
	if !ok {
		return ErrUnknownLesson
	}
	if res.Evidence == nil {
		return ErrEvidenceRequired
	}
	if !res.Passed {
		if ev, err := SanitizeEvidence(*res.Evidence, EvidenceFailed); err == nil {
			l.Evidence = &ev
			l.Status = LessonUntrusted
			s.lessons[id] = l
		}
		return ErrTestFailed
	}
	if res.IdleMs <= 0 {
		return ErrNoIdleTime
	}
	ev, err := SanitizeEvidence(*res.Evidence, EvidenceVerified)
	if err != nil {
		return err
	}
	if ev.TestedAtMs == 0 {
		ev.TestedAtMs = verifiedAtMs
	}
	l.Evidence = &ev
	l.Status = LessonVerifiedLocal
	l.LastVerifiedAtMs = verifiedAtMs
	if ev.SetupProfileLabel != "" && l.SetupProfileLabel == "" {
		l.SetupProfileLabel = ev.SetupProfileLabel
	}
	if ev.SetupProfileHash != "" && l.SetupProfileHash == "" {
		l.SetupProfileHash = ev.SetupProfileHash
	}
	l.LocalOnly = true
	s.lessons[id] = l
	return nil
}

// MarkStale marks a verified lesson stale so it must be re-tested locally
// before it can be offered or applied again.
func (s *ExperienceStore) MarkStale(id string) error {
	id = strings.TrimSpace(id)
	l, ok := s.lessons[id]
	if !ok {
		return ErrUnknownLesson
	}
	if l.Status == LessonVerifiedLocal {
		l.Status = LessonStale
		s.lessons[id] = l
	}
	return nil
}

// MarkStaleForProfile marks every locally verified lesson tied to a different
// setup profile hash as stale, returning the number of lessons marked stale.
func (s *ExperienceStore) MarkStaleForProfile(currentProfileHash string) int {
	cur := strings.TrimSpace(currentProfileHash)
	changed := 0
	for id, l := range s.lessons {
		if l.Status == LessonVerifiedLocal && l.SetupProfileHash != "" && l.SetupProfileHash != cur {
			l.Status = LessonStale
			s.lessons[id] = l
			changed++
		}
	}
	return changed
}

// CanApply checks whether a lesson has fresh local verification. Untrusted and
// stale lessons are always refused.
func (s *ExperienceStore) CanApply(id string) error {
	l, ok := s.lessons[strings.TrimSpace(id)]
	if !ok {
		return ErrUnknownLesson
	}
	if l.Status != LessonVerifiedLocal {
		return ErrLessonUnverified
	}
	return nil
}

// Get returns a defensive copy of one lesson.
func (s *ExperienceStore) Get(id string) (Lesson, bool) {
	l, ok := s.lessons[strings.TrimSpace(id)]
	if !ok {
		return Lesson{}, false
	}
	return cloneLesson(l), true
}

// List returns all lessons sorted by ID.
func (s *ExperienceStore) List() []Lesson {
	ids := make([]string, 0, len(s.lessons))
	for id := range s.lessons {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Lesson, 0, len(ids))
	for _, id := range ids {
		out = append(out, cloneLesson(s.lessons[id]))
	}
	return out
}

// RenderMarkdown renders a plain, strictly local human-readable experience log.
func (s *ExperienceStore) RenderMarkdown() string {
	lessons := s.List()
	var b strings.Builder
	b.WriteString("# Local Experience Log (Strictly Local — Untrusted Until Re-Tested)\n\n")
	if len(lessons) == 0 {
		b.WriteString("_No local lessons recorded yet._\n")
		return b.String()
	}
	for _, l := range lessons {
		b.WriteString(fmt.Sprintf("- **[%s] %s** (`%s`)", strings.ToUpper(string(l.Status)), l.Title, l.ID))
		if l.SetupProfileLabel != "" {
			b.WriteString(fmt.Sprintf(" — profile: `%s`", l.SetupProfileLabel))
		}
		b.WriteByte('\n')
		if l.Summary != "" {
			b.WriteString(fmt.Sprintf("  - %s\n", l.Summary))
		}
		if l.Evidence != nil {
			b.WriteString(fmt.Sprintf("  - Evidence (%s): baseline=%.4f -> candidate=%.4f (delta=%+.4f)",
				l.Evidence.VerificationState, l.Evidence.BaselineScore, l.Evidence.CandidateScore, l.Evidence.Delta))
			if l.Evidence.Rationale != "" {
				b.WriteString(fmt.Sprintf(" — %s", l.Evidence.Rationale))
			}
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func cloneLesson(l Lesson) Lesson {
	cp := l
	if l.Evidence != nil {
		ev := *l.Evidence
		if l.Evidence.BaselineMetrics != nil {
			ev.BaselineMetrics = make(map[string]float64, len(l.Evidence.BaselineMetrics))
			for k, v := range l.Evidence.BaselineMetrics {
				ev.BaselineMetrics[k] = v
			}
		}
		if l.Evidence.CandidateMetrics != nil {
			ev.CandidateMetrics = make(map[string]float64, len(l.Evidence.CandidateMetrics))
			for k, v := range l.Evidence.CandidateMetrics {
				ev.CandidateMetrics[k] = v
			}
		}
		cp.Evidence = &ev
	}
	return cp
}
