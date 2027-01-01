package intake

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"skeinworks/shim/internal/training"
)

// Example is one local, private intake training example.
type Example struct {
	ID          string     `json:"id"`
	UserID      string     `json:"user_id"`
	JobID       string     `json:"job_id,omitempty"`
	CreatedAtMs int64      `json:"created_at_ms"`
	Kind        string     `json:"kind"` // chat | swarm
	Original    string     `json:"original_prompt"`
	Questions   []Question `json:"questions,omitempty"`
	Asked       bool       `json:"asked"`
	Answers     []Answer   `json:"answers,omitempty"`
	Brief       *Brief     `json:"brief,omitempty"`
	FinalBrief  string     `json:"final_brief,omitempty"`
	Edited      bool       `json:"edited"`
	EditedBrief string     `json:"edited_brief,omitempty"` // gold label when the person edited the brief
	Skipped     bool       `json:"skipped"`                // sent as written (/raw) or intake off
	Fallback    bool       `json:"fallback,omitempty"`
	TimedOut    bool       `json:"timed_out,omitempty"`
	Model       string     `json:"model,omitempty"`
	LatencyMS   int64      `json:"latency_ms"`
	Outcome     string     `json:"outcome,omitempty"` // succeeded | failed | canceled
	Retries     int        `json:"retries,omitempty"`
	LocalOnly   bool       `json:"local_only"`
}

type chatMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ChatLine is the chat fine-tune form of an example: the intake instruction,
// the prompt, and the best known answer (the edited brief when there is one).
type ChatLine struct {
	Messages []chatMsg `json:"messages"`
	Meta     Example   `json:"meta"`
}

// Store keeps intake examples as JSONL files, one per user, in a private folder.
type Store struct {
	mu  sync.Mutex
	dir string
}

// OpenStore prepares dir (created private if missing).
func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

func safeUser(u string) string {
	var b strings.Builder
	for _, r := range u {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func (s *Store) path(user string) string {
	return filepath.Join(s.dir, "intake-"+safeUser(user)+".jsonl")
}

func scrub(s string) (string, bool) {
	clean, _, drop := training.ScrubTextWithLevel(s, training.AnonymizationStrict)
	return clean, drop
}

// redact scrubs secrets and personal data with the training pipeline's scrubber.
// It reports false when the example holds a hard-blocked secret and must not be kept.
func redact(e *Example) bool {
	drop := false
	one := func(p *string) {
		c, d := scrub(*p)
		*p = c
		drop = drop || d
	}
	one(&e.Original)
	one(&e.FinalBrief)
	one(&e.EditedBrief)
	for i := range e.Questions {
		one(&e.Questions[i].Question)
		for j := range e.Questions[i].Options {
			one(&e.Questions[i].Options[j])
		}
	}
	for i := range e.Answers {
		one(&e.Answers[i].Question)
		one(&e.Answers[i].Answer)
	}
	if e.Brief != nil {
		b := *e.Brief
		one(&b.Goal)
		one(&b.Context)
		one(&b.Constraints)
		one(&b.Deliverable)
		one(&b.DoneWhen)
		one(&b.OutputFormat)
		e.Brief = &b
	}
	e.LocalOnly = true
	return !drop
}

// Append redacts and stores one example.
func (s *Store) Append(e Example) error {
	if s == nil {
		return nil
	}
	if !redact(&e) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path(e.UserID), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	return enc.Encode(e)
}

// Update changes every stored example of a user that matches, rewriting the file.
func (s *Store) Update(user string, match func(*Example) bool, change func(*Example)) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.readLocked(user)
	if err != nil || len(all) == 0 {
		return err
	}
	changed := false
	for i := range all {
		if match(&all[i]) {
			change(&all[i])
			redact(&all[i])
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.writeLocked(user, all)
}

func (s *Store) readLocked(user string) ([]Example, error) {
	f, err := os.Open(s.path(user))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Example
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var e Example
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			out = append(out, e)
		}
	}
	return out, sc.Err()
}

func (s *Store) writeLocked(user string, all []Example) error {
	tmp := s.path(user) + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	for _, e := range all {
		if err := enc.Encode(e); err != nil {
			f.Close()
			return err
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, s.path(user))
}

// List returns a user's stored examples.
func (s *Store) List(user string) ([]Example, error) {
	if s == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readLocked(user)
}

// ExportChat writes a user's examples in chat fine-tune JSONL form and returns the path.
func (s *Store) ExportChat(user string) (string, int, error) {
	all, err := s.List(user)
	if err != nil {
		return "", 0, err
	}
	out := filepath.Join(s.dir, "intake-"+safeUser(user)+"-chat.jsonl")
	f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	n := 0
	for _, e := range all {
		if e.Brief == nil && e.EditedBrief == "" {
			continue
		}
		target := e.EditedBrief
		if target == "" && e.Brief != nil {
			b, _ := json.Marshal(e.Result())
			target = string(b)
		}
		line := ChatLine{Messages: []chatMsg{
			{Role: "system", Content: SystemPrompt},
			{Role: "user", Content: BuildUserMessage(e.Original, e.Answers)},
			{Role: "assistant", Content: target},
		}, Meta: e}
		if err := enc.Encode(line); err != nil {
			return "", n, err
		}
		n++
	}
	return out, n, nil
}

// Result rebuilds the model-output shape from a stored example.
func (e Example) Result() Result {
	r := Result{Clear: true, Brief: Brief{}}
	if e.Brief != nil {
		r.Brief = *e.Brief
	}
	return r
}

// Delete removes all of a user's intake data.
func (s *Store) Delete(user string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range []string{s.path(user), filepath.Join(s.dir, "intake-"+safeUser(user)+"-chat.jsonl")} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
