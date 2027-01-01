// Package modelsrc defines the model source plugin interface (Gate 8, G8-08e).
//
// A source plugin is untrusted: everything it returns is plain text that may
// carry control characters or markup-like angle brackets, so the node keeps
// only the output of Sanitize, SanitizeResults or NormalizePlan.
package modelsrc

import (
	"context"
	"errors"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxCardBytes caps the model card text kept from a source.
	MaxCardBytes = 64 * 1024
	// MaxFileEntries caps the file list kept from a source.
	MaxFileEntries = 1000
)

var (
	ErrNilSource   = errors.New("modelsrc: source is nil")
	ErrEmptyID     = errors.New("modelsrc: source id is empty")
	ErrDuplicateID = errors.New("modelsrc: source id is already registered")
)

// Source is one model source plugin.
type Source interface {
	ID() string
	Search(ctx context.Context, q Query) ([]Result, error)
	Details(ctx context.Context, modelID string) (Details, error)
	Plan(ctx context.Context, modelID, file string) (Plan, error)
}

// Query is a search request handed to a source.
type Query struct {
	Text    string
	Filters map[string]string
}

// Result is one search hit.
type Result struct {
	ModelID   string
	Name      string
	Summary   string
	SizeBytes int64
}

// File is one downloadable file of a model.
type File struct {
	Name      string
	SizeBytes int64
	SHA256    string
}

// Details is the description of one model.
type Details struct {
	ModelID string
	Card    string
	Files   []File
	Licence string
}

// Plan is a download plan for one file.
type Plan struct {
	URL            string
	SizeBytes      int64
	ExpectedSHA256 string
	Unverified     bool
}

// Registry holds the registered source plugins.
type Registry struct {
	mu   sync.RWMutex
	byID map[string]Source
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{byID: map[string]Source{}}
}

// Register adds src under its id. It refuses a nil source, an empty id and an
// id that is already registered.
func (r *Registry) Register(src Source) error {
	if src == nil {
		return ErrNilSource
	}
	id := src.ID()
	if id == "" {
		return ErrEmptyID
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byID == nil {
		r.byID = map[string]Source{}
	}
	if _, ok := r.byID[id]; ok {
		return ErrDuplicateID
	}
	r.byID[id] = src
	return nil
}

// Get returns the source registered under id.
func (r *Registry) Get(id string) (Source, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	src, ok := r.byID[id]
	return src, ok
}

// Sanitize returns d with every string field stripped of control characters
// and angle brackets, the card capped at MaxCardBytes and the file list capped
// at MaxFileEntries.
func Sanitize(d Details) Details {
	out := Details{
		ModelID: cleanString(d.ModelID),
		Card:    capBytes(cleanString(d.Card), MaxCardBytes),
		Licence: cleanString(d.Licence),
	}
	if d.Files != nil {
		files := d.Files
		if len(files) > MaxFileEntries {
			files = files[:MaxFileEntries]
		}
		out.Files = make([]File, 0, len(files))
		for _, f := range files {
			out.Files = append(out.Files, File{
				Name:      cleanString(f.Name),
				SizeBytes: f.SizeBytes,
				SHA256:    cleanString(f.SHA256),
			})
		}
	}
	return out
}

// SanitizeResults returns rs with every string field stripped of control
// characters and angle brackets.
func SanitizeResults(rs []Result) []Result {
	if rs == nil {
		return nil
	}
	out := make([]Result, 0, len(rs))
	for _, r := range rs {
		out = append(out, Result{
			ModelID:   cleanString(r.ModelID),
			Name:      cleanString(r.Name),
			Summary:   cleanString(r.Summary),
			SizeBytes: r.SizeBytes,
		})
	}
	return out
}

// NormalizePlan returns p with its strings cleaned and Unverified set when the
// source gave no expected hash.
func NormalizePlan(p Plan) Plan {
	out := Plan{
		URL:            cleanString(p.URL),
		SizeBytes:      p.SizeBytes,
		ExpectedSHA256: cleanString(p.ExpectedSHA256),
	}
	out.Unverified = out.ExpectedSHA256 == ""
	return out
}

// Wrap returns a Source that sanitizes everything src returns, so a plugin
// cannot put untrusted text into the node.
func Wrap(src Source) Source { return sanitizing{src: src} }

type sanitizing struct {
	src Source
}

func (s sanitizing) ID() string { return s.src.ID() }

func (s sanitizing) Search(ctx context.Context, q Query) ([]Result, error) {
	rs, err := s.src.Search(ctx, q)
	if err != nil {
		return nil, err
	}
	return SanitizeResults(rs), nil
}

func (s sanitizing) Details(ctx context.Context, modelID string) (Details, error) {
	d, err := s.src.Details(ctx, modelID)
	if err != nil {
		return Details{}, err
	}
	return Sanitize(d), nil
}

func (s sanitizing) Plan(ctx context.Context, modelID, file string) (Plan, error) {
	p, err := s.src.Plan(ctx, modelID, file)
	if err != nil {
		return Plan{}, err
	}
	return NormalizePlan(p), nil
}

// cleanString drops control characters and markup-like angle brackets.
func cleanString(s string) string {
	if !strings.ContainsFunc(s, dirty) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if dirty(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func dirty(r rune) bool {
	return r == '<' || r == '>' || unicode.IsControl(r)
}

// capBytes truncates s to at most n bytes without splitting a rune.
func capBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
