package engines

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

const (
	maxCustomEngines = 64
	maxNameLen       = 80
	maxNotesLen      = 500
	maxDropinBytes   = 16 << 10
)

// ErrBadCustomEngine is returned when a user-defined engine fails validation.
var ErrBadCustomEngine = errors.New("engines: invalid custom engine")

var customIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

// SlugID turns a display name into a custom engine id ("My Bridge" -> "my-bridge").
func SlugID(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = strings.Trim(out[:40], "-")
	}
	return out
}

func cleanText(s string, max int) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return "", fmt.Errorf("%w: text too long", ErrBadCustomEngine)
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == '<' || r == '>' {
			return "", fmt.Errorf("%w: text contains control or angle-bracket characters", ErrBadCustomEngine)
		}
	}
	return s, nil
}

// ValidateAPIPathPrefix accepts an empty prefix (meaning "/v1") or a path
// such as "/v1" or "/openai/v1": it must start with "/", and contain only
// letters, digits, "/", "-", "_" and ".", with no ".." segment.
func ValidateAPIPathPrefix(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil
	}
	if len(p) > 100 || !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: api_path_prefix must start with /", ErrBadCustomEngine)
	}
	for _, r := range p {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '/' || r == '-' || r == '_' || r == '.'
		if !ok {
			return fmt.Errorf("%w: api_path_prefix contains disallowed characters", ErrBadCustomEngine)
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: api_path_prefix must not contain ..", ErrBadCustomEngine)
		}
	}
	return nil
}

func normPrefix(p string) string {
	p = strings.TrimRight(strings.TrimSpace(p), "/")
	if p == "" {
		return DefaultAPIPathPrefix
	}
	return p
}

// ValidateCustomEngine cleans and validates one user-defined engine.
func ValidateCustomEngine(c CustomEngine) (CustomEngine, error) {
	out := c
	var err error
	if out.Name, err = cleanText(c.Name, maxNameLen); err != nil {
		return CustomEngine{}, err
	}
	out.ID = strings.ToLower(strings.TrimSpace(c.ID))
	if out.ID == "" {
		out.ID = SlugID(out.Name)
	}
	if !customIDRe.MatchString(out.ID) {
		return CustomEngine{}, fmt.Errorf("%w: id must be 1-40 lowercase letters, digits, hyphens or underscores", ErrBadCustomEngine)
	}
	if IsBuiltin(out.ID) || aliases[out.ID] != "" {
		return CustomEngine{}, fmt.Errorf("%w: id %q is a built-in engine name", ErrBadCustomEngine, out.ID)
	}
	if out.Name == "" {
		out.Name = out.ID
	}
	out.Endpoint = strings.TrimRight(strings.TrimSpace(c.Endpoint), "/")
	if out.Endpoint == "" {
		return CustomEngine{}, fmt.Errorf("%w: endpoint is required", ErrBadCustomEngine)
	}
	if err := ValidateLoopbackEndpoint(out.Endpoint); err != nil {
		return CustomEngine{}, fmt.Errorf("%w: %v", ErrBadCustomEngine, err)
	}
	if err := ValidateAPIPathPrefix(c.APIPathPrefix); err != nil {
		return CustomEngine{}, err
	}
	out.APIPathPrefix = normPrefix(c.APIPathPrefix)
	if out.Notes, err = cleanText(c.Notes, maxNotesLen); err != nil {
		return CustomEngine{}, err
	}
	return out, nil
}

func (c CustomEngine) engine(source string) Engine {
	desc := "User-defined OpenAI-compatible local engine."
	if c.Notes != "" {
		desc = c.Notes
	}
	return Engine{
		ID: c.ID, Name: c.Name, Description: desc, DefaultEndpoint: c.Endpoint,
		API: "openai-compatible", APIPathPrefix: normPrefix(c.APIPathPrefix),
		Custom: true, Source: source, Notes: c.Notes,
	}
}

// loadDropins reads <dir>/custom/*.json. Each file holds one custom engine
// object. Invalid files are skipped and reported, never fatal.
func loadDropins(dir string) ([]CustomEngine, []string) {
	out := []CustomEngine{}
	problems := []string{}
	if dir == "" {
		return out, problems
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "custom", "*.json"))
	sort.Strings(matches)
	seen := map[string]bool{}
	for _, path := range matches {
		name := filepath.Base(path)
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxDropinBytes {
			problems = append(problems, name+": not a small regular file")
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			problems = append(problems, name+": unreadable")
			continue
		}
		var c CustomEngine
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			problems = append(problems, name+": not a valid custom engine JSON object")
			continue
		}
		v, err := ValidateCustomEngine(c)
		if err != nil {
			problems = append(problems, name+": "+strings.TrimPrefix(err.Error(), "engines: "))
			continue
		}
		if seen[v.ID] {
			problems = append(problems, name+": duplicate id "+v.ID)
			continue
		}
		seen[v.ID] = true
		out = append(out, v)
	}
	return out, problems
}
