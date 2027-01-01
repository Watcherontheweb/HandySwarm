// G5-02: argument canonicalization. Canonicalize turns a raw argv array into a
// Call that the node may execute directly, never through a shell. It is pure:
// no file system access, no clock, no environment. Paths are cleaned
// lexically only; the runner opens them with os.Root later.
//
// Rules (plan 6.1, 6.3):
//
//   - argv arrays only. A single string holding a space-separated command is
//     not an argv and is refused.
//   - a tool whose schema marks it "shell" is refused outright.
//   - shell metacharacters are not interpreted; they are plain bytes.
//   - an argument that begins with a dash is a flag and must be declared
//     literally by the schema; unknown flags are refused. The end-of-options
//     marker is inserted before positional paths in the canonical argv.
//   - flag values are validated against the declared kind (path, enum, int
//     range); duplicated single-use flags are refused.
//   - paths are cleaned lexically and must stay under the root: no ".."
//     escape, no absolute path outside, no symlink resolution here.
//   - a path under a version-control directory sets Call.VCS and is included
//     in Call.WritesPaths so G5-01 rates it high.
//   - a pipeline is not accepted: each pipe stage must arrive as its own call.
//   - environment variables in the schema are ignored; the runner owns the
//     environment.
//
// ToolSchema, FlagSpec and the flag kinds live in this file: schema.go is not
// an owned path of this slice, so nothing here depends on it. If a later slice
// lands ToolSchema in schema.go, this copy is deleted and this file imports it.
package toolpolicy

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// FlagKind is the declared kind of a flag value.
type FlagKind string

const (
	FlagKindPath FlagKind = "path"
	FlagKindEnum FlagKind = "enum"
	FlagKindInt  FlagKind = "int"
)

// FlagSpec declares one flag a tool accepts, exactly as it must be spelled.
type FlagSpec struct {
	Name      string
	Kind      FlagKind
	Values    []string
	Min       int64
	Max       int64
	SingleUse bool
}

// ToolSchema is what a tool declares about its own argv. Env is listed for the
// record only: Canonicalize ignores it, because the runner owns the environment.
type ToolSchema struct {
	Name  string
	Shell bool
	Flags []FlagSpec
	Env   []string
}

// Caps on one call.
const (
	MaxArgBytes = 4096
	MaxArgs     = 256
)

// Refusals of the canonicalization rules. Every rule has its own sentinel so a
// caller can tell them apart without matching text.
var (
	ErrEmptyArgv        = errors.New("toolpolicy: an argv needs at least one argument")
	ErrNotArgv          = errors.New("toolpolicy: a single space-separated string is not an argv")
	ErrShellTool        = errors.New("toolpolicy: a tool marked shell is refused")
	ErrUnknownFlag      = errors.New("toolpolicy: unknown flag")
	ErrDuplicateFlag    = errors.New("toolpolicy: single-use flag repeated")
	ErrMissingFlagValue = errors.New("toolpolicy: flag is missing its value")
	ErrBadFlagValue     = errors.New("toolpolicy: flag value does not match the schema")
	ErrEmptyPath        = errors.New("toolpolicy: empty path")
	ErrPathEscape       = errors.New("toolpolicy: path escapes the root")
	ErrPathURL          = errors.New("toolpolicy: a path is not a URL")
	ErrPipeline         = errors.New("toolpolicy: a pipeline is not accepted; each stage is its own call")
	ErrNUL              = errors.New("toolpolicy: embedded NUL byte")
	ErrTooLongArg       = errors.New("toolpolicy: argument is too long")
	ErrTooManyArgs      = errors.New("toolpolicy: too many arguments")
)

// vcsDirs are the directory names that mark a path as living under version
// control. A path with one of these as a segment is flagged.
var vcsDirs = map[string]bool{
	".git": true,
	".svn": true,
	".hg":  true,
}

// Canonicalize validates raw against schema and returns the Call to execute.
// root is the directory every path must stay under; it is compared lexically.
//
// The canonical argv itself is not a field of Call (Call is owned by risk.go,
// landed in G5-01, and this slice adds no field to it). Callers that need the
// argv to exec use CanonicalizeArgv, which returns both.
func Canonicalize(schema ToolSchema, raw []string, root string) (Call, error) {
	call, _, err := CanonicalizeArgv(schema, raw, root)
	return call, err
}

// CanonicalizeArgv is Canonicalize plus the canonical argv: the declared flags
// in the order they arrived, then the end-of-options marker, then the cleaned
// positional paths. The runner executes exactly this argv, directly, with no
// shell.
func CanonicalizeArgv(schema ToolSchema, raw []string, root string) (Call, []string, error) {
	if schema.Shell {
		return Call{}, nil, ErrShellTool
	}
	if len(raw) == 0 {
		return Call{}, nil, ErrEmptyArgv
	}
	if len(raw) == 1 && strings.Contains(raw[0], " ") {
		return Call{}, nil, ErrNotArgv
	}
	if len(raw) > MaxArgs {
		return Call{}, nil, ErrTooManyArgs
	}
	for _, a := range raw {
		if len(a) > MaxArgBytes {
			return Call{}, nil, ErrTooLongArg
		}
		if strings.ContainsRune(a, 0) {
			return Call{}, nil, ErrNUL
		}
	}
	for _, a := range raw {
		if a == "|" {
			return Call{}, nil, ErrPipeline
		}
	}

	base := filepath.Clean(root)
	var flags, positionals, paths []string
	vcs := false
	seen := map[string]int{}
	endOfOptions := false

	for i := 0; i < len(raw); i++ {
		a := raw[i]
		if !endOfOptions && a == "--" {
			endOfOptions = true
			continue
		}
		if !endOfOptions && strings.HasPrefix(a, "-") && a != "-" {
			spec, ok := findFlag(schema.Flags, a)
			if !ok {
				return Call{}, nil, fmt.Errorf("%w: %s", ErrUnknownFlag, a)
			}
			seen[a]++
			if spec.SingleUse && seen[a] > 1 {
				return Call{}, nil, fmt.Errorf("%w: %s", ErrDuplicateFlag, a)
			}
			if i+1 >= len(raw) {
				return Call{}, nil, fmt.Errorf("%w: %s", ErrMissingFlagValue, a)
			}
			val := raw[i+1]
			switch spec.Kind {
			case FlagKindPath:
				clean, err := cleanUnderRoot(base, val)
				if err != nil {
					return Call{}, nil, err
				}
				paths = append(paths, clean)
				if underVCS(clean) {
					vcs = true
				}
			case FlagKindEnum:
				if !containsString(spec.Values, val) {
					return Call{}, nil, fmt.Errorf("%w: %s", ErrBadFlagValue, a)
				}
			case FlagKindInt:
				n, err := strconv.ParseInt(val, 10, 64)
				if err != nil || n < spec.Min || n > spec.Max {
					return Call{}, nil, fmt.Errorf("%w: %s", ErrBadFlagValue, a)
				}
			default:
				return Call{}, nil, fmt.Errorf("%w: %s", ErrBadFlagValue, a)
			}
			flags = append(flags, a, val)
			i++
			continue
		}
		// A positional argument: a path, cleaned lexically and kept under the
		// root. After "--" even a leading dash is a plain positional.
		clean, err := cleanUnderRoot(base, a)
		if err != nil {
			return Call{}, nil, err
		}
		paths = append(paths, clean)
		if underVCS(clean) {
			vcs = true
		}
		positionals = append(positionals, clean)
	}

	out := make([]string, 0, len(flags)+len(positionals)+1)
	out = append(out, flags...)
	if len(positionals) > 0 {
		// The end-of-options marker is inserted before positional paths so a
		// path that looks like a flag is never read as one.
		out = append(out, "--")
		out = append(out, positionals...)
	}

	return Call{
		Tool:        schema.Name,
		WritesPaths: paths,
		VCS:         vcs,
	}, out, nil
}

// cleanUnderRoot cleans p lexically and refuses it unless it stays under base.
// No symlink is resolved: this is a lexical check only.
func cleanUnderRoot(base, p string) (string, error) {
	if p == "" {
		return "", ErrEmptyPath
	}
	if strings.Contains(p, "://") {
		return "", ErrPathURL
	}
	clean := filepath.Clean(p)
	if filepath.IsAbs(clean) {
		rel, err := filepath.Rel(base, clean)
		if err != nil {
			return "", ErrPathEscape
		}
		if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return "", ErrPathEscape
		}
		clean = rel
	}
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", ErrPathEscape
	}
	return clean, nil
}

// underVCS reports whether a cleaned path has a version-control directory as
// one of its segments.
func underVCS(clean string) bool {
	for _, seg := range strings.Split(clean, string(filepath.Separator)) {
		if vcsDirs[seg] {
			return true
		}
	}
	return false
}

func findFlag(flags []FlagSpec, name string) (FlagSpec, bool) {
	for _, f := range flags {
		if f.Name == name {
			return f, true
		}
	}
	return FlagSpec{}, false
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
