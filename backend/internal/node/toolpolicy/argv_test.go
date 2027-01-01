// G5-02: tests for argument canonicalization. Every refusal rule has its own
// negative test, and a table of hostile inputs covers the fuzz-style cases the
// brief names. Synthetic data only; no file system, no clock.
package toolpolicy

import (
	"errors"
	"strings"
	"testing"
)

const testRoot = "workspace"

func pathFlag() FlagSpec {
	return FlagSpec{Name: "--out", Kind: FlagKindPath}
}

func enumFlag() FlagSpec {
	return FlagSpec{Name: "--mode", Kind: FlagKindEnum, Values: []string{"fast", "slow"}}
}

func intFlag() FlagSpec {
	return FlagSpec{Name: "--depth", Kind: FlagKindInt, Min: 1, Max: 10}
}

func singleUseFlag() FlagSpec {
	return FlagSpec{Name: "--once", Kind: FlagKindEnum, Values: []string{"a", "b"}, SingleUse: true}
}

// mustCanon runs CanonicalizeArgv and fails the test on any error.
func mustCanon(t *testing.T, schema ToolSchema, raw []string) (Call, []string) {
	t.Helper()
	call, argv, err := CanonicalizeArgv(schema, raw, testRoot)
	if err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	return call, argv
}

func TestG5Argv_ShellToolRefused(t *testing.T) {
	schema := ToolSchema{Name: "run", Shell: true}
	_, err := Canonicalize(schema, []string{"ls"}, testRoot)
	if !errors.Is(err, ErrShellTool) {
		t.Fatalf("shell tool: want ErrShellTool, got %v", err)
	}
}

func TestG5Argv_SingleStringNotArgv(t *testing.T) {
	schema := ToolSchema{Name: "run"}
	_, err := Canonicalize(schema, []string{"ls -la"}, testRoot)
	if !errors.Is(err, ErrNotArgv) {
		t.Fatalf("single string: want ErrNotArgv, got %v", err)
	}
}

func TestG5Argv_EmptyArgvRefused(t *testing.T) {
	schema := ToolSchema{Name: "run"}
	_, err := Canonicalize(schema, nil, testRoot)
	if !errors.Is(err, ErrEmptyArgv) {
		t.Fatalf("empty argv: want ErrEmptyArgv, got %v", err)
	}
}

func TestG5Argv_UnknownFlagRefused(t *testing.T) {
	schema := ToolSchema{Name: "run", Flags: []FlagSpec{pathFlag()}}
	_, err := Canonicalize(schema, []string{"--nope", "x"}, testRoot)
	if !errors.Is(err, ErrUnknownFlag) {
		t.Fatalf("unknown flag: want ErrUnknownFlag, got %v", err)
	}
}

func TestG5Argv_PositionalDashRefusedUnlessDeclared(t *testing.T) {
	schema := ToolSchema{Name: "run", Flags: []FlagSpec{pathFlag()}}
	// A leading-dash argument that is not declared literally is refused.
	if _, err := Canonicalize(schema, []string{"-v"}, testRoot); !errors.Is(err, ErrUnknownFlag) {
		t.Fatalf("undeclared dash arg: want ErrUnknownFlag, got %v", err)
	}
	// A declared flag is accepted.
	_, argv := mustCanon(t, schema, []string{"--out", "notes/a.txt"})
	if len(argv) != 2 || argv[0] != "--out" || argv[1] != "notes/a.txt" {
		t.Fatalf("declared flag: unexpected argv %v", argv)
	}
}

func TestG5Argv_DuplicateSingleUseFlagRefused(t *testing.T) {
	schema := ToolSchema{Name: "run", Flags: []FlagSpec{singleUseFlag()}}
	_, err := Canonicalize(schema, []string{"--once", "a", "--once", "b"}, testRoot)
	if !errors.Is(err, ErrDuplicateFlag) {
		t.Fatalf("duplicate single-use flag: want ErrDuplicateFlag, got %v", err)
	}
}

func TestG5Argv_EnumFlagValidated(t *testing.T) {
	schema := ToolSchema{Name: "run", Flags: []FlagSpec{enumFlag()}}
	if _, err := Canonicalize(schema, []string{"--mode", "turbo"}, testRoot); !errors.Is(err, ErrBadFlagValue) {
		t.Fatalf("bad enum: want ErrBadFlagValue, got %v", err)
	}
	_, argv := mustCanon(t, schema, []string{"--mode", "fast"})
	if len(argv) != 2 || argv[1] != "fast" {
		t.Fatalf("good enum: unexpected argv %v", argv)
	}
}

func TestG5Argv_IntRangeValidated(t *testing.T) {
	schema := ToolSchema{Name: "run", Flags: []FlagSpec{intFlag()}}
	for _, bad := range []string{"0", "11", "-1", "abc"} {
		if _, err := Canonicalize(schema, []string{"--depth", bad}, testRoot); !errors.Is(err, ErrBadFlagValue) {
			t.Fatalf("bad int %q: want ErrBadFlagValue, got %v", bad, err)
		}
	}
	_, argv := mustCanon(t, schema, []string{"--depth", "5"})
	if len(argv) != 2 || argv[1] != "5" {
		t.Fatalf("good int: unexpected argv %v", argv)
	}
}

func TestG5Argv_MissingFlagValueRefused(t *testing.T) {
	schema := ToolSchema{Name: "run", Flags: []FlagSpec{pathFlag()}}
	_, err := Canonicalize(schema, []string{"--out"}, testRoot)
	if !errors.Is(err, ErrMissingFlagValue) {
		t.Fatalf("missing value: want ErrMissingFlagValue, got %v", err)
	}
}

func TestG5Argv_PathEscapeRefused(t *testing.T) {
	schema := ToolSchema{Name: "run", Flags: []FlagSpec{pathFlag()}}
	cases := [][]string{
		{"--out", "../../etc/passwd"},
		{"--out", "/etc/passwd"},
		{"--out", "notes/../../outside"},
		{"notes/../../../outside"},
	}
	for _, raw := range cases {
		if _, err := Canonicalize(schema, raw, testRoot); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("escape %v: want ErrPathEscape, got %v", raw, err)
		}
	}
}

func TestG5Argv_PathUnderRootAcceptedAndCleaned(t *testing.T) {
	schema := ToolSchema{Name: "run", Flags: []FlagSpec{pathFlag()}}
	call, _ := mustCanon(t, schema, []string{"--out", "notes/./a.txt"})
	if len(call.WritesPaths) != 1 || call.WritesPaths[0] != "notes/a.txt" {
		t.Fatalf("under root: want cleaned notes/a.txt, got %v", call.WritesPaths)
	}
	if call.VCS {
		t.Fatal("under root: a plain path must not set VCS")
	}
}

func TestG5Argv_VCSPathFlagged(t *testing.T) {
	schema := ToolSchema{Name: "run", Flags: []FlagSpec{pathFlag()}}
	call, _ := mustCanon(t, schema, []string{"--out", "repo/.git/config"})
	if !call.VCS {
		t.Fatal("vcs path: want VCS true")
	}
	found := false
	for _, p := range call.WritesPaths {
		if p == "repo/.git/config" {
			found = true
		}
	}
	if !found {
		t.Fatalf("vcs path: want WritesPaths to include the vcs path, got %v", call.WritesPaths)
	}
}

func TestG5Argv_PipelineRefused(t *testing.T) {
	schema := ToolSchema{Name: "run"}
	_, err := Canonicalize(schema, []string{"cat", "a", "|", "grep", "b"}, testRoot)
	if !errors.Is(err, ErrPipeline) {
		t.Fatalf("pipeline: want ErrPipeline, got %v", err)
	}
}

func TestG5Argv_NULRefused(t *testing.T) {
	schema := ToolSchema{Name: "run"}
	_, err := Canonicalize(schema, []string{"ok\x00bad"}, testRoot)
	if !errors.Is(err, ErrNUL) {
		t.Fatalf("NUL: want ErrNUL, got %v", err)
	}
}

func TestG5Argv_TooLongArgRefused(t *testing.T) {
	schema := ToolSchema{Name: "run"}
	long := strings.Repeat("a", MaxArgBytes+1)
	if _, err := Canonicalize(schema, []string{long}, testRoot); !errors.Is(err, ErrTooLongArg) {
		t.Fatalf("long arg: want ErrTooLongArg, got %v", err)
	}
	// Exactly at the cap is accepted.
	atCap := strings.Repeat("a", MaxArgBytes)
	if _, err := Canonicalize(schema, []string{atCap}, testRoot); err != nil {
		t.Fatalf("arg at cap: unexpected error %v", err)
	}
}

func TestG5Argv_TooManyArgsRefused(t *testing.T) {
	schema := ToolSchema{Name: "run"}
	raw := make([]string, MaxArgs+1)
	for i := range raw {
		raw[i] = "a"
	}
	if _, err := Canonicalize(schema, raw, testRoot); !errors.Is(err, ErrTooManyArgs) {
		t.Fatalf("too many args: want ErrTooManyArgs, got %v", err)
	}
}

func TestG5Argv_EndOfOptionsMarkerInserted(t *testing.T) {
	schema := ToolSchema{Name: "run", Flags: []FlagSpec{enumFlag()}}
	_, argv := mustCanon(t, schema, []string{"--mode", "fast", "--", "-weird", "file"})
	want := []string{"--mode", "fast", "--", "-weird", "file"}
	if len(argv) != len(want) {
		t.Fatalf("end of options: want %v, got %v", want, argv)
	}
	for i := range want {
		if argv[i] != want[i] {
			t.Fatalf("end of options: want %v, got %v", want, argv)
		}
	}
}

func TestG5Argv_ShellMetacharsArePlainBytes(t *testing.T) {
	schema := ToolSchema{Name: "run"}
	// Metacharacters are not interpreted: they are ordinary bytes of a path.
	_, argv := mustCanon(t, schema, []string{"prog", "a;b|c", "d&&e"})
	if len(argv) != 4 || argv[2] != "a;b|c" || argv[3] != "d&&e" {
		t.Fatalf("metachars: want plain bytes preserved, got %v", argv)
	}
}

func TestG5Argv_EnvIgnored(t *testing.T) {
	schema := ToolSchema{Name: "run", Env: []string{"HOME", "PATH"}}
	call, _ := mustCanon(t, schema, []string{"prog"})
	if call.Tool != "run" {
		t.Fatalf("env ignored: want tool run, got %q", call.Tool)
	}
}

func TestG5Argv_URLPathRefused(t *testing.T) {
	schema := ToolSchema{Name: "run", Flags: []FlagSpec{pathFlag()}}
	_, err := Canonicalize(schema, []string{"--out", "http://example.com/x"}, testRoot)
	if !errors.Is(err, ErrPathURL) {
		t.Fatalf("url path: want ErrPathURL, got %v", err)
	}
}

// TestG5Argv_HostileTable is the fuzz-style table: at least 20 hostile inputs,
// each with the outcome the rules require.
func TestG5Argv_HostileTable(t *testing.T) {
	pathSchema := ToolSchema{Name: "run", Flags: []FlagSpec{pathFlag(), enumFlag(), intFlag()}}
	cases := []struct {
		name   string
		schema ToolSchema
		raw    []string
		want   error
	}{
		{"leading dash undeclared", pathSchema, []string{"-x"}, ErrUnknownFlag},
		{"leading dash declared flag ok", pathSchema, []string{"--out", "a"}, nil},
		{"double dash alone", pathSchema, []string{"--"}, nil},
		{"double dash then path", pathSchema, []string{"--", "a"}, nil},
		{"embedded nul", pathSchema, []string{"a\x00b"}, ErrNUL},
		{"nul in flag value", pathSchema, []string{"--out", "a\x00b"}, ErrNUL},
		{"very long arg", pathSchema, []string{strings.Repeat("x", MaxArgBytes+1)}, ErrTooLongArg},
		{"too many args", pathSchema, append(make([]string, MaxArgs+1), "a"), ErrTooManyArgs},
		{"dot dot escape", pathSchema, []string{"--out", "../outside"}, ErrPathEscape},
		{"dot dot middle escape", pathSchema, []string{"--out", "a/../../outside"}, ErrPathEscape},
		{"absolute outside", pathSchema, []string{"--out", "/etc/passwd"}, ErrPathEscape},
		{"scheme relative outside", pathSchema, []string{"--out", "//example.com/x"}, ErrPathEscape},
		{"unicode lookalike dots stay under root", pathSchema, []string{"--out", "\u2025\u2025/a"}, nil},
		{"backslash path stays under root", pathSchema, []string{"--out", "a\\..\\b"}, nil},
		{"url to path flag", pathSchema, []string{"--out", "http://example.com/x"}, ErrPathURL},
		{"pipe stage", pathSchema, []string{"a", "|", "b"}, ErrPipeline},
		{"pipe inside token is plain", pathSchema, []string{"a|b"}, nil},
		{"empty path", pathSchema, []string{"--out", ""}, ErrEmptyPath},
		{"enum bad", pathSchema, []string{"--mode", "nope"}, ErrBadFlagValue},
		{"enum good", pathSchema, []string{"--mode", "fast"}, nil},
		{"int low", pathSchema, []string{"--depth", "0"}, ErrBadFlagValue},
		{"int high", pathSchema, []string{"--depth", "11"}, ErrBadFlagValue},
		{"int good", pathSchema, []string{"--depth", "3"}, nil},
		{"shell tool", ToolSchema{Name: "run", Shell: true}, []string{"a"}, ErrShellTool},
		{"single string command", pathSchema, []string{"ls -la"}, ErrNotArgv},
		{"empty argv", pathSchema, nil, ErrEmptyArgv},
		{"flag value looks like flag", pathSchema, []string{"--out", "--mode"}, nil},
		{"path equal to root", pathSchema, []string{"--out", "."}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Canonicalize(tc.schema, tc.raw, testRoot)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("want accepted, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}
