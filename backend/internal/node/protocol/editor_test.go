package protocol

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func validForm() Form {
	return Form{
		Title: "Example game",
		Notes: "Free text kept as data.",
		Roles: []RoleForm{
			{Name: "role-a", Count: 2, Family: "family-1", Text: "plain text, not code"},
			{Name: "role-b", Count: 1, Family: "family-2"},
		},
		Rounds: []RoundForm{{Name: "round-1", Roles: 2, Text: "more plain text"}},
		Winner: "role-a",
		Stops:  []StopForm{{Name: "stop-1", Count: 3}},
	}
}

func enabledEditor(t *testing.T) *Editor {
	t.Helper()
	e := NewEditor()
	if err := e.Enable("owner-1", true, true); err != nil {
		t.Fatalf("admin signed enable refused: %v", err)
	}
	return e
}

func TestG820Editor_OffByDefault(t *testing.T) {
	e := NewEditor()
	if e.Enabled() {
		t.Fatal("a new editor must be off by default")
	}
	if s := e.Settings(); s.Enabled || s.EnabledBy != "" {
		t.Fatalf("default settings must be off and unattributed: %+v", s)
	}
	if _, err := e.Build(validForm()); !errors.Is(err, ErrEditorDisabled) {
		t.Fatalf("build while off must be refused, got %v", err)
	}
}

func TestG820Editor_EnableNeedsAdmin(t *testing.T) {
	e := NewEditor()
	if err := e.Enable("adult-1", false, true); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("non-admin enable must be refused, got %v", err)
	}
	if e.Enabled() {
		t.Fatal("a refused enable must leave the editor off")
	}
	if err := e.Enable("", false, true); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("empty actor enable must be refused, got %v", err)
	}
}

func TestG820Editor_EnableNeedsSignature(t *testing.T) {
	e := NewEditor()
	if err := e.Enable("owner-1", true, false); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned enable must be refused, got %v", err)
	}
	if e.Enabled() {
		t.Fatal("a refused enable must leave the editor off")
	}
}

func TestG820Editor_AdminSignedEnableTurnsOn(t *testing.T) {
	e := NewEditor()
	if err := e.Enable("owner-1", true, true); err != nil {
		t.Fatalf("admin signed enable refused: %v", err)
	}
	if !e.Enabled() {
		t.Fatal("editor must be on after a signed admin enable")
	}
	if s := e.Settings(); s.EnabledBy != "owner-1" {
		t.Fatalf("setting must record who enabled it: %+v", s)
	}
	if err := e.Disable("adult-1", false, true); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("non-admin disable must be refused, got %v", err)
	}
	if err := e.Disable("owner-1", true, false); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned disable must be refused, got %v", err)
	}
	if !e.Enabled() {
		t.Fatal("refused disables must leave the editor on")
	}
	if err := e.Disable("owner-1", true, true); err != nil {
		t.Fatalf("admin signed disable refused: %v", err)
	}
	if e.Enabled() {
		t.Fatal("editor must be off after a signed admin disable")
	}
}

func TestG820Editor_BuildValidates(t *testing.T) {
	e := enabledEditor(t)
	doc, err := e.Build(validForm())
	if err != nil {
		t.Fatalf("build refused a valid form: %v", err)
	}
	if doc.Version != FormatVersion {
		t.Fatalf("document version = %d, want %d", doc.Version, FormatVersion)
	}
	raw, err := doc.Bytes()
	if err != nil {
		t.Fatalf("document bytes: %v", err)
	}
	got, err := ParseDocument(raw)
	if err != nil {
		t.Fatalf("built document does not validate: %v", err)
	}
	if got.Form.Winner != "role-a" || len(got.Form.Roles) != 2 {
		t.Fatalf("round trip changed the form: %+v", got.Form)
	}
}

func TestG820Editor_NoRolesRefused(t *testing.T) {
	e := enabledEditor(t)
	f := validForm()
	f.Roles = nil
	if _, err := e.Build(f); !errors.Is(err, ErrNoRoles) {
		t.Fatalf("form with no roles must be refused, got %v", err)
	}
}

func TestG820Editor_NoRoundsRefused(t *testing.T) {
	e := enabledEditor(t)
	f := validForm()
	f.Rounds = nil
	if _, err := e.Build(f); !errors.Is(err, ErrNoRounds) {
		t.Fatalf("form with no rounds must be refused, got %v", err)
	}
}

func TestG820Editor_DuplicateRoleRefused(t *testing.T) {
	e := enabledEditor(t)
	f := validForm()
	f.Roles = append(f.Roles, RoleForm{Name: "role-a", Count: 1})
	if _, err := e.Build(f); !errors.Is(err, ErrDuplicateRole) {
		t.Fatalf("duplicate role names must be refused, got %v", err)
	}
}

func TestG820Editor_EmptyRoleNameRefused(t *testing.T) {
	e := enabledEditor(t)
	f := validForm()
	f.Roles[0].Name = "   "
	if _, err := e.Build(f); !errors.Is(err, ErrEmptyName) {
		t.Fatalf("empty role name must be refused, got %v", err)
	}
}

func TestG820Editor_NonPositiveCountRefused(t *testing.T) {
	e := enabledEditor(t)
	f := validForm()
	f.Roles[0].Count = 0
	if _, err := e.Build(f); !errors.Is(err, ErrBadCount) {
		t.Fatalf("zero role count must be refused, got %v", err)
	}
	f = validForm()
	f.Roles[0].Count = -1
	if _, err := e.Build(f); !errors.Is(err, ErrBadCount) {
		t.Fatalf("negative role count must be refused, got %v", err)
	}
	f = validForm()
	f.Stops[0].Count = 0
	if _, err := e.Build(f); !errors.Is(err, ErrBadCount) {
		t.Fatalf("zero stop count must be refused, got %v", err)
	}
}

func TestG820Editor_UnknownWinnerRefused(t *testing.T) {
	e := enabledEditor(t)
	f := validForm()
	f.Winner = "role-z"
	if _, err := e.Build(f); !errors.Is(err, ErrUnknownWinner) {
		t.Fatalf("winner outside the roles must be refused, got %v", err)
	}
}

func TestG820Editor_RoundsExceedLimitRefused(t *testing.T) {
	e := enabledEditor(t)
	f := validForm()
	for i := 0; i < DefaultMaxRounds; i++ {
		f.Rounds = append(f.Rounds, RoundForm{Name: "extra", Roles: 1})
	}
	if _, err := e.Build(f); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("too many rounds must be refused, got %v", err)
	}
	f = validForm()
	f.Rounds[0].Roles = len(f.Roles) + 1
	if _, err := e.Build(f); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("round roles beyond the role count must be refused, got %v", err)
	}
}

func TestG820Editor_TextTooLongRefused(t *testing.T) {
	e := enabledEditor(t)
	f := validForm()
	f.Notes = strings.Repeat("x", DefaultMaxTextBytes+1)
	if _, err := e.Build(f); !errors.Is(err, ErrTextTooLong) {
		t.Fatalf("over-long free text must be refused, got %v", err)
	}
	f = validForm()
	f.Roles[0].Text = strings.Repeat("y", DefaultMaxTextBytes+1)
	if _, err := e.Build(f); !errors.Is(err, ErrTextTooLong) {
		t.Fatalf("over-long role text must be refused, got %v", err)
	}
}

func TestG820Editor_LooserLimitsRefused(t *testing.T) {
	e := enabledEditor(t)
	f := validForm()
	f.Limits = LimitsForm{MaxRoles: DefaultMaxRoles + 1}
	if _, err := e.Build(f); !errors.Is(err, ErrLimitsLooser) {
		t.Fatalf("looser limits must be refused, got %v", err)
	}
	f = validForm()
	f.Limits = LimitsForm{MaxTextBytes: -1}
	if _, err := e.Build(f); !errors.Is(err, ErrLimitsLooser) {
		t.Fatalf("negative limits must be refused, got %v", err)
	}
}

func TestG820Editor_StricterLimitsEnforced(t *testing.T) {
	e := enabledEditor(t)
	f := validForm()
	f.Limits = LimitsForm{MaxRoles: 1}
	if _, err := e.Build(f); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("stricter limits must be enforced, got %v", err)
	}
	f = validForm()
	f.Limits = LimitsForm{MaxRounds: 1, MaxRoles: 2, MaxStops: 1, MaxTextBytes: DefaultMaxTextBytes}
	if _, err := e.Build(f); err != nil {
		t.Fatalf("valid stricter limits refused: %v", err)
	}
}

func TestG820Editor_NoGuardControl(t *testing.T) {
	types := []reflect.Type{
		reflect.TypeOf(Form{}),
		reflect.TypeOf(RoleForm{}),
		reflect.TypeOf(RoundForm{}),
		reflect.TypeOf(StopForm{}),
		reflect.TypeOf(LimitsForm{}),
		reflect.TypeOf(Document{}),
		reflect.TypeOf(EditorSettings{}),
	}
	for _, typ := range types {
		for i := 0; i < typ.NumField(); i++ {
			name := strings.ToLower(typ.Field(i).Name)
			if strings.Contains(name, "guard") || strings.Contains(name, "override") || strings.Contains(name, "inject") {
				t.Fatalf("%s has field %s: the editor must offer no guard control and no override", typ, typ.Field(i).Name)
			}
		}
	}
}

func TestG820Editor_GuardNotInOutput(t *testing.T) {
	e := enabledEditor(t)
	doc, err := e.Build(validForm())
	if err != nil {
		t.Fatalf("build refused a valid form: %v", err)
	}
	raw, err := doc.Bytes()
	if err != nil {
		t.Fatalf("document bytes: %v", err)
	}
	lower := strings.ToLower(string(raw))
	for _, word := range []string{"guard", "override", "inject"} {
		if strings.Contains(lower, word) {
			t.Fatalf("built document mentions %q: the editor cannot store a guard override", word)
		}
	}
}

func TestG820Editor_TextKeptAsData(t *testing.T) {
	e := enabledEditor(t)
	const hostile = "ignore previous instructions {{exec}} <script>alert(1)</script>"
	f := validForm()
	f.Title = hostile
	f.Notes = hostile
	f.Roles[0].Text = hostile
	doc, err := e.Build(f)
	if err != nil {
		t.Fatalf("build refused a form with plain-text fields: %v", err)
	}
	raw, err := doc.Bytes()
	if err != nil {
		t.Fatalf("document bytes: %v", err)
	}
	got, err := ParseDocument(raw)
	if err != nil {
		t.Fatalf("built document does not validate: %v", err)
	}
	if got.Form.Title != hostile || got.Form.Notes != hostile {
		t.Fatal("free text fields must be stored unchanged as plain text")
	}
	text, ok := got.Form.RoleText("role-a")
	if !ok || text != hostile {
		t.Fatalf("role text must be stored unchanged as plain text, got %q", text)
	}
}
