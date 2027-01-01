package seed

import (
	"reflect"
	"testing"
)

func TestG3Seed_LoadReturnsFullCatalogue(t *testing.T) {
	d := Load()
	if len(d.Perms) == 0 {
		t.Fatal("Load: perms catalogue is empty")
	}
	if len(d.Templates) == 0 {
		t.Fatal("Load: template list is empty")
	}
	if len(d.Users) == 0 {
		t.Fatal("Load: users list is empty")
	}
	if len(d.Guilds) == 0 {
		t.Fatal("Load: guild list is empty")
	}
}

func TestG3Seed_LoadIsDeterministic(t *testing.T) {
	a := Load()
	b := Load()
	if !reflect.DeepEqual(a, b) {
		t.Fatal("Load: two loads of the same embedded seed differ")
	}
}

func TestG3Seed_LoadReturnsFreshCopy(t *testing.T) {
	first := Load()
	if len(first.Templates) > 0 {
		first.Templates[0].Name = "mutated"
	}
	if len(first.Perms) > 0 {
		first.Perms[0].Label = "mutated"
	}
	second := Load()
	if len(second.Templates) > 0 && second.Templates[0].Name == "mutated" {
		t.Fatal("Load: mutating one copy changed the next load")
	}
	if len(second.Perms) > 0 && second.Perms[0].Label == "mutated" {
		t.Fatal("Load: mutating one copy changed the next load")
	}
}

func TestG3Seed_PermKeysAreUnique(t *testing.T) {
	d := Load()
	seen := map[string]bool{}
	for _, p := range d.Perms {
		if p.Key == "" {
			t.Fatal("Load: a permission has an empty key")
		}
		if seen[p.Key] {
			t.Fatalf("Load: duplicate permission key %q", p.Key)
		}
		seen[p.Key] = true
	}
}

func TestG3Seed_PermBitsAreUnique(t *testing.T) {
	d := Load()
	seen := map[uint64]bool{}
	for _, p := range d.Perms {
		if seen[p.Bit] {
			t.Fatalf("Load: duplicate permission bit %d", p.Bit)
		}
		seen[p.Bit] = true
	}
}

func TestG3Seed_TemplateIDsAreUnique(t *testing.T) {
	d := Load()
	seen := map[string]bool{}
	for _, tpl := range d.Templates {
		if tpl.ID == "" {
			t.Fatal("Load: a template has an empty id")
		}
		if seen[tpl.ID] {
			t.Fatalf("Load: duplicate template id %q", tpl.ID)
		}
		seen[tpl.ID] = true
	}
}

func TestG3Seed_RoleKeysAreUniquePerTemplate(t *testing.T) {
	d := Load()
	for _, tpl := range d.Templates {
		seen := map[string]bool{}
		for _, role := range tpl.Roles {
			if role.Key == "" {
				t.Fatalf("Load: template %q has a role with an empty key", tpl.ID)
			}
			if seen[role.Key] {
				t.Fatalf("Load: template %q has duplicate role key %q", tpl.ID, role.Key)
			}
			seen[role.Key] = true
		}
	}
}

func TestG3Seed_TemplateByIDFindsEveryTemplate(t *testing.T) {
	d := Load()
	for _, want := range d.Templates {
		got := d.TemplateByID(want.ID)
		if got == nil {
			t.Fatalf("TemplateByID(%q): not found", want.ID)
		}
		if got.ID != want.ID {
			t.Fatalf("TemplateByID(%q): returned id %q", want.ID, got.ID)
		}
	}
}

func TestG3Seed_TemplateByIDUnknownReturnsNil(t *testing.T) {
	d := Load()
	if got := d.TemplateByID("no-such-template"); got != nil {
		t.Fatalf("TemplateByID: unknown id returned a non-nil template")
	}
}

func TestG3Seed_TemplateByIDOnEmptyDataReturnsNil(t *testing.T) {
	var d Data
	if got := d.TemplateByID("anything"); got != nil {
		t.Fatal("TemplateByID on empty Data returned a non-nil template")
	}
}
