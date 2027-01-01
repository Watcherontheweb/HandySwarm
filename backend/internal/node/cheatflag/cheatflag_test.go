package cheatflag

import (
	"reflect"
	"strings"
	"testing"
)

func TestG3CheatFlag_FlagFromClear(t *testing.T) {
	got, err := Flag(StatusClear, "audit-ref-1")
	if err != nil {
		t.Fatalf("Flag(clear) refused: %v", err)
	}
	if got != StatusFlagged {
		t.Fatalf("Flag(clear) = %q, want %q", got, StatusFlagged)
	}
}

func TestG3CheatFlag_FlagFromClearedByAdmin(t *testing.T) {
	got, err := Flag(StatusClearedByAdmin, "audit-ref-2")
	if err != nil {
		t.Fatalf("Flag(cleared_by_admin) refused: %v", err)
	}
	if got != StatusFlagged {
		t.Fatalf("Flag(cleared_by_admin) = %q, want %q", got, StatusFlagged)
	}
}

func TestG3CheatFlag_FlagRefusedFromFlagged(t *testing.T) {
	if _, err := Flag(StatusFlagged, "audit-ref-3"); err == nil {
		t.Fatal("Flag(flagged) was allowed, want refusal")
	}
}

func TestG3CheatFlag_FlagRefusedFromConfirmedByAdmin(t *testing.T) {
	if _, err := Flag(StatusConfirmedByAdmin, "audit-ref-4"); err == nil {
		t.Fatal("Flag(confirmed_by_admin) was allowed, want refusal")
	}
}

func TestG3CheatFlag_FlagRefusedUnknownStatus(t *testing.T) {
	if _, err := Flag(Status("mystery"), "audit-ref-5"); err == nil {
		t.Fatal("Flag(unknown) was allowed, want refusal")
	}
}

func TestG3CheatFlag_FlagRefusedEmptyEvidence(t *testing.T) {
	if _, err := Flag(StatusClear, ""); err == nil {
		t.Fatal("Flag with empty evidence was allowed, want refusal")
	}
}

func TestG3CheatFlag_AdminClearFromFlagged(t *testing.T) {
	got, err := AdminClear(StatusFlagged, true)
	if err != nil {
		t.Fatalf("AdminClear(flagged, signed) refused: %v", err)
	}
	if got != StatusClearedByAdmin {
		t.Fatalf("AdminClear = %q, want %q", got, StatusClearedByAdmin)
	}
}

func TestG3CheatFlag_AdminConfirmFromFlagged(t *testing.T) {
	got, err := AdminConfirm(StatusFlagged, true)
	if err != nil {
		t.Fatalf("AdminConfirm(flagged, signed) refused: %v", err)
	}
	if got != StatusConfirmedByAdmin {
		t.Fatalf("AdminConfirm = %q, want %q", got, StatusConfirmedByAdmin)
	}
}

func TestG3CheatFlag_AdminClearUnsignedRefused(t *testing.T) {
	if _, err := AdminClear(StatusFlagged, false); err == nil {
		t.Fatal("AdminClear without a signed action was allowed, want refusal")
	}
}

func TestG3CheatFlag_AdminConfirmUnsignedRefused(t *testing.T) {
	if _, err := AdminConfirm(StatusFlagged, false); err == nil {
		t.Fatal("AdminConfirm without a signed action was allowed, want refusal")
	}
}

func TestG3CheatFlag_AdminClearRefusedFromClear(t *testing.T) {
	if _, err := AdminClear(StatusClear, true); err == nil {
		t.Fatal("AdminClear(clear) was allowed, want refusal")
	}
}

func TestG3CheatFlag_AdminClearRefusedFromClearedByAdmin(t *testing.T) {
	if _, err := AdminClear(StatusClearedByAdmin, true); err == nil {
		t.Fatal("AdminClear(cleared_by_admin) was allowed, want refusal")
	}
}

func TestG3CheatFlag_AdminClearRefusedFromConfirmedByAdmin(t *testing.T) {
	if _, err := AdminClear(StatusConfirmedByAdmin, true); err == nil {
		t.Fatal("AdminClear(confirmed_by_admin) was allowed, want refusal")
	}
}

func TestG3CheatFlag_AdminClearRefusedUnknownStatus(t *testing.T) {
	if _, err := AdminClear(Status("mystery"), true); err == nil {
		t.Fatal("AdminClear(unknown) was allowed, want refusal")
	}
}

func TestG3CheatFlag_AdminConfirmRefusedFromClear(t *testing.T) {
	if _, err := AdminConfirm(StatusClear, true); err == nil {
		t.Fatal("AdminConfirm(clear) was allowed, want refusal")
	}
}

func TestG3CheatFlag_AdminConfirmRefusedFromClearedByAdmin(t *testing.T) {
	if _, err := AdminConfirm(StatusClearedByAdmin, true); err == nil {
		t.Fatal("AdminConfirm(cleared_by_admin) was allowed, want refusal")
	}
}

func TestG3CheatFlag_AdminConfirmRefusedFromConfirmedByAdmin(t *testing.T) {
	if _, err := AdminConfirm(StatusConfirmedByAdmin, true); err == nil {
		t.Fatal("AdminConfirm(confirmed_by_admin) was allowed, want refusal")
	}
}

func TestG3CheatFlag_AdminConfirmRefusedUnknownStatus(t *testing.T) {
	if _, err := AdminConfirm(Status("mystery"), true); err == nil {
		t.Fatal("AdminConfirm(unknown) was allowed, want refusal")
	}
}

func TestG3CheatFlag_PenaltyValues(t *testing.T) {
	cases := []struct {
		status Status
		want   float64
	}{
		{StatusClear, 1},
		{StatusClearedByAdmin, 1},
		{StatusFlagged, 0.5},
		{StatusConfirmedByAdmin, 0.5},
	}
	for _, c := range cases {
		got, err := Penalty(c.status)
		if err != nil {
			t.Fatalf("Penalty(%q) refused: %v", c.status, err)
		}
		if got != c.want {
			t.Fatalf("Penalty(%q) = %v, want %v", c.status, got, c.want)
		}
	}
}

func TestG3CheatFlag_PenaltyUnknownStatusRefused(t *testing.T) {
	if _, err := Penalty(Status("mystery")); err == nil {
		t.Fatal("Penalty(unknown) was allowed, want refusal")
	}
}

func TestG3CheatFlag_PenaltyNeverExcludes(t *testing.T) {
	for _, s := range []Status{StatusClear, StatusFlagged, StatusClearedByAdmin, StatusConfirmedByAdmin} {
		got, err := Penalty(s)
		if err != nil {
			t.Fatalf("Penalty(%q) refused: %v", s, err)
		}
		if got <= 0 || got > 1 {
			t.Fatalf("Penalty(%q) = %v, want a value in (0,1]", s, got)
		}
	}
}

func TestG3CheatFlag_ConfirmDoesNotRetire(t *testing.T) {
	// The package output is a plain status string: it carries no retire or
	// removal field, so a confirmed flag cannot retire or remove a model by
	// itself. Retirement is a separate admin decision through
	// catalog.model_retire, which this package does not touch.
	st := reflect.TypeOf(Status(""))
	if st.Kind() != reflect.String {
		t.Fatalf("Status kind = %v, want string", st.Kind())
	}
	got, err := AdminConfirm(StatusFlagged, true)
	if err != nil {
		t.Fatalf("AdminConfirm refused: %v", err)
	}
	if got != StatusConfirmedByAdmin {
		t.Fatalf("AdminConfirm = %q, want %q", got, StatusConfirmedByAdmin)
	}
	// A confirmed flag down-ranks (routing O15) but never excludes.
	pen, err := Penalty(got)
	if err != nil {
		t.Fatalf("Penalty(confirmed_by_admin) refused: %v", err)
	}
	if pen <= 0 {
		t.Fatalf("Penalty(confirmed_by_admin) = %v, want a value in (0,1]", pen)
	}
	// No status value in this package means retired or removed.
	for _, s := range []Status{StatusClear, StatusFlagged, StatusClearedByAdmin, StatusConfirmedByAdmin} {
		if strings.Contains(string(s), "retire") || strings.Contains(string(s), "remove") {
			t.Fatalf("status %q carries a retire or removal meaning", s)
		}
	}
}

func TestG3CheatFlag_ErrorDoesNotLeakEvidence(t *testing.T) {
	_, err := Flag(StatusFlagged, "audit-ref-secret")
	if err == nil {
		t.Fatal("Flag(flagged) was allowed, want refusal")
	}
	if strings.Contains(err.Error(), "audit-ref-secret") {
		t.Fatal("error string carries the evidence reference")
	}
}
