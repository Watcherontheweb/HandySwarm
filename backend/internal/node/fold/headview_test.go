package fold

import "testing"

// Outside an apply CurrentView is nil, so a caller asking who may approve needs HeadView.
func TestG4HeadView_ReadsTheStateOutsideAnApply(t *testing.T) {
	st := NewState()
	st.Principals["p1"] = &Principal{ID: "p1", AccountType: AccountHuman, Rank: RankAdult}
	if CurrentView(st) != nil {
		t.Fatal("CurrentView must be nil outside an apply")
	}
	v := HeadView(st)
	if v == nil {
		t.Fatal("HeadView must not be nil for a state")
	}
	if p, ok := v.Principal("p1"); !ok || p.ID != "p1" {
		t.Fatalf("the head view must read the principal, got %v %v", p, ok)
	}
	if HeadView(nil) != nil {
		t.Fatal("no state, no view")
	}
}
