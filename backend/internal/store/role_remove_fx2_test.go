package store

import (
	"errors"
	"testing"

	"skeinworks/shim/internal/model"
)

// fx2Store is the migration 4 sample world plus role-3, a role nobody holds that grants two permission bits.
// role-1 is held by owner-1, role-2 by agent-1.
func fx2Store(t *testing.T) *SQLite {
	t.Helper()
	s := NewMemory(nil)
	t.Cleanup(func() { s.Close() })
	for _, q := range append(sampleRows(),
		roleIns("role-3", "ws-1"),
		"INSERT INTO role_permissions(role_id, bit) VALUES ('role-3',4),('role-3',5)") {
		if err := s.Exec(q); err != nil {
			t.Fatalf("%v (%s)", err, firstLine(q))
		}
	}
	return s
}

func fx2Count(t *testing.T, s *SQLite, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.w.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// A role somebody still holds is refused with a typed error that names the role and how many members hold it, and
// nothing is cascaded: the role, its permission bits and the member's assignment all stay.
func TestG2FX2_RemovingAnAssignedRoleIsRefusedAndNothingCascades(t *testing.T) {
	s := fx2Store(t)
	roles, perms, held := fx2Count(t, s, "SELECT count(*) FROM roles"), fx2Count(t, s, "SELECT count(*) FROM role_permissions"), fx2Count(t, s, "SELECT count(*) FROM member_roles")

	err := s.Update(func(db *DB) error { return db.RemoveRole("role-1") })
	if !errors.Is(err, ErrRoleInUse) {
		t.Fatalf("RemoveRole of a held role = %v, want ErrRoleInUse", err)
	}
	var in *RoleInUseError
	if !errors.As(err, &in) || in.RoleID != "role-1" || in.Members != 1 {
		t.Errorf("typed error = %+v, want role-1 held by 1 member", in)
	}
	for q, want := range map[string]int{"SELECT count(*) FROM roles": roles, "SELECT count(*) FROM role_permissions": perms, "SELECT count(*) FROM member_roles": held} {
		if got := fx2Count(t, s, q); got != want {
			t.Errorf("%s = %d after the refusal, want %d", q, got, want)
		}
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
}

// A caller that ignores the refusal and commits anyway still loses nothing: the removal was never recorded.
func TestG2FX2_IgnoringTheRefusalDoesNotRemoveTheRoleAtCommit(t *testing.T) {
	s := fx2Store(t)
	err := s.Update(func(db *DB) error {
		if db.RemoveRole("role-2") == nil {
			t.Error("the held role was accepted")
		}
		return nil // commit regardless
	})
	if err != nil {
		t.Fatalf("commit after an ignored refusal: %v", err)
	}
	if fx2Count(t, s, "SELECT count(*) FROM roles WHERE id='role-2'") != 1 || fx2Count(t, s, "SELECT count(*) FROM member_roles WHERE role_id='role-2'") != 1 ||
		fx2Count(t, s, "SELECT count(*) FROM role_permissions WHERE role_id='role-2'") != 1 {
		t.Error("the held role or its rows were lost")
	}
}

// A role nobody holds is removed together with its own permission bits (they are the role's, not an assignment).
func TestG2FX2_AnUnheldRoleGoesWithItsPermissionBits(t *testing.T) {
	s := fx2Store(t)
	if err := s.Update(func(db *DB) error { return db.RemoveRole("role-3") }); err != nil {
		t.Fatalf("RemoveRole of an unheld role: %v", err)
	}
	if fx2Count(t, s, "SELECT count(*) FROM roles WHERE id='role-3'") != 0 || fx2Count(t, s, "SELECT count(*) FROM role_permissions WHERE role_id='role-3'") != 0 {
		t.Error("the role or its permission bits remain")
	}
	if fx2Count(t, s, "SELECT count(*) FROM roles") != 2 || fx2Count(t, s, "SELECT count(*) FROM member_roles") != 2 {
		t.Error("another role or assignment changed")
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
}

// An assignment made earlier in the same transaction, not yet written, counts as held.
func TestG2FX2_AnAssignmentNotYetFlushedCountsAsHeld(t *testing.T) {
	s := fx2Store(t)
	err := s.Update(func(db *DB) error {
		db.AddRole(&model.Role{ID: "role-4", GuildID: "ws-1", Name: "New", Position: 5, Scope: "any"})
		m := db.Member("ws-1", "agent-1")
		m.Roles = append(m.Roles, "role-4")
		return db.RemoveRole("role-4")
	})
	if !errors.Is(err, ErrRoleInUse) {
		t.Fatalf("RemoveRole of a role just given to a member = %v, want ErrRoleInUse", err)
	}
	// a closure's error does not roll the transaction back, so the caller's own earlier changes committed: the new role
	// and its assignment are there, and the refused removal left no trace
	if fx2Count(t, s, "SELECT count(*) FROM roles WHERE id='role-4'") != 1 || fx2Count(t, s, "SELECT count(*) FROM member_roles WHERE role_id='role-4'") != 1 {
		t.Error("the refused removal changed the role or its assignment")
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
}

// Taking the role from its last holder first, in the same transaction, makes it removable.
func TestG2FX2_ARoleUnassignedInTheSameTransactionCanBeRemoved(t *testing.T) {
	s := fx2Store(t)
	err := s.Update(func(db *DB) error {
		m := db.Member("ws-1", "agent-1")
		m.Roles = nil
		return db.RemoveRole("role-2")
	})
	if err != nil {
		t.Fatalf("RemoveRole after unassigning: %v", err)
	}
	if fx2Count(t, s, "SELECT count(*) FROM roles WHERE id='role-2'") != 0 || fx2Count(t, s, "SELECT count(*) FROM role_permissions WHERE role_id='role-2'") != 0 {
		t.Error("the role remains")
	}
	if fx2Count(t, s, "SELECT count(*) FROM members WHERE user_id='agent-1'") != 1 || fx2Count(t, s, "SELECT count(*) FROM member_roles WHERE user_id='agent-1'") != 0 {
		t.Error("the member was lost or still holds a role")
	}
	if err := s.IntegrityCheck(); err != nil {
		t.Fatal(err)
	}
}

// An id that names no role is not an error (it was not before), and a read-only transaction still cannot remove.
func TestG2FX2_UnknownRoleAndReadOnlyTransaction(t *testing.T) {
	s := fx2Store(t)
	if err := s.Update(func(db *DB) error { return db.RemoveRole("no-such-role") }); err != nil {
		t.Errorf("RemoveRole of an unknown id = %v, want nil", err)
	}
	if err := s.View(func(db *DB) error { return db.RemoveRole("role-3") }); !errors.Is(err, ErrReadOnly) {
		t.Errorf("RemoveRole in a View = %v, want ErrReadOnly", err)
	}
	if fx2Count(t, s, "SELECT count(*) FROM roles") != 3 {
		t.Error("a role changed")
	}
}

// The error text names the role and the count and never anything about the members.
func TestG2FX2_ErrorTextNamesTheRoleAndCount(t *testing.T) {
	e := &RoleInUseError{RoleID: "role-9", Members: 3}
	if got := e.Error(); got != "store: role role-9 is still held by 3 member(s)" {
		t.Errorf("Error() = %q", got)
	}
	if !errors.Is(e, ErrRoleInUse) || errors.Is(e, ErrReadOnly) {
		t.Error("RoleInUseError matches the wrong sentinel")
	}
}
