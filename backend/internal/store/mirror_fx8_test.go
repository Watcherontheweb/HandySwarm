package store

import "testing"

func userName(t *testing.T, s *SQLite, id string) string {
	t.Helper()
	var name string
	if err := s.View(func(db *DB) error {
		return db.tx.QueryRow("SELECT display_name FROM users WHERE id = ?", id).Scan(&name)
	}); err != nil {
		t.Fatal(err)
	}
	return name
}

// G2-FX8 (b): an empty name from the feed never replaces the name the GUI already shows; a new principal with no
// name is shown by its id, and a real name from the feed still updates an existing row.
func TestG2FX8_EmptyFeedNameKeepsTheExistingName(t *testing.T) {
	s, owner, _ := mirrorFixture(t)
	setALedger(t, s)
	m := NewMirror(s)
	before := userName(t, s, owner)
	if before == "" || before == owner {
		t.Fatalf("fixture owner name %q", before)
	}
	b := agentBatch(owner)
	b.Principals[0].DisplayName = ""
	b.Principals[1].DisplayName = ""
	if err := m.Apply(b, 1); err != nil {
		t.Fatal(err)
	}
	if got := userName(t, s, owner); got != before {
		t.Fatalf("an empty feed name renamed the owner from %q to %q", before, got)
	}
	if got := userName(t, s, "agent-node-1"); got != "agent-node-1" {
		t.Fatalf("a new nameless principal is shown as %q, want its id", got)
	}
	b.Principals[1].DisplayName = "Node Agent"
	if err := m.Apply(b, 2); err != nil {
		t.Fatal(err)
	}
	if got := userName(t, s, "agent-node-1"); got != "Node Agent" {
		t.Fatalf("a real feed name did not update: %q", got)
	}
	b.Principals[1].DisplayName = ""
	b.Principals[1].Status = "suspended"
	if err := m.Apply(b, 3); err != nil {
		t.Fatal(err)
	}
	var name, status string
	s.View(func(db *DB) error {
		return db.tx.QueryRow("SELECT display_name, status FROM users WHERE id = 'agent-node-1'").Scan(&name, &status)
	})
	if name != "Node Agent" || status != "suspended" {
		t.Fatalf("an empty name must keep the name and still apply the status: %q %q", name, status)
	}
}
