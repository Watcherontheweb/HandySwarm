package restore

// OwnerRechecked is a test hook only (G3-27b): production code lifts the
// banner and the high-risk refusal through a signed owner.recheck.
func (g *Gate) OwnerRechecked() { g.testRechecked = true }
