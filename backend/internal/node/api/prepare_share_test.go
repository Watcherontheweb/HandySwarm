package api

import "testing"

// Prepare puts a prepared approval in a table and decide takes it out, so both routes of one server must hold the
// same table whichever is registered first. Held apart, every decide answered unknown_prepare in the running node.
func TestG4Prepare_DecideSharesThePrepareTable(t *testing.T) {
	for _, prepareFirst := range []bool{true, false} {
		s := &Server{}
		if prepareFirst {
			RegisterPrepare(s, PrepareConfig{})
			RegisterDecide(s, DecideConfig{})
		} else {
			RegisterDecide(s, DecideConfig{})
			RegisterPrepare(s, PrepareConfig{})
		}
		p, _ := prepareRegistry.Load(s)
		d, _ := decideRegistry.Load(s)
		if p.(*prepareAPI).table == nil || p.(*prepareAPI).table != d.(*decideAPI).table {
			t.Fatalf("prepare-first=%v: the two routes hold different tables", prepareFirst)
		}
	}
}
