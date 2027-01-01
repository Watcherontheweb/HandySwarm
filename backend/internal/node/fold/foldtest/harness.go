// Package foldtest holds the determinism harness that every fold slice runs:
// the same entries folded in three shuffled arrival orders and rebuilt from
// genesis must give one state hash.
package foldtest

import (
	"math/rand"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// Seeds are the fixed shuffle seeds of the three arrival orders.
var Seeds = []int64{1, 2, 3}

// Determinism feeds entries to three Folders in three shuffled orders (seeds
// 1, 2 and 3) and requires the same State().Hash() from each, the same number
// of applied and waiting entries, and the same hash again from a rebuild of
// each Folder from genesis. It returns the agreed state hash.
func Determinism(t testing.TB, entries []entry.Entry, newFolder func() *fold.Folder) string {
	t.Helper()
	var want string
	var wantPos uint64
	var wantWaiting int
	for i, seed := range Seeds {
		order := append([]entry.Entry(nil), entries...)
		rand.New(rand.NewSource(seed)).Shuffle(len(order), func(a, b int) { order[a], order[b] = order[b], order[a] })
		f := newFolder()
		for _, e := range order {
			if _, err := f.Add(e); err != nil {
				t.Fatalf("determinism: seed %d: add: %v", seed, err)
			}
		}
		got, err := f.State().Hash()
		if err != nil {
			t.Fatalf("determinism: seed %d: hash: %v", seed, err)
		}
		rebuilt, err := f.Rebuild().Hash()
		if err != nil {
			t.Fatalf("determinism: seed %d: rebuild hash: %v", seed, err)
		}
		if rebuilt != got {
			t.Fatalf("determinism: seed %d: rebuild from genesis gives %s, incremental gives %s", seed, rebuilt, got)
		}
		if i == 0 {
			want, wantPos, wantWaiting = got, f.Pos(), f.Waiting()
			continue
		}
		if got != want || f.Pos() != wantPos || f.Waiting() != wantWaiting {
			t.Fatalf("determinism: seed %d gives state %s (pos %d, waiting %d), seed %d gave %s (pos %d, waiting %d)",
				seed, got, f.Pos(), f.Waiting(), Seeds[0], want, wantPos, wantWaiting)
		}
	}
	return want
}
