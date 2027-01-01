package fold

import (
	"fmt"
	"sort"
)

// G3-FX17 (D107): every admin holds their own backupKey. The owner's generation line is st.Sheet and SheetHistory,
// unchanged; each co-owner's backupKey is a generation line of its own in CoSheets, keyed by holder and generation,
// started by the retiring entry and advanced only by that holder's recovery. A holder's key recovers only that holder.

func coSheetKey(holder string, gen uint32) string { return holder + "/" + genKey(gen) }

// isCoSheet reports whether g is a co-owner's own backupKey generation.
func (st *State) isCoSheet(g *SheetGeneration) bool {
	return g != nil && g.Holder != "" && st.CoSheets[coSheetKey(g.Holder, g.Generation)] == g
}

// activeCoSheet returns the active generation of holder's own backupKey, or nil.
func (st *State) activeCoSheet(holder string) *SheetGeneration {
	var best *SheetGeneration
	for _, g := range st.CoSheets {
		if g.Holder == holder && g.Status == SheetActive && (best == nil || g.Generation > best.Generation) {
			best = g
		}
	}
	return best
}

// validCoSheet checks a co-owner backupKey spec: the wanted generation number, key shapes and a key never used before.
func (st *State) validCoSheet(n *SheetSpec, want uint32) error {
	if n == nil {
		return fmt.Errorf("%w: missing backupKey", ErrInvalidBody)
	}
	if n.Generation != want {
		return fmt.Errorf("%w: the backupKey generation must be %d", ErrInvalidBody, want)
	}
	if len(n.SignPub) != 32 || len(n.AgeRecipient) == 0 {
		return fmt.Errorf("%w: backupKey keys", ErrInvalidBody)
	}
	if st.sheetKeyUsed(n.SignPub) {
		return fmt.Errorf("%w: backupKey was used before", ErrConflict)
	}
	return nil
}

// addCoSheet starts holder's generation n as active in entry hash.
func (st *State) addCoSheet(holder string, n *SheetSpec, hash string) {
	if st.CoSheets == nil {
		st.CoSheets = map[string]*SheetGeneration{}
	}
	st.CoSheets[coSheetKey(holder, n.Generation)] = &SheetGeneration{
		Generation: n.Generation, SignPub: append([]byte{}, n.SignPub...), AgeRecipient: append([]byte{}, n.AgeRecipient...),
		Wraps: append([]byte{}, n.Wraps...), Status: SheetActive, StartedIn: hash, Holder: holder,
	}
}

// endCoSheet ends a co-owner generation with status in entry hash.
func (st *State) endCoSheet(g *SheetGeneration, status, hash string) {
	g.Status, g.RetiredIn = status, hash
}

// endCoSheets revokes every active backupKey generation of principal: a removed or departed co-owner's key
// recovers nothing.
func (st *State) endCoSheets(principal, hash string) {
	var keys []string
	for k, g := range st.CoSheets {
		if g.Holder == principal && g.Status == SheetActive {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		st.endCoSheet(st.CoSheets[k], SheetRevoked, hash)
	}
}
