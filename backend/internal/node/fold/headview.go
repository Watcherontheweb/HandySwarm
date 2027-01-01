package fold

// HeadView returns the view of everything st has applied: the causal past is every entry the state holds. The node
// uses it to ask who may approve a pending change now, outside an apply (CurrentView answers nil there). Callers
// must not modify the state it reads.
func HeadView(st *State) *View {
	if st == nil {
		return nil
	}
	past := make(map[string]bool, len(st.idx))
	for h := range st.idx {
		past[h] = true
	}
	return &View{st: st, past: past, pos: st.Applied}
}
