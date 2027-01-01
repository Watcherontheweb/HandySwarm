package clockconf

import "sort"

// Result is the outcome of confirming one checkpoint's claimed time.
type Result struct {
	Confirmed bool
	Lo        int64    // largest padded B1 of the chosen subset
	Hi        int64    // smallest padded B2 of the chosen subset
	Subset    []string // bracketing peers that formed the majority with A, sorted
	SkewFault []string // quorum peers outside the subset, sorted; informational
}

// Confirm decides whether checkpoint c of node A has its claimed time confirmed
// by the quorum.
//
// For a quorum of one or two members there is no bracketing: confirmation
// reflects only the NTS-attested status of the node's checkpoint. Every stored
// checkpoint of such a quorum is treated as NTS-attested (the writer would have
// refused an unsynchronised one), so it is confirmed with Lo = Hi = the claimed
// time.
//
// For a quorum of three or more, the largest subset of bracketing peers whose
// padded intervals intersect and which, with A, form a majority of the full
// quorum size is chosen; ties are broken by sorted node ids. The claimed time is
// confirmed only when it lies inside [Lo, Hi]. An inverted interval is never
// used. Peers outside the subset are listed in SkewFault and block nothing, so
// one skewed peer cannot veto confirmation. The result does not depend on the
// order of the chains.
func Confirm(quorum []string, chains map[string][]Point, c Point) Result {
	q := normaliseQuorum(quorum)
	if len(q) <= 2 {
		return Result{
			Confirmed: true,
			Lo:        c.TimeMs,
			Hi:        c.TimeMs,
			Subset:    append([]string(nil), q...),
		}
	}

	br := Brackets(chains, c)
	inQuorum := make(map[string]bool, len(q))
	for _, n := range q {
		inQuorum[n] = true
	}
	var cands []Bracket
	for _, b := range br {
		if inQuorum[b.Peer] && b.Peer != c.Node {
			cands = append(cands, b)
		}
	}

	// |subset| + 1 must reach a majority of the full quorum size.
	need := len(q) / 2
	subset := largestIntersecting(cands)
	res := Result{}
	if len(subset) < need {
		res.SkewFault = skewFault(q, c.Node, nil)
		return res
	}

	lo, hi := subset[0].Lo, subset[0].Hi
	for _, b := range subset[1:] {
		if b.Lo > lo {
			lo = b.Lo
		}
		if b.Hi < hi {
			hi = b.Hi
		}
	}
	ids := make([]string, 0, len(subset))
	for _, b := range subset {
		ids = append(ids, b.Peer)
	}
	sort.Strings(ids)
	res.Lo, res.Hi, res.Subset = lo, hi, ids
	res.Confirmed = c.TimeMs >= lo && c.TimeMs <= hi
	res.SkewFault = skewFault(q, c.Node, ids)
	return res
}

// largestIntersecting returns the largest subset of brackets with a non-empty
// common intersection. Ties are broken by the lexicographically smallest sorted
// list of peer node ids.
func largestIntersecting(cands []Bracket) []Bracket {
	if len(cands) == 0 {
		return nil
	}
	var best []Bracket
	for _, seed := range cands {
		var set []Bracket
		for _, b := range cands {
			if b.Lo <= seed.Lo && b.Hi >= seed.Lo {
				set = append(set, b)
			}
		}
		if better(set, best) {
			best = set
		}
	}
	return best
}

// better reports whether set is a larger intersecting subset than best, or the
// same size with a lexicographically smaller sorted id list.
func better(set, best []Bracket) bool {
	if len(set) != len(best) {
		return len(set) > len(best)
	}
	return idsOf(set) < idsOf(best)
}

func idsOf(bs []Bracket) string {
	ids := make([]string, 0, len(bs))
	for _, b := range bs {
		ids = append(ids, b.Peer)
	}
	sort.Strings(ids)
	out := ""
	for i, id := range ids {
		if i > 0 {
			out += ","
		}
		out += id
	}
	return out
}

// skewFault lists the quorum peers, other than a, that are not in subset,
// sorted.
func skewFault(q []string, a string, subset []string) []string {
	in := make(map[string]bool, len(subset))
	for _, s := range subset {
		in[s] = true
	}
	var out []string
	for _, n := range q {
		if n != a && !in[n] {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// normaliseQuorum returns the quorum with duplicates and empty members removed
// and the rest sorted.
func normaliseQuorum(q []string) []string {
	seen := make(map[string]bool, len(q))
	out := make([]string, 0, len(q))
	for _, n := range q {
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
