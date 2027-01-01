// Package clockconf decides, from logged checkpoints only, whether a
// checkpoint's claimed time is confirmed by bracketing peers. It is pure and
// deterministic: no clock is read and nothing here imports fold or authlog, so
// the fold may call it.
package clockconf

import "sort"

// SkewMs is the skew allowance applied to both ends of a bracket. It is a
// tolerance, not a cadence.
const SkewMs int64 = 60000

// Point is the clockconf view of one checkpoint. It carries only what
// bracketing needs, so this package depends on nothing else in the node tree.
type Point struct {
	Node   string            // enrolled node id of the signing node
	Seq    uint64            // checkpoint sequence number
	TimeMs int64             // the checkpoint's claimed node time
	Hash   string            // checkpoint hash
	Cites  map[string]string // cited node id -> cited checkpoint hash
}

// Bracket is one peer's padded confirmation interval for a checkpoint of node
// A: [B1.TimeMs - SkewMs, B2.TimeMs + SkewMs].
type Bracket struct {
	Peer string
	Lo   int64
	Hi   int64
}

// view is one node's checkpoint chain, indexed by node id.
type view struct {
	id     string
	pts    []Point
	byHash map[string]Point
}

// Brackets returns, for checkpoint c of node A, one bracket per peer B that
// brackets c. B brackets c when c or an earlier checkpoint in A's chain cites a
// checkpoint B1 of B, and B has a checkpoint B2 citing c or a later checkpoint
// of A. B1 is the latest checkpoint of B that A cites at or before c, and B2 is
// the earliest checkpoint of B that cites A at or after c; intermediate
// checkpoints of B do not matter. Each bracket is [B1.TimeMs - SkewMs,
// B2.TimeMs + SkewMs]. A bracket whose interval is inverted (Lo > Hi) is never
// returned. The result is sorted by peer node id and does not depend on the
// order of the chains.
//
// A peer is recognised by the node id it signs as and, when a checkpoint
// carries no node id (a Gate 2 checkpoint), by the chain key it was logged
// under, so bracketing still works for chains keyed by something other than the
// enrolled node id.
func Brackets(chains map[string][]Point, c Point) []Bracket {
	views := indexChains(chains)
	a := viewOf(views, c)
	if a == nil {
		return nil
	}
	var out []Bracket
	for _, id := range sortedIDs(views) {
		if id == c.Node {
			continue
		}
		b := views[id]
		b1 := latestCitedBy(a, b, c)
		if b1 == nil {
			continue
		}
		b2 := earliestCiting(b, a, c)
		if b2 == nil {
			continue
		}
		lo := b1.TimeMs - SkewMs
		hi := b2.TimeMs + SkewMs
		if lo > hi {
			continue // an inverted interval is never used
		}
		out = append(out, Bracket{Peer: id, Lo: lo, Hi: hi})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Peer < out[j].Peer })
	return out
}

// indexChains files every checkpoint under the node id it signs as, falling
// back to its chain key. The order of the chains does not matter: every
// comparison below is by sequence number, then time, then hash.
func indexChains(chains map[string][]Point) map[string]*view {
	out := map[string]*view{}
	for key, cps := range chains {
		for _, p := range cps {
			id := p.Node
			if id == "" {
				id = key
			}
			v := out[id]
			if v == nil {
				v = &view{id: id, byHash: map[string]Point{}}
				out[id] = v
			}
			v.pts = append(v.pts, p)
			if p.Hash != "" {
				if _, dup := v.byHash[p.Hash]; !dup {
					v.byHash[p.Hash] = p
				}
			}
		}
	}
	return out
}

// viewOf returns the chain of the node that produced c, or nil when no chain
// holds it.
func viewOf(views map[string]*view, c Point) *view {
	if v, ok := views[c.Node]; ok {
		return v
	}
	if c.Hash == "" {
		return nil
	}
	for _, v := range views {
		if _, ok := v.byHash[c.Hash]; ok {
			return v
		}
	}
	return nil
}

// latestCitedBy returns the latest checkpoint of b that a checkpoint of A at or
// before c cites, or nil when A cites none of b at or before c.
func latestCitedBy(a, b *view, c Point) *Point {
	var best *Point
	for _, p := range a.pts {
		if p.Seq > c.Seq {
			continue
		}
		h := p.Cites[b.id]
		if h == "" {
			continue
		}
		q, ok := b.byHash[h]
		if !ok {
			continue
		}
		if best == nil || laterThan(q, *best) {
			r := q
			best = &r
		}
	}
	return best
}

// earliestCiting returns the earliest checkpoint of b that cites a checkpoint
// of A at or after c, or nil when b cites none.
func earliestCiting(b, a *view, c Point) *Point {
	var best *Point
	for _, p := range b.pts {
		h := p.Cites[a.id]
		if h == "" {
			continue
		}
		q, ok := a.byHash[h]
		if !ok || q.Seq < c.Seq {
			continue
		}
		if best == nil || earlierThan(p, *best) {
			r := p
			best = &r
		}
	}
	return best
}

// sortedIDs returns the node ids of views, sorted.
func sortedIDs(views map[string]*view) []string {
	out := make([]string, 0, len(views))
	for id := range views {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// laterThan reports whether p is after q in checkpoint order.
func laterThan(p, q Point) bool {
	if p.Seq != q.Seq {
		return p.Seq > q.Seq
	}
	if p.TimeMs != q.TimeMs {
		return p.TimeMs > q.TimeMs
	}
	return p.Hash > q.Hash
}

// earlierThan reports whether p is before q in checkpoint order.
func earlierThan(p, q Point) bool { return laterThan(q, p) }
