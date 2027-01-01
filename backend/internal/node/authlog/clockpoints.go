package authlog

import (
	"skeinworks/shim/internal/node/clockconf"
)

// ClockPoints converts stored checkpoint chains into the clockconf view used
// for clock confirmation. The map key is the enrolled node id of each chain;
// each Point carries the checkpoint's own node id, sequence number, claimed
// time, hash and citations. A checkpoint whose Node field is empty (a Gate 2
// checkpoint) takes the chain key as its node id, so bracketing still works.
// Checkpoints whose hash cannot be computed are skipped. This is the only place
// the authlog checkpoint type is translated into the pure clockconf view, so
// clockconf never imports authlog.
func ClockPoints(chains map[string][]Checkpoint) map[string][]clockconf.Point {
	out := make(map[string][]clockconf.Point, len(chains))
	for node, cps := range chains {
		pts := make([]clockconf.Point, 0, len(cps))
		for _, c := range cps {
			h, err := c.Hash()
			if err != nil {
				continue
			}
			id := c.Node
			if id == "" {
				id = node
			}
			p := clockconf.Point{
				Node:   id,
				Seq:    c.Seq,
				TimeMs: c.NodeTimeMs,
				Hash:   h,
				Cites:  make(map[string]string, len(c.Citations)),
			}
			for k, v := range c.Citations {
				p.Cites[k] = v
			}
			pts = append(pts, p)
		}
		out[node] = pts
	}
	return out
}

// ClockPointsByNode is ClockPoints for chains keyed by something other than the
// enrolled node id (a node key, for example). Every checkpoint is filed under
// the node id it signs as, falling back to its chain key, so bracketing finds
// the peers by the ids the citations name.
func ClockPointsByNode(chains map[string][]Checkpoint) map[string][]clockconf.Point {
	out := map[string][]clockconf.Point{}
	for node, cps := range chains {
		for _, c := range cps {
			h, err := c.Hash()
			if err != nil {
				continue
			}
			id := c.Node
			if id == "" {
				id = node
			}
			p := clockconf.Point{
				Node:   id,
				Seq:    c.Seq,
				TimeMs: c.NodeTimeMs,
				Hash:   h,
				Cites:  make(map[string]string, len(c.Citations)),
			}
			for k, v := range c.Citations {
				p.Cites[k] = v
			}
			out[id] = append(out[id], p)
		}
	}
	return out
}
