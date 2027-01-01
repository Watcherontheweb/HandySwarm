package main

import (
	"encoding/json"

	"skeinworks/shim/internal/node/refusalroute"
	"skeinworks/shim/internal/server"
)

func wireRefusalChat(p *nodeProc) {
	server.SetRefusalRoutingSource(&server.RefusalRoutingSource{
		Load: func() refusalroute.Config {
			if p == nil || p.swarm == nil {
				return refusalroute.DefaultConfig()
			}
			p.swarm.mu.Lock()
			defer p.swarm.mu.Unlock()
			var c refusalroute.Config
			raw, err := json.Marshal(p.swarm.refusal().cfg)
			if err != nil || json.Unmarshal(raw, &c) != nil {
				return refusalroute.DefaultConfig()
			}
			return c
		},
		Record: func(d refusalroute.Decision, fallback bool) {
			if p == nil || p.swarm == nil {
				return
			}
			p.swarm.mu.Lock()
			defer p.swarm.mu.Unlock()
			rs := p.swarm.refusal()
			// Copy nested counter maps so a failed save leaves the old state intact.
			var next refusalroute.Config
			raw, err := json.Marshal(rs.cfg)
			if err != nil || json.Unmarshal(raw, &next) != nil {
				return
			}
			next.Record(d, fallback)
			prev := rs.cfg
			rs.cfg = next
			if err := rs.save(); err != nil {
				rs.cfg = prev
			}
		},
		Rank: func(requester string) string {
			if p == nil || p.committer == nil {
				return ""
			}
			return rankOf(p.committer.State(), requester)
		},
	})
}
