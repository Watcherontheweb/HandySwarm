package server

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"skeinworks/shim/internal/node/refusalroute"
	"skeinworks/shim/internal/store"
	"skeinworks/shim/internal/workers"
)

// RefusalRoutingSource connects ordinary chat jobs to the node's Refusal Routing settings.
type RefusalRoutingSource struct {
	Load   func() refusalroute.Config
	Record func(refusalroute.Decision, bool)
	Rank   func(requester string) string
}

var (
	refusalSourceMu sync.RWMutex
	refusalSource   *RefusalRoutingSource
)

func SetRefusalRoutingSource(src *RefusalRoutingSource) {
	refusalSourceMu.Lock()
	refusalSource = src
	refusalSourceMu.Unlock()
}

type chatRefusal struct {
	src    *RefusalRoutingSource
	cfg    refusalroute.Config
	chunk  refusalroute.Chunk
	rank   string
	req    workers.JobRequest
	pre    *refusalroute.Decision
	target *workers.JobRequest
	label  string
}

// refusalPlan returns nil when nothing should be rerouted for this job.
func (s *Server) refusalPlan(req workers.JobRequest, original string) *chatRefusal {
	refusalSourceMu.RLock()
	src := refusalSource
	refusalSourceMu.RUnlock()
	if src == nil || src.Load == nil {
		return nil
	}
	cfg := src.Load()
	if !cfg.Enabled || cfg.SlotModel() == "" {
		return nil
	}
	rank := "standard"
	blocked := req.RequesterIsKid
	_ = s.view(func(db *store.DB) error {
		u := db.User(req.RequestedBy)
		if !adultAnswerEditor(db, req.RequestedBy) || u == nil {
			blocked = true
		}
		if c := db.Channel(req.ChannelID); c != nil {
			for _, id := range c.Recipients {
				if p := db.User(id); p != nil && p.AccountType == "agent" {
					continue
				} else if p != nil && accountProfile(db, p) == "kid" {
					blocked = true
				}
			}
		}
		return nil
	})
	if src.Rank != nil {
		if r := src.Rank(req.RequestedBy); r != "" {
			rank = r
		}
	}
	if blocked || rank == "minor" || rank == "kid" {
		if src.Record != nil {
			d := refusalroute.Decision{ChunkID: req.JobID, Categories: refusalroute.Categories(original, ""), Reason: refusalroute.ReasonProfileBlocked}
			d.RefusalLikely = len(d.Categories) > 0
			src.Record(d, false)
		}
		return nil
	}
	current := req.PinnedModel
	if req.Answer != nil {
		current = req.Answer.Model
		if current == "" {
			current = req.Answer.Label
		}
	}
	return &chatRefusal{src: src, cfg: cfg, rank: rank, req: req,
		chunk: refusalroute.Chunk{ID: req.JobID, Text: original, CurrentModel: current}}
}

func (s *Server) refusalTarget(p *chatRefusal) (workers.JobRequest, string, bool) {
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	opts := s.answerOptions(ctx)
	for _, slot := range p.cfg.SlotModels {
		for _, o := range opts {
			if o.Group != "local" || o.Unavailable || o.Execution == nil {
				continue
			}
			if o.Execution.Model != slot && o.Label != slot && o.ID != slot {
				continue
			}
			ex := *o.Execution
			next := p.req
			next.Answer = &ex
			next.AgentSoftware = ""
			next.OwnLine = false
			// The fallback writes a text answer only.
			next.Tools = nil
			return next, o.Label, true
		}
	}
	return workers.JobRequest{}, "", false
}

// prepare returns the request to send first and, for pre-dispatch, records the decision.
func (s *Server) refusalPrepare(p *chatRefusal) workers.JobRequest {
	if p == nil {
		return workers.JobRequest{}
	}
	d := refusalroute.DecideAssignment(p.cfg, p.chunk, p.rank)
	if d.RouteToSlot {
		if next, label, ok := s.refusalTarget(p); ok {
			p.pre = &d
			p.target = &next
			p.label = label
			return next
		}
	}
	if p.src.Record != nil {
		d.RouteToSlot = false
		p.src.Record(d, false)
	}
	return p.req
}

func refusalNote(pre bool, label string) string {
	if pre {
		return fmt.Sprintf("_Note: This request was sent to %s by Refusal Routing._", label)
	}
	return fmt.Sprintf("_Note: The main model declined to answer, so this request was rerouted to %s._", label)
}

func (s *Server) refusalAudit(p *chatRefusal, d refusalroute.Decision, fallback bool, outcome string) {
	if p.src.Record != nil {
		p.src.Record(d, fallback)
	}
	_ = s.update(p.req.RequestedBy, func(t *tx) error {
		j := t.db.Job(p.req.JobID)
		if j == nil {
			return nil
		}
		gid := j.GuildID
		if gid == "" {
			if c := t.db.Channel(j.ChannelID); c != nil && c.GuildID != nil {
				gid = *c.GuildID
			}
		}
		from := p.chunk.CurrentModel
		if from == "" {
			from = "automatic"
		}
		detail := fmt.Sprintf("Refusal routing: %s -> %s (%s)", workers.Shorten(from, 128), workers.Shorten(d.SlotModel, 128), d.Reason)
		if gid != "" {
			t.audit(gid, "refusal.rerouted", j.ID, detail, outcome)
			return nil
		}
		for _, g := range t.db.GuildsOf(j.RequestedBy) {
			t.audit(g.ID, "refusal.rerouted", j.ID, detail, outcome)
		}
		return nil
	})
}

func refusalCanceled(s *Server, p *chatRefusal) bool {
	return s.cancelRequested(p.req.JobID) || s.ctx.Err() != nil
}

// collect reads a fallback reply before showing it, so a failed fallback can
// leave the original answer in place.
func collectFallback(stream <-chan workers.Event) ([]workers.Event, bool) {
	var out []workers.Event
	text := false
	done := false
	for e := range stream {
		out = append(out, e)
		if e.Type == workers.EvChunk && strings.TrimSpace(e.Text) != "" && e.Phase != "error" {
			text = true
		}
		if e.Type == workers.EvDone {
			done = true
		}
	}
	return out, text && done
}

func withRefusalNote(events []workers.Event, note string) []workers.Event {
	out := make([]workers.Event, 0, len(events)+1)
	added := false
	model := ""
	for _, e := range events {
		if e.Model != "" {
			model = e.Model
		}
		if e.Type == workers.EvDone && !added {
			out = append(out, workers.Event{Type: workers.EvChunk, Text: "\n\n" + note, Model: model, Phase: "writing"})
			added = true
		}
		out = append(out, e)
	}
	return out
}

func (s *Server) runRefusalFallback(p *chatRefusal, d refusalroute.Decision, next workers.JobRequest, label string, pre bool) ([]workers.Event, bool) {
	stream, err := s.adapter.Dispatch(s.ctx, next)
	if err != nil {
		s.refusalAudit(p, d, !pre, "blocked")
		return nil, false
	}
	events, ok := collectFallback(stream)
	outcome := "allowed"
	if !ok {
		outcome = "blocked"
	}
	if p.cfg.ShowIndicator && ok {
		events = withRefusalNote(events, refusalNote(pre, label))
	}
	s.refusalAudit(p, d, !pre, outcome)
	return events, ok
}

// dispatchRefusalChat starts a normal chat job and wraps its stream when
// Refusal Routing applies.
func (s *Server) dispatchRefusalChat(p *chatRefusal, req workers.JobRequest, fallback *workers.JobRequest, refused string) (<-chan workers.Event, error) {
	if p == nil || refused != "" {
		return s.dispatchBotAnswer(req, fallback, refused)
	}
	var stream <-chan workers.Event
	var err error
	if p.pre != nil {
		out := make(chan workers.Event, 16)
		go func() {
			defer close(out)
			events, ok := s.runRefusalFallback(p, *p.pre, *p.target, p.label, true)
			send := func(e workers.Event) bool {
				select {
				case out <- e:
					return true
				case <-s.ctx.Done():
					return false
				}
			}
			if ok || refusalCanceled(s, p) {
				for _, e := range events {
					if !send(e) {
						return
					}
				}
				if !ok {
					send(workers.Event{Type: workers.EvCanceled})
				}
				return
			}
			main, err := s.dispatchBotAnswer(req, fallback, refused)
			if err != nil {
				send(workers.Event{Type: workers.EvFailed, Phase: "failed", Error: "Worker refused the job: " + err.Error()})
				return
			}
			for e := range main {
				if !send(e) {
					return
				}
			}
		}()
		return out, nil
	}
	stream, err = s.dispatchBotAnswer(req, fallback, refused)
	if err != nil {
		return stream, err
	}
	out := make(chan workers.Event, 16)
	go func() {
		defer close(out)
		send := func(e workers.Event) bool {
			select {
			case out <- e:
				return true
			case <-s.ctx.Done():
				return false
			}
		}
		var held []workers.Event
		var text strings.Builder
		passing := false
		flush := func() bool {
			for _, h := range held {
				if !send(h) {
					return false
				}
			}
			held = nil
			return true
		}
		for e := range stream {
			if passing {
				if !send(e) {
					return
				}
				continue
			}
			if p.chunk.CurrentModel == "" && e.Model != "" {
				p.chunk.CurrentModel = e.Model
			} else if (p.chunk.CurrentModel == "auto") && e.Model != "" {
				p.chunk.CurrentModel = e.Model
			}
			switch e.Type {
			case workers.EvChunk:
				if e.Phase == "error" {
					if !flush() || !send(e) {
						return
					}
					passing = true
					continue
				}
				held = append(held, e)
				text.WriteString(e.Text)
				if utf8.RuneCountInString(strings.TrimSpace(text.String())) > 600 {
					if !flush() {
						return
					}
					passing = true
				}
			case workers.EvDone:
				d := refusalroute.DecideFallback(p.cfg, p.chunk, text.String(), false, p.rank)
				if d.RouteToSlot && !refusalCanceled(s, p) {
					if next, label, ok := s.refusalTarget(p); ok {
						// Let the first worker finish before starting the second one.
						for range stream {
						}
						events, _ := s.runRefusalFallback(p, d, next, label, false)
						if refusalCanceled(s, p) {
							_ = flush()
							send(workers.Event{Type: workers.EvCanceled})
							return
						}
						if len(events) > 0 {
							good := false
							for _, x := range events {
								if x.Type == workers.EvDone {
									good = true
								}
							}
							content := false
							for _, x := range events {
								if x.Type == workers.EvChunk && x.Phase != "error" && strings.TrimSpace(x.Text) != "" {
									content = true
								}
							}
							if good && content {
								for _, x := range held {
									if x.Type == workers.EvStarted && !send(x) {
										return
									}
								}
								for _, x := range events {
									if !send(x) {
										return
									}
								}
								return
							}
						}
					}
				}
				if !flush() || !send(e) {
					return
				}
				passing = true
			case workers.EvStarted:
				held = append(held, e)
			case workers.EvProgress:
				if !send(e) {
					return
				}
			default:
				// Tools, failures and cancellation end buffering: never repeat a tool action.
				if !flush() || !send(e) {
					return
				}
				passing = true
			}
		}
		_ = flush()
	}()
	return out, nil
}
