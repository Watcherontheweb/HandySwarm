// G4-16: the node's turn service. Request, Stream and Cancel really run a turn
// through runtime.Runner, scoped by session, and release what they hold when the
// turn ends.
//
// The browser's request carries only a conversation (the proxy sends
// {"Conversation": ...} and the prompt), so the node fills every other field
// itself:
//
//   - SessionID comes from the verified session the route passed.
//   - Requester and CredentialID come from the injected SessionInfo, which the
//     wiring backs with the node's own session table. A session it does not
//     know is refused with api.ErrTurnNotFound.
//   - LeaseToken is the conversation's current token from turn.Table, granted
//     to the requester first when the conversation has none.
//   - Seq is the conversation head position from an injected func (nil means 0).
//   - IdempotencyKey is a fresh node-made counter key.
//   - ID is a fresh node-made "t" plus a counter, never the conversation name.
//
// FLAG (slice flag 1): because the idempotency key is node-made, browser
// retries are NOT deduplicated in this slice. A later slice adds a browser key
// to the route.
//
// FLAG (slice flag 2): the Facts source in production is not the node's fold
// state yet. buildTurnWiring passes a permissive value only when the node is in
// single-user mode and a refuse-all value otherwise.
//
// The slot table of G4-04 offers only Acquire and Reset, so there is no
// per-turn slot release: a slot is erased when the next request carries a
// different class. A table that grows a Release method is picked up through
// slotReleaser below.
//
// No timers, sleeps or wall-clock reads live in this file (CONTRACT R5): a
// refusal is returned and the caller asks again. No error string, event or log
// line carries a prompt, a token or any plaintext (CONTRACT 6).
package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/engines"
	"skeinworks/shim/internal/node/frontman"
	"skeinworks/shim/internal/node/gateway"
	"skeinworks/shim/internal/node/injectguard"
	"skeinworks/shim/internal/node/memory"
	"skeinworks/shim/internal/node/runtime"
	"skeinworks/shim/internal/node/turn"
	"skeinworks/shim/internal/training"
)

// maxEndedTurns bounds the table of finished turn ids kept so that Cancel after
// the end is a no-op returning nil instead of a not-found error. The oldest
// entry is dropped once the table is full; there is no clock here, so the bound
// is a count, not an age.
const maxEndedTurns = 512

// SessionInfo is the slice of the node's session table the turn service needs:
// the principal and the signing credential behind a verified session.
type SessionInfo interface {
	Principal(sessionID string) (requester, credentialID string, ok bool)
}

// SessionInfoFunc adapts a function to SessionInfo.
type SessionInfoFunc func(sessionID string) (requester, credentialID string, ok bool)

// Principal looks the session up through fn.
func (f SessionInfoFunc) Principal(sessionID string) (requester, credentialID string, ok bool) {
	return f(sessionID)
}

// completer is the slice of the gateway client the turn service needs. The
// wiring gives it; a fake stands in front of it in tests.
type completer interface {
	Complete(ctx context.Context, prompt string, slot int) (<-chan gateway.Chunk, error)
}

// slotReleaser is the optional per-turn slot release. The G4-04 Slots table has
// only Acquire and Reset, so in this slice nothing is released per turn; a table
// that grows a Release method is used here.
type slotReleaser interface {
	Release(slot int)
}

// memoryLeaseStore is the in-memory turn.Store the node's lease table runs on.
// Where a lease is persisted is a product decision (G4-10 flag 1); the file
// store is a later slice.
type memoryLeaseStore struct {
	mu     sync.Mutex
	tokens map[string]uint64
}

// Load returns the saved tokens.
func (m *memoryLeaseStore) Load() (map[string]uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]uint64, len(m.tokens))
	for conv, tok := range m.tokens {
		out[conv] = tok
	}
	return out, nil
}

// Save replaces the whole map.
func (m *memoryLeaseStore) Save(tokens map[string]uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens = make(map[string]uint64, len(tokens))
	for conv, tok := range tokens {
		m.tokens[conv] = tok
	}
	return nil
}

// gatewayModel is the runtime.Model over the gateway client. It maps gateway
// chunks to runtime chunks and never carries a gateway error string through: a
// failed completion ends the run with a fixed message, so no prompt or server
// text reaches an event (CONTRACT 6).
type gatewayModel struct {
	complete completer
	slot     int
}

// Generate asks the gateway for a completion on the pinned slot.
func (m gatewayModel) Generate(ctx context.Context, prompt string) (<-chan runtime.Chunk, error) {
	if m.complete == nil {
		return nil, errors.New("skein-node: no model gateway client")
	}
	ch, err := m.complete.Complete(ctx, prompt, m.slot)
	if err != nil {
		return nil, err
	}
	out := make(chan runtime.Chunk)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case c, ok := <-ch:
				if !ok {
					return
				}
				if c.Err != nil {
					select {
					case out <- runtime.Chunk{Err: errors.New("gateway: completion failed")}:
					case <-ctx.Done():
					}
					return
				}
				if c.Done {
					return
				}
				if c.Text == "" {
					continue
				}
				select {
				case out <- runtime.Chunk{Text: c.Text}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

// turnRun is one turn this service started.
type turnRun struct {
	id      string
	session string

	run        *runtime.Run
	ticket     Ticket
	heldTicket bool
	slot       int
	hasSlot    bool

	events chan runtime.Event
	ended  chan struct{}

	// G5-27b: card events waiting to go out on this turn's stream. Bounded; a card that finds it full is dropped,
	// because the page reads the whole list anyway when the turn ends.
	cards chan runtime.Event

	conversation string // what the turn.consumed entry names when the turn ends
	key          string
	requester    string
	route        *runtime.RouteMeta

	prompt         string
	response       strings.Builder
	completed      bool
	optedInAtStart bool

	pumped bool
	first  bool
	fin    sync.Once
	rel    sync.Once
}

// turnService is the api.TurnService over the runtime and the turn queue. It
// checks the gate per request, fills the request from the node's own state,
// admits the turn against the pool, acquires a slot, queues it and starts the
// run. Nothing here waits: a refusal is returned and the caller asks again.
type turnService struct {
	wiring        *turnWiring
	sessions      SessionInfo
	leases        *turn.Table
	head          func(conversation string) uint64
	log           turnLogAppender // the turn entries the log reader reads (G4-22); nil writes none
	facts         turn.Facts
	complete      completer
	training      *training.Manager // optional local opt-in Training Suite capture manager
	trainingModel string            // optional model label for captured turns
	engines       *engines.Store    // optional local inference engine selector
	memory        *memory.Store     // optional external Honcho memory connector
	frontman      *frontman.Store   // optional Frontman default role router
	modelsDir     string            // models folder, holds guided-setup routing choices

	mu         sync.Mutex
	ids        map[string]*turnRun
	ended      map[string]string
	endedOrder []string
	next       uint64
	keys       uint64
}

var _ api.TurnService = (*turnService)(nil)

// Request fills the request from the node's own state, queues it, admits it
// against the pool, acquires a slot and starts the run. It refuses with
// ErrTurnsOff, ErrGatewayNotReady or ErrPoolFull without holding anything, and
// with api.ErrTurnNotFound for a session the node does not know.
func (s *turnService) Request(sessionID string, req turn.Request, prompt string) (string, error) {
	decision, routeMeta, effectivePrompt := s.planTurnRoute(prompt)
	_, _, useLoopbackEngine := s.resolveLoopbackEngine(decision.EngineID)
	if s.wiring == nil || (!s.wiring.Enabled() && !useLoopbackEngine) {
		return "", refuseTurnsOff()
	}
	if !useLoopbackEngine && (s.wiring.gate == nil || !s.wiring.gate.Ready()) {
		return "", refuseGatewayNotReady()
	}
	requester, credentialID, ok := s.principal(sessionID)
	if !ok {
		return "", api.ErrTurnNotFound
	}
	// Whatever the browser sent in these fields is overwritten.
	req.SessionID = sessionID
	req.Requester = requester
	req.CredentialID = credentialID
	req.ID = ""
	req.LeaseToken = s.leaseToken(req.Conversation, requester)
	req.Seq = s.headSeq(req.Conversation)
	// FLAG (slice flag 1): the key is node-made, so browser retries are not
	// deduplicated in this slice.
	req.IdempotencyKey = s.nextKey()

	facts := s.facts
	if facts == nil {
		facts = permissiveFacts{}
	}
	if err := turn.Valid(facts, req); err != nil {
		return "", err
	}

	tokens := reqTokens(req)
	var ticket Ticket
	var held bool
	if s.wiring.pool != nil {
		var err error
		ticket, err = s.wiring.pool.Admit(turnGroup(req), tokens)
		if err != nil {
			return "", refusePoolFull()
		}
		held = true
	}
	slot, hasSlot := 0, false
	if !useLoopbackEngine && s.wiring.slots != nil {
		got, serr := s.wiring.slots.Acquire(context.Background(), gateway.Class{
			Kind:      gateway.KindInteractive,
			Principal: requester,
		})
		if serr != nil {
			if held {
				s.wiring.pool.Release(ticket)
			}
			return "", refuseGatewayNotReady()
		}
		slot, hasSlot = got, true
	}
	// G4-22: the accepted request is written to the turn log, and the position it gets is the request's own
	// Seq, so a later request by the same person supersedes it and it never supersedes itself. A log that
	// cannot be written refuses the turn: nothing is run that the log does not know.
	if s.log != nil {
		seq, lerr := s.log.NoteTurnRequest(req)
		if lerr != nil {
			if held {
				s.wiring.pool.Release(ticket)
			}
			return "", refuseGatewayNotReady()
		}
		req.Seq = seq
	}
	if qerr := s.wiring.queue.Add(req); qerr != nil {
		if held {
			s.wiring.pool.Release(ticket)
		}
		return "", qerr
	}

	optedInAtStart := false
	if s.training != nil {
		optedInAtStart = s.training.Policy().Enabled
	}

	id := s.nextID()
	tr := &turnRun{
		id:         id,
		session:    sessionID,
		ticket:     ticket,
		heldTicket: held,
		slot:       slot,
		hasSlot:    hasSlot,
		events:     make(chan runtime.Event),
		cards:      make(chan runtime.Event, turnCardQueue),
		ended:      make(chan struct{}),

		conversation:   req.Conversation,
		key:            req.IdempotencyKey,
		requester:      requester,
		route:          routeMeta,
		prompt:         prompt,
		optedInAtStart: optedInAtStart,
	}
	s.mu.Lock()
	if s.ids == nil {
		s.ids = map[string]*turnRun{}
	}
	s.ids[id] = tr
	s.mu.Unlock()

	runner := &runtime.Runner{
		Model: s.buildTurnModel(decision, slot, requester, req.Conversation),
		Facts: facts,
		Fence: s.leases,
	}
	run, err := runner.Start(context.Background(), req, effectivePrompt)
	if err != nil {
		// The run never started: hold nothing and issue no id.
		s.mu.Lock()
		if cur, ok := s.ids[id]; ok && cur == tr {
			delete(s.ids, id)
		}
		s.mu.Unlock()
		s.release(tr)
		close(tr.ended)
		close(tr.events)
		return "", err
	}
	tr.run = run
	return id, nil
}

// Stream returns the run's events. The first caller gets the run's own channel;
// a second Stream of the same id gets a channel that is closed once the first
// run has ended (CHOSEN: the same channel closed after the first ends, not a
// second copy of the events). Once the turn ended and was read the id is gone
// from the stream table, so any later Stream is api.ErrTurnNotFound. An id of
// another session, or an unknown id, is api.ErrTurnNotFound.
//
// A client disconnect does not cancel the run: cancel is its own route. The
// pump keeps draining the run so the ticket is released, and drops the events.
func (s *turnService) Stream(ctx context.Context, sessionID, id string) (<-chan runtime.Event, error) {
	s.mu.Lock()
	tr, ok := s.ids[id]
	if ok && tr.session != sessionID {
		ok = false
	}
	if ok && !tr.pumped {
		tr.pumped = true
		go s.pump(tr, ctx)
	}
	first := ok && !tr.first
	if ok {
		tr.first = true
	}
	s.mu.Unlock()
	if !ok {
		return nil, api.ErrTurnNotFound
	}
	if first {
		return tr.events, nil
	}
	out := make(chan runtime.Event)
	go func() {
		select {
		case <-tr.ended:
		case <-ctx.Done():
		}
		close(out)
	}()
	return out, nil
}

// Cancel runs the turn's cancel at once and returns nil. After the end it is a
// no-op returning nil. A wrong session or an unknown id is api.ErrTurnNotFound.
func (s *turnService) Cancel(sessionID, id string) error {
	s.mu.Lock()
	tr, ok := s.ids[id]
	if ok && tr.session != sessionID {
		ok = false
	}
	if !ok {
		// The turn ended and its stream was drained: the id is out of the stream
		// table but kept here so a late cancel is a no-op, not a not-found.
		if sess, known := s.ended[id]; known && sess == sessionID {
			s.mu.Unlock()
			return nil
		}
	}
	s.mu.Unlock()
	if !ok {
		return api.ErrTurnNotFound
	}
	if tr.run != nil {
		tr.run.Cancel()
	}
	return nil
}

// principal answers the session table for sessionID.
func (s *turnService) principal(sessionID string) (requester, credentialID string, ok bool) {
	if s.sessions == nil {
		return "", "", false
	}
	return s.sessions.Principal(sessionID)
}

// leaseToken is the conversation's current lease token, granted to holder first
// when the conversation has none.
func (s *turnService) leaseToken(conversation, holder string) uint64 {
	if s.leases == nil || conversation == "" {
		return 0
	}
	if cur := s.leases.Current(conversation); cur.Token != 0 {
		return cur.Token
	}
	l, err := s.leases.Grant(conversation, holder)
	if err != nil {
		return 0
	}
	return l.Token
}

// headSeq is the conversation head position; a nil head func means 0.
func (s *turnService) headSeq(conversation string) uint64 {
	if s.head == nil {
		return 0
	}
	return s.head(conversation)
}

// nextID makes a turn id: "t" plus a counter, never the conversation name.
func (s *turnService) nextID() string {
	s.mu.Lock()
	s.next++
	id := fmt.Sprintf("t%d", s.next)
	s.mu.Unlock()
	return id
}

// nextKey makes a fresh node-made idempotency key.
func (s *turnService) nextKey() string {
	s.mu.Lock()
	s.keys++
	key := fmt.Sprintf("node-turn-%d", s.keys)
	s.mu.Unlock()
	return key
}

// pump forwards the run's events to the stream channel and, once the run reaches
// its terminal event, releases what the turn held and drops the id.
//
// The release happens before the terminal event is handed to the consumer, so a
// caller that sees the end of a stream never sees a turn that still holds a pool
// ticket.
//
// G5-27b: while the run is open, a card event queued for this turn (a tool check
// of its session answered "card") is forwarded too. A card never ends the stream,
// and no card is sent after the terminal event.
func (s *turnService) pump(tr *turnRun, ctx context.Context) {
	defer s.finish(tr)
	if tr.run == nil {
		return
	}
	events := tr.run.Events()
	for {
		select {
		case card := <-tr.cards:
			select {
			case tr.events <- card:
			case <-ctx.Done():
				s.drain(tr, events)
				return
			}
			continue
		default:
		}
		select {
		case <-ctx.Done():
			// The consumer is gone. Keep draining so the run can end and the
			// ticket is released, but drop the events.
			s.drain(tr, events)
			return
		case card := <-tr.cards:
			select {
			case tr.events <- card:
			case <-ctx.Done():
				s.drain(tr, events)
				return
			}
		case ev, ok := <-events:
			if !ok {
				return
			}
			if ev.Type == runtime.EventStarted && tr.route != nil {
				ev.Route = tr.route
			}
			if ev.Type == runtime.EventChunk && ev.Text != "" {
				tr.response.WriteString(ev.Text)
			}
			if turnTerminalEvent(ev.Type) {
				if ev.Type == runtime.EventDone {
					tr.completed = true
				}
				s.release(tr)
				select {
				case tr.events <- ev:
				case <-ctx.Done():
				}
				return
			}
			select {
			case tr.events <- ev:
			case <-ctx.Done():
				s.drain(tr, events)
				return
			}
		}
	}
}

// drain keeps reading a run's events after the consumer is gone, until the run
// ends, so the ticket is released.
func (s *turnService) drain(tr *turnRun, events <-chan runtime.Event) {
	for ev := range events {
		if ev.Type == runtime.EventChunk && ev.Text != "" {
			tr.response.WriteString(ev.Text)
		}
		if turnTerminalEvent(ev.Type) {
			if ev.Type == runtime.EventDone {
				tr.completed = true
			}
			s.release(tr)
			return
		}
	}
}

// release gives back what the turn held: the pool ticket and, when the slot
// table offers one, the slot. It runs at most once per turn, whether the run
// ended on its own, was cancelled or never started.
func (s *turnService) release(tr *turnRun) {
	tr.rel.Do(func() {
		s.mu.Lock()
		ticket, held := tr.ticket, tr.heldTicket
		slot, hasSlot := tr.slot, tr.hasSlot
		tr.heldTicket, tr.hasSlot = false, false
		s.mu.Unlock()
		if held && s.wiring != nil && s.wiring.pool != nil {
			s.wiring.pool.Release(ticket)
		}
		s.releaseSlot(slot, hasSlot)
	})
}

// finish drops the id once the run has ended and its stream has been drained.
// The id is kept in a bounded table of finished ids so a late Cancel is a no-op
// returning nil.
func (s *turnService) finish(tr *turnRun) {
	tr.fin.Do(func() {
		s.release(tr)
		s.captureCompletedTurn(tr)
		s.recordMemoryTurn(tr)
		if s.log != nil && tr.run != nil {
			// The turn ended, however it ended: its key is consumed and cannot run again.
			_ = s.log.NoteTurnConsumed(tr.conversation, tr.key)
		}
		s.mu.Lock()
		if cur, ok := s.ids[tr.id]; ok && cur == tr {
			delete(s.ids, tr.id)
		}
		if s.ended == nil {
			s.ended = map[string]string{}
		}
		s.ended[tr.id] = tr.session
		s.endedOrder = append(s.endedOrder, tr.id)
		for len(s.endedOrder) > maxEndedTurns {
			old := s.endedOrder[0]
			s.endedOrder = s.endedOrder[1:]
			delete(s.ended, old)
		}
		s.mu.Unlock()
		close(tr.ended)
		close(tr.events)
	})
}

// captureCompletedTurn feeds a completed, scrubbed, injection-free chat turn
// into the local Training Suite dataset strictly when the user's training
// policy has enabled capture. Unopted, failed, canceled, secret-bearing, or
// injection-flagged turns are never captured.
func (s *turnService) captureCompletedTurn(tr *turnRun) {
	if s.training == nil || tr == nil || !tr.completed {
		return
	}
	pol := s.training.Policy()
	if !pol.Enabled {
		return
	}
	if pol.OptInNewTasksOnly && !tr.optedInAtStart {
		return
	}
	prompt := strings.TrimSpace(tr.prompt)
	response := strings.TrimSpace(tr.response.String())
	if prompt == "" || response == "" {
		return
	}
	model := strings.TrimSpace(s.trainingModel)
	if model == "" {
		model = "local-default"
	}
	if !pol.AllowsTask(model, "", "chat") {
		return
	}
	pv := injectguard.Screen(
		prompt,
		injectguard.Origin{ID: "turn", Trust: injectguard.TrustUntrusted},
		injectguard.PointUserTask,
		injectguard.Layers{},
	)
	if pv.Detected || pv.Reason != injectguard.ReasonClear {
		return
	}
	av := injectguard.Screen(
		response,
		injectguard.Origin{ID: "turn", Trust: injectguard.TrustUntrusted},
		injectguard.PointUserTask,
		injectguard.Layers{},
	)
	if av.Detected || av.Reason != injectguard.ReasonClear {
		return
	}
	level := pol.AnonymizationLevel
	if level == "" {
		level = training.AnonymizationStrict
	}
	pClean, _, pDrop := training.ScrubTextWithOptions(prompt, level, pol.StripSecretsEnabled())
	aClean, _, aDrop := training.ScrubTextWithOptions(response, level, pol.StripSecretsEnabled())
	if pDrop || aDrop {
		return
	}
	_, _ = s.training.CaptureTask(training.TaskRecord{
		Model:              model,
		Category:           "chat",
		Prompt:             pClean,
		Response:           aClean,
		VerifiedSuccess:    true,
		OptedIn:            true,
		InjectionFlagged:   false,
		AnonymizationLevel: level,
		LocalOnly:          level == training.AnonymizationLocalOnlyMinimal,
	})
}

// releaseSlot frees a slot through the slot table when it offers a release. The
// G4-04 Slots table offers none, so in this slice nothing is released per turn.
func (s *turnService) releaseSlot(slot int, hasSlot bool) {
	if !hasSlot || s.wiring == nil {
		return
	}
	if r, ok := s.wiring.slots.(slotReleaser); ok {
		r.Release(slot)
	}
}

// turnTerminalEvent reports whether an event type ends a run.
func turnTerminalEvent(t string) bool {
	return t == runtime.EventDone || t == runtime.EventFailed || t == runtime.EventCanceled
}

// permissiveFacts is the Facts value the wiring passes in single-user mode. The
// node's fold state is not the Facts source yet (FLAG, slice flag 2), so this
// refuses nothing; the lease fence and the gateway still fence the turn.
type permissiveFacts struct{}

// Consumed reports no key as consumed.
func (permissiveFacts) Consumed(string) bool { return false }

// PostedAfter reports no later post.
func (permissiveFacts) PostedAfter(string, string, uint64) bool { return false }

// CurrentLease reports no lease token seen in the log.
func (permissiveFacts) CurrentLease(string) uint64 { return 0 }

// SessionEnded reports no session as ended.
func (permissiveFacts) SessionEnded(string) bool { return false }

// CredentialRevoked reports no credential as revoked.
func (permissiveFacts) CredentialRevoked(string) bool { return false }

// Entitled reports every requester as entitled.
func (permissiveFacts) Entitled(string, string) bool { return true }

// refuseAllFacts is the Facts value the wiring passes outside single-user mode:
// it refuses every turn until the node's fold state is the Facts source.
type refuseAllFacts struct{}

// Consumed reports every key as consumed, so nothing dispatches.
func (refuseAllFacts) Consumed(string) bool { return true }

// PostedAfter reports a later post, so nothing dispatches.
func (refuseAllFacts) PostedAfter(string, string, uint64) bool { return true }

// CurrentLease reports no lease token.
func (refuseAllFacts) CurrentLease(string) uint64 { return 0 }

// SessionEnded reports no session as ended.
func (refuseAllFacts) SessionEnded(string) bool { return false }

// CredentialRevoked reports no credential as revoked.
func (refuseAllFacts) CredentialRevoked(string) bool { return false }

// Entitled reports nobody as entitled.
func (refuseAllFacts) Entitled(string, string) bool { return false }

// turnFactsFor picks the Facts value for the wiring: permissive in single-user
// mode (no share table), refuse-all otherwise.
func turnFactsFor(shares map[string]int) turn.Facts {
	if len(shares) == 0 {
		return permissiveFacts{}
	}
	return refuseAllFacts{}
}
