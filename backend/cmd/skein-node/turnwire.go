// G4-09: the node's turn wiring. One place builds everything the turn routes need
// (the model gateway Gate, the slot table, the admission pool, the turn service over
// the runtime and the turn queue) and hands it to api.RegisterTurn.
//
// Single-user is the default (CONTRACT R3): with no share table the pool is one pool
// over the whole capacity. Share mode only when a share file is given, and that file
// is a JSON object mapping a group name to its token count.
//
// No timers, sleeps or wall-clock reads live in this file (CONTRACT R5): the gate is
// checked per request and a refused caller simply asks again. No error string carries
// a prompt, a token or any plaintext (CONTRACT 6).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/gateway"
	"skeinworks/shim/internal/node/runtime"
	"skeinworks/shim/internal/node/turn"
)

// defaultPoolTokens is the whole-node token budget when -pool-tokens is not given.
const defaultPoolTokens = 8192

// ErrGatewayNotReady is returned by the turn service while the model gateway Gate is
// not Ready. The routes refuse the turn and the caller asks again; there is no retry
// loop and no timer here.
var ErrGatewayNotReady = errors.New("skein-node: the model gateway is not ready")

// ErrPoolFull is returned when the admission pool has no tokens left for the group.
var ErrPoolFull = errors.New("skein-node: the model gateway pool is full")

// ErrTurnsOff is returned when the node was started without a gateway socket: turns
// are off and the turn routes answer 503.
var ErrTurnsOff = errors.New("skein-node: turns are off; no model gateway socket is configured")

// gateReady is the slice of the G4-06 Gate the wiring needs.
type gateReady interface {
	Ready() bool
}

// slotTable is the slice of the G4-04 slot table the wiring needs.
type slotTable interface {
	Acquire(ctx context.Context, c gateway.Class) (int, error)
}

// tokenPool is the slice of the G4-07 admission pool the wiring needs.
type tokenPool interface {
	Admit(group string, tokens int) (gateway.Ticket, error)
	Release(t gateway.Ticket)
}

// Ticket is the admission pool's receipt. It is an alias so the wiring can name the
// pool's own type without depending on its shape.
type Ticket = gateway.Ticket

// gatewayBackend is the gateway client as the G4-04 slot table sees it: it lists the
// slots the gateway holds and erases a slot when the table releases it.
type gatewayBackend struct{ c *gateway.Client }

var _ gateway.Backend = gatewayBackend{}

func (b gatewayBackend) Slots(ctx context.Context) ([]gateway.SlotInfo, error) { return b.c.Slots(ctx) }

func (b gatewayBackend) EraseSlot(ctx context.Context, slot int) error {
	return b.c.EraseSlot(ctx, slot)
}

// turnWiring is everything the turn routes run on. A zero wiring has no gateway
// socket, so turns are off and Service returns nil, which makes every turn route
// answer 503.
type turnWiring struct {
	socket string
	tokens int
	gate   gateReady
	slots  slotTable
	pool   tokenPool
	queue  *turn.Queue
	svc    *turnService
}

// Enabled reports whether this node serves turns at all: either via the
// llama.cpp Unix gateway socket or via a configured non-llama.cpp loopback
// HTTP engine (Ollama, LM Studio, Magnitude, custom, etc.).
func (w *turnWiring) Enabled() bool {
	if w == nil {
		return false
	}
	if w.socket != "" {
		return true
	}
	return w.svc != nil && w.svc.hasLoopbackEngine()
}

// Queue is the turn queue the wiring holds, or nil when turns are off.
func (w *turnWiring) Queue() *turn.Queue {
	if w == nil {
		return nil
	}
	return w.queue
}

// Service is the api.TurnService to register. It is nil when turns are off, which is
// what makes the routes answer 503 instead of queueing a turn nobody can run.
func (w *turnWiring) Service() api.TurnService {
	if !w.Enabled() {
		return nil
	}
	return w.svc
}

// dynamicTurnService delegates to w.svc only while w.Enabled() is true, so
// switching from llama.cpp (without -gateway-socket) to a loopback HTTP engine
// at runtime enables live turns without restarting skein-node.
type dynamicTurnService struct{ w *turnWiring }

func (d dynamicTurnService) Request(sessionID string, req turn.Request, prompt string) (string, error) {
	if d.w == nil || !d.w.Enabled() || d.w.svc == nil {
		return "", refuseTurnsOff()
	}
	return d.w.svc.Request(sessionID, req, prompt)
}

func (d dynamicTurnService) Stream(ctx context.Context, sessionID, id string) (<-chan runtime.Event, error) {
	if d.w == nil || !d.w.Enabled() || d.w.svc == nil {
		return nil, refuseTurnsOff()
	}
	return d.w.svc.Stream(ctx, sessionID, id)
}

func (d dynamicTurnService) Cancel(sessionID, id string) error {
	if d.w == nil || !d.w.Enabled() || d.w.svc == nil {
		return refuseTurnsOff()
	}
	return d.w.svc.Cancel(sessionID, id)
}

// Register mounts the turn routes on s with this wiring's service and the node's
// session proof of possession.
func (w *turnWiring) Register(s *api.Server, pop api.TurnPoP) error {
	var svc api.TurnService
	if w != nil && w.svc != nil {
		svc = dynamicTurnService{w: w}
	}
	return api.RegisterTurn(s, api.TurnConfig{PoP: pop, Svc: svc})
}

// buildTurnWiring assembles the wiring from serveOpts. With no gateway socket it
// returns a wiring that serves nothing: the routes are still mounted, and they answer
// 503. With a socket it builds the Gate, the slot table and the pool, and the turn
// service over the runtime and the queue.
func buildTurnWiring(o serveOpts) (*turnWiring, error) {
	w := &turnWiring{socket: o.gatewaySocket, tokens: o.poolTokens, queue: turn.NewQueue()}
	if w.tokens <= 0 {
		w.tokens = defaultPoolTokens
	}
	shares, err := loadShareTable(o.shareTable)
	if err != nil {
		return nil, err
	}
	pool, err := gateway.NewPool(w.tokens, shares)
	if err != nil {
		return nil, err
	}
	w.pool = pool

	var client *gateway.Client
	if w.socket != "" {
		spec, err := gateSpecFor(o)
		if err != nil {
			return nil, err
		}
		gate, err := openGatewayGate(spec)
		if err != nil {
			return nil, err
		}
		var slots slotTable
		if c, cerr := gateway.NewClient(w.socket); cerr == nil {
			client = c
			slots = gateway.NewSlots(gatewayBackend{c: client})
		}
		w.gate, w.slots = gate, slots
	}

	leases, err := turn.NewTable(&memoryLeaseStore{tokens: map[string]uint64{}})
	if err != nil {
		return nil, err
	}
	// These are the stand-ins a bare wiring starts with (tests build one this way). registerTurn replaces
	// them with the node's real session table and fold state through useRealTurnState (G4-18).
	facts := turnFactsFor(shares)
	sessions := SessionInfoFunc(func(string) (string, string, bool) { return "", "", false })
	var complete completer
	if client != nil {
		complete = client
	}
	w.svc = &turnService{
		wiring:   w,
		sessions: sessions,
		leases:   leases,
		facts:    facts,
		complete: complete,
	}
	w.svc.carryCards()
	return w, nil
}

// openGatewayGate builds the G4-06 Gate for socket. The Gate is a struct the gateway
// package owns; the wiring only needs its Ready method, so it is built here and
// started once. It is a variable so a test can stand a fake gate in front of the
// real one.
var openGatewayGate = func(spec gateway.Spec) (gateReady, error) {
	g := &gateway.Gate{FS: gateway.NewOSFS(), Spec: spec}
	if err := g.Start(); err != nil {
		return nil, err
	}
	return g, nil
}

// The names a node expects when the flags do not give any: the model server runs as its own account and shares one
// group with the node. D121: these two defaults are the lander's choice, set in one place.
const (
	defaultModelUser = "skein-model"
	defaultNodeGroup = "skein-gateway"
)

// gateSpecFor is the layout the gateway doctor checks: the socket from the flags, the model account and the shared
// group from the flags, and the account this process runs as for the node.
func gateSpecFor(o serveOpts) (gateway.Spec, error) {
	u, err := user.Current()
	if err != nil {
		return gateway.Spec{}, errors.New("skein-node: cannot tell which account the node runs as")
	}
	model, group := o.modelUser, o.nodeGroup
	if model == "" {
		model = defaultModelUser
	}
	if group == "" {
		group = defaultNodeGroup
	}
	return gateway.Spec{SocketPath: o.gatewaySocket, ModelUser: model, NodeUser: u.Username, NodeGroup: group}, nil
}

// loadShareTable reads the share file: a JSON object mapping a group name to its
// token count. No file means no shares, which is the single-user default: one pool
// over the whole capacity.
func loadShareTable(path string) (map[string]int, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("skein-node: share table: %w", err)
	}
	var shares map[string]int
	if err := json.Unmarshal(raw, &shares); err != nil {
		return nil, errors.New("skein-node: share table is not a JSON object of group to tokens")
	}
	for group, tokens := range shares {
		if group == "" || tokens <= 0 {
			return nil, errors.New("skein-node: share table has an empty group or a non-positive token count")
		}
	}
	return shares, nil
}

// turnGroup is the admission group a turn asks the pool for. Single-user is the
// default (CONTRACT R3): with no share table every turn runs under the one pool over
// the whole capacity, which the pool names with the empty group. A share table
// reserves capacity per group, but a turn request carries no group of its own in this
// gate, so the node admits under the default group until a request carries one.
func turnGroup(req turn.Request) string { return "" }

// reqTokens is the token count a turn asks the pool for. The request carries no
// budget of its own, so one turn costs one token of the group's share.
func reqTokens(req turn.Request) int { return 1 }

// registerTurn builds the turn wiring for this node and mounts the turn routes. It is
// the one call serve.go adds after api.RegisterSigning.
func registerTurn(p *nodeProc, o serveOpts) error {
	w, err := buildTurnWiring(o)
	if err != nil {
		return err
	}
	p.turns = w
	if p.committer != nil {
		useRealTurnState(w, signInsTurnSessions{s: p.signIns}, p.committer.State)
		if o.state != "" {
			useTurnLog(w, newNodeTurnLog(openConvLog(filepath.Join(o.state, "turnlog.json"))))
		} else {
			useTurnLog(w, newNodeTurnLog(newConvLog()))
		}
	}
	if p.api == nil {
		return errors.New("skein-node: no node API to mount the turn routes on")
	}
	return w.Register(p.api, p.signIns)
}
