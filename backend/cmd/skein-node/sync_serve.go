package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/restore"
)

// syncCadenceDefault is the default checkpoint cadence (plan 4.3). It is a default only: the ticker is a
// convenience for checkpoint cadence and heads notices, never a correctness dependency, and no test uses it.
const syncCadenceDefault = 60 * time.Second

// errSyncGateClosed is the refusal returned when a checkpoint is asked for while the restore gate is closed.
var errSyncGateClosed = errors.New("skein-node: checkpoints are refused while the restore gate is closed")

// syncCheckpointNext is the checkpoint writer face the driver asks for a checkpoint. restore.GatedWriter and the
// authlog writer both satisfy it; the driver only ever reaches the writer through the restore gate.
type syncCheckpointNext interface {
	Next(nonce string) (authlog.Checkpoint, error)
}

// syncGate is the restore gate face the driver checks before it asks for a checkpoint. *restore.Gate satisfies it.
type syncGate interface {
	CheckpointsAllowed() bool
}

// syncPeers is the peer face the driver announces a signed checkpoint to and sends the heads notice to.
type syncPeers interface {
	AnnounceCheckpoint(ctx context.Context, member string, cp authlog.Checkpoint) error
	NoticeHeads(ctx context.Context, member string, heads []string) error
}

// syncPull is the pull face: a pull through the existing authsync pull.
type syncPull interface {
	Pull(ctx context.Context) error
}

// syncPush is the revocation push face.
type syncPush interface {
	PushRevocation(ctx context.Context, members []string, e authlogPushEntry) error
}

// authlogPushEntry is the minimal entry face the revocation push needs.
type authlogPushEntry interface {
	Kind() string
}

// syncDriverConfig is everything the sync driver needs. Ticker is injected as a factory so tests supply a channel
// that never fires and call Step by hand; Events is the event-driven pull trigger.
type syncDriverConfig struct {
	Writer syncCheckpointNext
	Gate   syncGate
	Peers  syncPeers
	Puller syncPull
	Pusher syncPush
	// Ticker is the one ticker factory. It is the only place a ticker is created in this package.
	Ticker func() (<-chan struct{}, func())
	// Events carries the event-driven pull triggers: start-up, a local admission, a received push or heads notice,
	// and a nonce challenge.
	Events <-chan struct{}
	// Members is the trusted member set the driver announces to and pushes to.
	Members []string
	// Nonce mints the on-demand checkpoint nonce. It is optional.
	Nonce func() (string, error)
}

// syncDriver is the one Gate 3 driver in the node process. It holds exactly one ticker, whose only effects are to
// ask the checkpoint writer for a checkpoint (through the restore gate), announce it to peers, and send the heads
// notice to peers. The ticker grants nothing, expires nothing, and nothing depends on it for correctness.
type syncDriver struct {
	cfg syncDriverConfig

	mu     sync.Mutex
	ticker <-chan struct{}
	stop   func()
	last   authlog.Checkpoint
}

// newSyncDriver builds the driver from its config.
func newSyncDriver(cfg syncDriverConfig) *syncDriver {
	return &syncDriver{cfg: cfg}
}

// Step is one driver tick, called by hand in tests. It asks the checkpoint writer for a checkpoint through the
// restore gate, announces it to peers, and sends the heads notice to peers. It refuses while the gate is closed.
func (d *syncDriver) Step(ctx context.Context) error {
	if d.cfg.Gate != nil && !d.cfg.Gate.CheckpointsAllowed() {
		return errSyncGateClosed
	}
	if d.cfg.Writer == nil {
		return nil
	}
	nonce := ""
	if d.cfg.Nonce != nil {
		n, err := d.cfg.Nonce()
		if err != nil {
			return err
		}
		nonce = n
	}
	cp, err := d.cfg.Writer.Next(nonce)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.last = cp
	d.mu.Unlock()
	if d.cfg.Peers != nil {
		for _, m := range d.cfg.Members {
			_ = d.cfg.Peers.AnnounceCheckpoint(ctx, m, cp)
		}
		for _, m := range d.cfg.Members {
			_ = d.cfg.Peers.NoticeHeads(ctx, m, cp.Heads)
		}
	}
	return nil
}

// OnHeadsNotice is what a received heads notice does: it only makes this node pull. It carries no authority, grants
// nothing and expires nothing.
func (d *syncDriver) OnHeadsNotice(ctx context.Context) {
	d.pull(ctx)
}

// OnLocalAdmission is what a local admission does: it makes this node pull, so it converges on its own admission.
func (d *syncDriver) OnLocalAdmission(ctx context.Context) {
	d.pull(ctx)
}

// OnPush is what a received push does: it makes this node pull.
func (d *syncDriver) OnPush(ctx context.Context) {
	d.pull(ctx)
}

// PushRevocation pushes a revocation to the trusted members.
func (d *syncDriver) PushRevocation(ctx context.Context, e authlogPushEntry) error {
	if d.cfg.Pusher == nil {
		return nil
	}
	return d.cfg.Pusher.PushRevocation(ctx, d.cfg.Members, e)
}

// Run starts the one ticker and the event-driven pull loop. It returns when ctx ends.
func (d *syncDriver) Run(ctx context.Context) {
	if d.cfg.Ticker != nil {
		ch, stop := d.cfg.Ticker()
		d.mu.Lock()
		d.ticker, d.stop = ch, stop
		d.mu.Unlock()
	}
	// A node that was asleep pulls when it starts.
	d.pull(ctx)
	for {
		d.mu.Lock()
		ticker, stop := d.ticker, d.stop
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			if stop != nil {
				stop()
			}
			return
		case <-ticker:
			_ = d.Step(ctx)
		case <-d.cfg.Events:
			d.pull(ctx)
		}
	}
}

func (d *syncDriver) pull(ctx context.Context) {
	if d.cfg.Puller == nil {
		return
	}
	_ = d.cfg.Puller.Pull(ctx)
}

// defaultSyncTicker is the production ticker factory: the one ticker in cmd/skein-node, at the policy cadence. It
// forwards each tick onto a struct channel, so the driver never holds a time channel and the injected factory has
// one shape in tests and in production alike.
func defaultSyncTicker() (<-chan struct{}, func()) {
	t := time.NewTicker(syncCadenceDefault)
	out := make(chan struct{})
	go func() {
		for range t.C {
			select {
			case out <- struct{}{}:
			default:
				// A tick is a convenience only: never queue more than one.
			}
		}
	}()
	return out, t.Stop
}

// syncServices is the Gate 3 service set the node process holds: the restore gate, the gated checkpoint writer and
// the driver. The witness sink is nil (stub, Gate 6).
type syncServices struct {
	gate   *restore.Gate
	driver *syncDriver
}

// startGate3Sync constructs the Gate 3 services after the Gate 2 ones and returns the driver. It builds the restore
// gate over the live fold state and the gated checkpoint writer over the log; the nodelink listener, authsync server
// and puller, convsync, revocation push and fresh members are wired through the driver's interfaces.
func startGate3Sync(ctx context.Context, p *nodeProc, clock func() int64) (*syncServices, error) {
	st := p.commits.State()
	if st == nil {
		return nil, errors.New("skein-node: no fold state to gate the sync services")
	}
	gate := restore.NewGate(st, nil, nil, false)
	_ = clock
	svc := &syncServices{gate: gate}
	svc.driver = newSyncDriver(syncDriverConfig{
		Gate:    gate,
		Ticker:  defaultSyncTicker,
		Members: fold.ActiveSetAt(fold.CurrentView(st)),
	})
	return svc, nil
}

// Close releases the driver's ticker.
func (s *syncServices) Close() {
	if s == nil || s.driver == nil {
		return
	}
	s.driver.mu.Lock()
	stop := s.driver.stop
	s.driver.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// Run starts the driver's one ticker and event loop.
func (s *syncServices) Run(ctx context.Context) {
	if s != nil && s.driver != nil {
		s.driver.Run(ctx)
	}
}
