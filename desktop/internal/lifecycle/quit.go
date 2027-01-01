package lifecycle

import (
	"context"
	"errors"
	"sync"
	"time"
)

// QuitOutcome is the result of a guarded quit request.
type QuitOutcome int

const (
	// QuitDone: the app may exit; the owned node child was stopped and is gone.
	QuitDone QuitOutcome = iota
	// QuitHide: the request became hide (quit policy hidden).
	QuitHide
	// QuitDeferred: keep running; a guardian approval or confirmation is needed.
	QuitDeferred
	// QuitFailed: the child node could not be confirmed stopped.
	QuitFailed
)

func (q QuitOutcome) String() string {
	return [...]string{"done", "hide", "deferred", "failed"}[q]
}

// QuitResult describes a guarded quit.
type QuitResult struct {
	Outcome QuitOutcome
	Reason  string
	Err     error
}

// QuitChecker asks the node whether quitting is allowed now.
type QuitChecker interface {
	CheckQuit(ctx context.Context) (QuitCheck, error)
}

// ChildStopper stops the node child the shell started.
type ChildStopper interface {
	Stop() error
	// VerifyStopped reports nil when no owned child process is left.
	VerifyStopped() error
}

// QuitGuard runs the guardian/shutdown check before the shell exits.
type QuitGuard struct {
	Ctrl    *Controller
	Node    QuitChecker
	Child   ChildStopper
	Timeout time.Duration
	// Approvals, when set, records the guardian quit request on the node and
	// lets a guardian's approval (seen through quit-check) release the quit.
	Approvals ApprovalRequester
	// OnDeferred, when set, is called when a quit waits for approval, so the
	// shell can poll for the guardian's decision.
	OnDeferred func()

	amu        sync.Mutex
	waiting    bool
	approvedID string
}

// ApprovalRequester records and uses up guardian quit approvals on the node.
type ApprovalRequester interface {
	RequestQuitApproval(ctx context.Context) (*QuitApprovalRecord, error)
	ConsumeQuitApproval(ctx context.Context, id string) error
}

// Quit handles one quit request.
//
//	force=false: the local close/quit policy decides first (hide, approval),
//	  then the node is asked. A guardian lock (quit hidden or approval
//	  required) or a critical operation running defers the quit. If the node
//	  cannot be reached, the local policy alone decides.
//	force=true: OS shutdown/sign-out or an explicit forced shutdown. Policy
//	  and node checks are skipped, but the child is still stopped cleanly and
//	  verified gone.
func (g *QuitGuard) Quit(ctx context.Context, force bool) QuitResult {
	askNode := false
	approvedLocally := false
	if !force && g.Ctrl != nil {
		approvalPolicy := g.Ctrl.Policy().Quit == QuitApproval
		switch g.Ctrl.OnQuit() {
		case ActionHide:
			return QuitResult{Outcome: QuitHide, Reason: "quit_hidden_by_policy"}
		case ActionQuit:
			approvedLocally = approvalPolicy
		case ActionAskApproval:
			if g.Approvals == nil {
				return QuitResult{Outcome: QuitDeferred, Reason: "guardian_approval_required"}
			}
			// Record (or refresh) the guardian request on the node and see
			// whether a guardian has approved it already.
			g.setWaiting(true)
			t := g.Timeout
			if t <= 0 {
				t = 3 * time.Second
			}
			cctx, cancel := context.WithTimeout(ctx, t)
			_, _ = g.Approvals.RequestQuitApproval(cctx)
			cancel()
			askNode = true
		}
	}
	if !force && g.Node != nil {
		t := g.Timeout
		if t <= 0 {
			t = 3 * time.Second
		}
		cctx, cancel := context.WithTimeout(ctx, t)
		q, err := g.Node.CheckQuit(cctx)
		cancel()
		if err == nil && askNode && q.Allow {
			// A guardian approved on the node: use that one approval.
			if q.Approval != nil && q.Approval.State == "approved" {
				g.amu.Lock()
				g.approvedID = q.Approval.ID
				g.amu.Unlock()
			}
			g.setWaiting(false)
			return g.shutdown()
		}
		if err == nil && !q.Allow {
			reason := "node_refused_quit"
			if len(q.Reasons) > 0 {
				reason = q.Reasons[0]
			}
			if approvedLocally {
				// One guardian approval was recorded locally: drop only the
				// approval reason and still honour every other refusal.
				var rest []string
				for _, rr := range q.Reasons {
					if rr != "guardian_approval_required" {
						rest = append(rest, rr)
					}
				}
				if len(rest) == 0 {
					return g.shutdown()
				}
				reason = rest[0]
			}
			if reason == "guardian_quit_hidden" {
				return QuitResult{Outcome: QuitHide, Reason: reason}
			}
			if reason == "guardian_approval_required" && g.Approvals != nil && !askNode {
				cctx, cancel := context.WithTimeout(ctx, t)
				_, _ = g.Approvals.RequestQuitApproval(cctx)
				cancel()
				g.setWaiting(true)
			}
			if askNode || reason == "guardian_approval_required" {
				g.deferred()
			}
			return QuitResult{Outcome: QuitDeferred, Reason: reason}
		}
		if askNode && err != nil {
			g.deferred()
			return QuitResult{Outcome: QuitDeferred, Reason: "guardian_approval_required"}
		}
	}
	if askNode {
		// No node to ask: stay deferred.
		g.deferred()
		return QuitResult{Outcome: QuitDeferred, Reason: "guardian_approval_required"}
	}
	g.setWaiting(false)
	return g.shutdown()
}

func (g *QuitGuard) setWaiting(w bool) {
	g.amu.Lock()
	g.waiting = w
	g.amu.Unlock()
}

// WaitingForApproval reports whether a quit is waiting for a guardian.
func (g *QuitGuard) WaitingForApproval() bool {
	g.amu.Lock()
	defer g.amu.Unlock()
	return g.waiting
}

func (g *QuitGuard) deferred() {
	if g.OnDeferred != nil {
		g.OnDeferred()
	}
}

// shutdown stops the owned child gracefully and verifies it is gone.
func (g *QuitGuard) shutdown() QuitResult {
	if g.Child == nil {
		return QuitResult{Outcome: QuitDone}
	}
	err := g.Child.Stop()
	if verr := g.Child.VerifyStopped(); verr != nil {
		return QuitResult{Outcome: QuitFailed, Reason: "node_child_still_running", Err: errors.Join(err, verr)}
	}
	g.amu.Lock()
	id := g.approvedID
	g.approvedID = ""
	g.amu.Unlock()
	if id != "" && g.Approvals != nil {
		cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = g.Approvals.ConsumeQuitApproval(cctx, id)
		cancel()
	}
	return QuitResult{Outcome: QuitDone, Err: err}
}
