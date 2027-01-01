package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Guardian approval for approval-gated desktop Quit.
//
// skein-node has no existing request queue for "may this desktop quit"
// (the pending-change queue and the approval engine decide authority-log
// changes and tool calls), so the request is a record in
// <state>/gui/desktop-quit-request.json:
//
//	POST /desktop/quit-request {"action":"request"}  the desktop shell asks;
//	     creates (or returns) the pending request
//	GET  /desktop/quit-request                       the shell polls it
//	POST /desktop/quit-request {"action":"approve"|"deny","id":...}
//	     refused here: a guardian's decision is recorded only through
//	     desktopRoutes.DecideQuitRequest, so the shell cannot approve its own quit
//	POST /desktop/quit-request {"action":"consume","id":...}
//	     the shell uses up one approval when it actually quits
//
// GET /desktop/quit-check allows quitting under quit_policy "approval" only
// while the record is approved.

const (
	desktopQuitReqFile = "desktop-quit-request.json"
	quitPending        = "pending"
	quitApproved       = "approved"
	quitDenied         = "denied"
	quitConsumed       = "consumed"
)

var errSelfApprovalRefused = errors.New("self-approval of desktop quit request is refused")

type quitApproval struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	RequestedMs int64  `json:"requested_ms"`
	DecidedMs   int64  `json:"decided_ms,omitempty"`
	RequestedBy string `json:"requested_by,omitempty"`
	Device      string `json:"device,omitempty"`
	DecidedBy   string `json:"decided_by,omitempty"`
}

func (d *desktopRoutes) approvalPath() string {
	return filepath.Join(filepath.Dir(d.path), desktopQuitReqFile)
}

// loadApproval reads the record; nil when there is none.
func (d *desktopRoutes) loadApproval() *quitApproval {
	b, err := os.ReadFile(d.approvalPath())
	if err != nil {
		return nil
	}
	var q quitApproval
	if json.Unmarshal(b, &q) != nil || q.ID == "" {
		return nil
	}
	return &q
}

func (d *desktopRoutes) saveApproval(q *quitApproval) error {
	if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(q, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.approvalPath() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.approvalPath())
}

// requestQuitApproval returns the current pending or approved request, or
// starts a new pending one.
func (d *desktopRoutes) requestQuitApproval() (*quitApproval, error) {
	return d.requestQuitApprovalWith("", "")
}

func (d *desktopRoutes) requestQuitApprovalWith(requestedBy, device string) (*quitApproval, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if q := d.loadApproval(); q != nil && (q.State == quitPending || q.State == quitApproved) {
		return q, nil
	}
	var idb [8]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	if device == "" && d.p != nil && d.p.household != nil {
		device = d.p.household.nodeID
	}
	q := &quitApproval{
		ID:          hex.EncodeToString(idb[:]),
		State:       quitPending,
		RequestedMs: time.Now().UnixMilli(),
		RequestedBy: requestedBy,
		Device:      device,
	}
	return q, d.saveApproval(q)
}

// DecideQuitRequest records a guardian's approval or denial of request id.
// It is meant for the node's authenticated guardian routes.
func (d *desktopRoutes) DecideQuitRequest(id string, approve bool) (*quitApproval, error) {
	return d.DecideQuitRequestBy(id, approve, "")
}

// DecideQuitRequestBy records a guardian's approval or denial of request id
// and refuses self-approval when the deciding principal matches RequestedBy.
func (d *desktopRoutes) DecideQuitRequestBy(id string, approve bool, guardianPrincipal string) (*quitApproval, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	q := d.loadApproval()
	if q == nil || q.ID != id {
		return nil, errors.New("no such quit request")
	}
	if q.State != quitPending {
		return nil, errors.New("quit request is not pending")
	}
	if q.RequestedBy != "" && guardianPrincipal != "" && q.RequestedBy == guardianPrincipal {
		return nil, errSelfApprovalRefused
	}
	q.State = quitDenied
	if approve {
		q.State = quitApproved
	}
	q.DecidedBy = guardianPrincipal
	q.DecidedMs = time.Now().UnixMilli()
	return q, d.saveApproval(q)
}

func (d *desktopRoutes) consumeQuitApproval(id string) (*quitApproval, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	q := d.loadApproval()
	if q == nil || q.ID != id || q.State != quitApproved {
		return nil, errors.New("no approved quit request with that id")
	}
	q.State = quitConsumed
	return q, d.saveApproval(q)
}

func (d *desktopRoutes) quitRequest(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		d.mu.Lock()
		q := d.loadApproval()
		d.mu.Unlock()
		d.writeJSON(w, map[string]any{"request": q})
	case http.MethodPost:
		if r.Header.Get(desktopHeader) != "1" {
			writeGUIBridgeErr(w, http.StatusForbidden, "missing_desktop_header")
			return
		}
		var in struct {
			Action      string `json:"action"`
			ID          string `json:"id"`
			RequestedBy string `json:"requested_by,omitempty"`
			Device      string `json:"device,omitempty"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
			writeGUIBridgeErr(w, http.StatusBadRequest, "malformed_json")
			return
		}
		var (
			q   *quitApproval
			err error
		)
		switch in.Action {
		case "", "request":
			q, err = d.requestQuitApprovalWith(in.RequestedBy, in.Device)
		case "consume":
			q, err = d.consumeQuitApproval(in.ID)
		case "approve", "deny":
			writeGUIBridgeErr(w, http.StatusForbidden, "guardian_decision_not_accepted_here")
			return
		default:
			writeGUIBridgeErr(w, http.StatusBadRequest, "unknown_action")
			return
		}
		if err != nil {
			writeGUIBridgeErr(w, http.StatusConflict, "quit_request_conflict")
			return
		}
		d.writeJSON(w, map[string]any{"request": q})
	default:
		w.Header().Set("Allow", "GET, POST")
		writeGUIBridgeErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}
