// Package cheatflag holds the pure logic for cheat-audit status and its
// routing effect. The status strings are the G8-06 catalog entry values.
//
// An audit verdict is evidence, never a decision: Flag only records that an
// audit flagged a model. AdminClear and AdminConfirm are decisions and
// require the caller to pass adminSigned true (a signed admin action).
// Nothing is approved by a timer, an agent or the server. Default deny:
// unknown statuses are refused everywhere.
//
// A confirmed flag never removes or retires a model by itself. Routing O15
// down-ranks flagged models through Penalty below; retirement is a separate
// admin decision made through catalog.model_retire. The next slice wires
// this package into the routing path; nothing in this package reads the
// clock, the network or the store.
package cheatflag

import "errors"

// Status is a cheat-audit status.
type Status string

const (
	StatusClear            Status = "clear"
	StatusFlagged          Status = "flagged"
	StatusClearedByAdmin   Status = "cleared_by_admin"
	StatusConfirmedByAdmin Status = "confirmed_by_admin"
)

var (
	ErrUnknownStatus = errors.New("cheatflag: unknown status")
	ErrTransition    = errors.New("cheatflag: transition refused")
	ErrUnsigned      = errors.New("cheatflag: admin action needs a signed action")
	ErrEmptyEvidence = errors.New("cheatflag: flag needs evidence")
)

// Routing multipliers. Penalty only ever down-ranks; it never excludes.
const (
	PenaltyNone    = 1.0
	PenaltyFlagged = 0.5
)

func known(s Status) bool {
	switch s {
	case StatusClear, StatusFlagged, StatusClearedByAdmin, StatusConfirmedByAdmin:
		return true
	default:
		return false
	}
}

// Flag moves clear or cleared_by_admin to flagged. evidence is a reference to
// the audit verdict (for example an entry hash); it is never logged and never
// appears in an error string.
func Flag(status Status, evidence string) (Status, error) {
	if !known(status) {
		return status, ErrUnknownStatus
	}
	if evidence == "" {
		return status, ErrEmptyEvidence
	}
	switch status {
	case StatusClear, StatusClearedByAdmin:
		return StatusFlagged, nil
	default:
		return status, ErrTransition
	}
}

// AdminClear moves flagged to cleared_by_admin. It requires adminSigned true.
func AdminClear(status Status, adminSigned bool) (Status, error) {
	if !known(status) {
		return status, ErrUnknownStatus
	}
	if !adminSigned {
		return status, ErrUnsigned
	}
	if status != StatusFlagged {
		return status, ErrTransition
	}
	return StatusClearedByAdmin, nil
}

// AdminConfirm moves flagged to confirmed_by_admin. It requires adminSigned
// true. Confirmation never retires or removes a model by itself.
func AdminConfirm(status Status, adminSigned bool) (Status, error) {
	if !known(status) {
		return status, ErrUnknownStatus
	}
	if !adminSigned {
		return status, ErrUnsigned
	}
	if status != StatusFlagged {
		return status, ErrTransition
	}
	return StatusConfirmedByAdmin, nil
}

// Penalty returns the routing multiplier in (0,1]: 1 for clear and
// cleared_by_admin, 0.5 for flagged and confirmed_by_admin. An unknown status
// is refused (default deny); the returned value must not be used with an
// error. A model is never excluded by this package.
func Penalty(status Status) (float64, error) {
	switch status {
	case StatusClear, StatusClearedByAdmin:
		return PenaltyNone, nil
	case StatusFlagged, StatusConfirmedByAdmin:
		return PenaltyFlagged, nil
	default:
		return 0, ErrUnknownStatus
	}
}
