// G12-08: the decision journal, the review list and the local daily summary.
//
// Every approval decision is journalled: task id, action kind, tier, rule ids,
// decision method, the judge or council consulted with its verdict and a short
// reason, the outcome and, for signed actions, the approver. The journal never
// carries a message body, a prompt, a secret or a token.
//
// The journal is local only. The review list and the daily summary are shown in
// the node UI; nothing here sends a message outside the node.
package approvalctx

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// DayLayout is the single local day used by the daily summary.
const DayLayout = "2006-01-02"

// MaxReasonRunes caps the short reason a decision may carry. A reason is a
// phrase, not a body: anything longer is refused so that no message content can
// reach the journal.
const MaxReasonRunes = 240

// NodePrincipal is the node's own identity. The node never signs for the user,
// so it is never an approver and never revokes from the review list.
const NodePrincipal = "node"

// Action kinds the journal knows about. The list is open: any non-empty kind is
// journalled, these are the ones with a hard rule attached.
const (
	KindModelDownload   = "model_download"
	KindDirectionGrant  = "direction_grant"
	KindAutoAllowChange = "auto_allow_change"
)

// Decision methods. Nothing is approved by a timer, an agent, a model or the
// server: only a rule, a judge, a council or a signed human action lifts a
// restriction.
const (
	MethodAutoAllow = "auto_allow"
	MethodRule      = "rule"
	MethodJudge     = "judge"
	MethodCouncil   = "council"
	MethodSigned    = "signed"
	MethodRevoke    = "revoke"
)

// Revoke kinds shown on the review list.
const (
	RevokeAutoAllow = "auto_allow"
	RevokeWidened   = "widened_auto_allow"
	RevokeGrant     = "direction_grant"
)

// DecisionOutcome is the outcome of one journalled decision.
type DecisionOutcome string

const (
	DecisionAutoAllowed DecisionOutcome = "auto_allowed"
	DecisionAllowed     DecisionOutcome = "allowed"
	DecisionDenied      DecisionOutcome = "denied"
	DecisionRefused     DecisionOutcome = "refused"
	DecisionRevoked     DecisionOutcome = "revoked"
	DecisionUndone      DecisionOutcome = "undone"
)

// Outcomes lists every outcome the journal counts.
func Outcomes() []DecisionOutcome {
	return []DecisionOutcome{
		DecisionAutoAllowed,
		DecisionAllowed,
		DecisionDenied,
		DecisionRefused,
		DecisionRevoked,
		DecisionUndone,
	}
}

// KnownOutcome reports whether o is a journalled outcome.
func KnownOutcome(o DecisionOutcome) bool {
	for _, want := range Outcomes() {
		if o == want {
			return true
		}
	}
	return false
}

// DecisionRecord is one journalled approval decision. It carries ids, kinds,
// rule ids, a short reason and the outcome. It carries no message body, no
// prompt text, no seed, no token and no code.
type DecisionRecord struct {
	Seq          uint64
	AtMs         int64
	TaskID       string
	Kind         string
	Tier         Tier
	Rules        []string
	Method       string
	Judge        string
	Verdict      string
	Reason       string
	Outcome      DecisionOutcome
	Approver     string
	AutoAllow    bool
	Widened      bool
	GrantCreated bool
	GrantRevoked bool
	ListAdded    bool
	ListRemoved  bool
	Undoable     bool
}

// Line renders the record for a local log line. It never renders the reason,
// the judge verdict text or any content.
func (r DecisionRecord) Line() string {
	return fmt.Sprintf("seq=%d task=%s kind=%s tier=%s outcome=%s method=%s rules=%d",
		r.Seq, r.TaskID, r.Kind, r.Tier, r.Outcome, r.Method, len(r.Rules))
}

// RevokeKind names the review list row kind for the record, or the empty string
// when the record is not a review list row. A revocation entry is a journal
// line about a withdrawal, not a row to withdraw again.
func (r DecisionRecord) RevokeKind() string {
	if r.Method == MethodRevoke {
		return ""
	}
	switch {
	case r.GrantCreated || r.GrantRevoked:
		return RevokeGrant
	case r.Widened || r.ListAdded || r.ListRemoved:
		return RevokeWidened
	default:
		return RevokeAutoAllow
	}
}

// Reviewable reports whether the record belongs on the review list: an
// auto-allowed action, a direction grant created or revoked, or an auto-allow
// list change.
func (r DecisionRecord) Reviewable() bool {
	if r.Method == MethodRevoke {
		return false
	}
	return r.AutoAllow || r.Outcome == DecisionAutoAllowed || r.Widened ||
		r.GrantCreated || r.GrantRevoked || r.ListAdded || r.ListRemoved
}

// Revocable reports whether the record can be withdrawn from the review list.
// A record that only reports a withdrawal is not withdrawn again.
func (r DecisionRecord) Revocable() bool {
	if !r.Reviewable() {
		return false
	}
	return r.AutoAllow || r.Outcome == DecisionAutoAllowed || r.Widened ||
		r.GrantCreated || r.ListAdded
}

// Sensitive reports whether withdrawing the record needs an admin of equal or
// higher rank than the item.
func (r DecisionRecord) Sensitive() bool {
	return r.Tier.Hard() || r.Widened || r.ListAdded
}

// ReviewItem is one row of the review list.
type ReviewItem struct {
	Seq        uint64
	AtMs       int64
	TaskID     string
	Kind       string
	Tier       Tier
	Reason     string
	Outcome    DecisionOutcome
	Approver   string
	RevokeKind string
	Revocable  bool
	Revoked    bool
}

// DailySummary is the local daily summary built from the journal for one local
// day. It is shown in the node UI and never leaves the node.
type DailySummary struct {
	Day           string
	Total         int
	Counts        map[DecisionOutcome]int
	AutoAllowed   []ReviewItem
	GrantsCreated int
	GrantsRevoked int
	ListAdded     int
	ListRemoved   int
}

// Shareable is always false: the summary is local to the node.
func (s DailySummary) Shareable() bool { return false }

// SummarySink is a local, in-node display for the daily summary. It shows the
// summary; it does not send it anywhere.
type SummarySink interface {
	Show(s DailySummary)
}

// AdminFunc reports whether a principal is an admin. Revoking a sensitive
// review item needs an admin of equal or higher rank than the item.
type AdminFunc func(principal string) bool

var (
	ErrNoTask                     = errors.New("approvalctx: a journalled decision names no task")
	ErrNoKind                     = errors.New("approvalctx: a journalled decision names no action kind")
	ErrNoReason                   = errors.New("approvalctx: a journalled decision carries no short reason")
	ErrUnknownOutcome             = errors.New("approvalctx: a journalled decision carries an unknown outcome")
	ErrReasonTooLong              = errors.New("approvalctx: a journalled reason is too long to be a reason")
	ErrBodyInReason               = errors.New("approvalctx: a journalled reason carries message content")
	ErrNoApprover                 = errors.New("approvalctx: a signed decision names no approver")
	ErrUnexpectedApprover         = errors.New("approvalctx: only a signed or revoked decision names an approver")
	ErrNodeCannotApprove          = errors.New("approvalctx: the node never signs for the user")
	ErrModelDownloadNeedsApproval = errors.New("approvalctx: a model download is never auto-allowed")
	ErrNoRecord                   = errors.New("approvalctx: no journalled decision carries that id")
	ErrAlreadyRevoked             = errors.New("approvalctx: that decision is already revoked")
	ErrNotRevocable               = errors.New("approvalctx: that decision cannot be revoked")
	ErrNotAdmin                   = errors.New("approvalctx: revoking that decision needs an admin")
)

// DayUTC renders the local day of ms in UTC.
func DayUTC(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(DayLayout)
}

// CheckRecord applies every refusal rule to a decision before it is journalled.
func CheckRecord(r DecisionRecord) error {
	if strings.TrimSpace(r.TaskID) == "" {
		return ErrNoTask
	}
	if strings.TrimSpace(r.Kind) == "" {
		return ErrNoKind
	}
	if strings.TrimSpace(r.Reason) == "" {
		return ErrNoReason
	}
	if !KnownOutcome(r.Outcome) {
		return ErrUnknownOutcome
	}
	if strings.ContainsAny(r.Reason, "\n\r") {
		return ErrBodyInReason
	}
	if len([]rune(r.Reason)) > MaxReasonRunes {
		return ErrReasonTooLong
	}
	if r.Approver == NodePrincipal {
		return ErrNodeCannotApprove
	}
	if r.Outcome == DecisionRevoked && strings.TrimSpace(r.Approver) == "" {
		return ErrNoApprover
	}
	if r.Approver != "" && r.Method != MethodSigned && r.Method != MethodRevoke {
		return ErrUnexpectedApprover
	}
	if r.Outcome == DecisionAutoAllowed && r.Kind == KindModelDownload {
		return ErrModelDownloadNeedsApproval
	}
	return nil
}

// Journal keeps every approval decision of one node, in order.
type Journal struct {
	mu      sync.Mutex
	clock   func() int64
	records []DecisionRecord
	revoked map[uint64]bool
	sink    SummarySink
	admins  AdminFunc
}

// NewJournal is the default constructor: it injects the wall clock.
func NewJournal() *Journal {
	return NewJournalWithClock(func() int64 { return time.Now().UnixMilli() })
}

// NewJournalWithClock builds a journal on an injected clock. Tests inject their
// own clock; nothing here sleeps and nothing here reads the wall clock.
func NewJournalWithClock(clock func() int64) *Journal {
	if clock == nil {
		clock = func() int64 { return 0 }
	}
	return &Journal{clock: clock, revoked: map[uint64]bool{}}
}

// SetSummarySink installs the local node UI display for the daily summary.
func (j *Journal) SetSummarySink(s SummarySink) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.sink = s
}

// SetAdmins installs the admin check used by Revoke.
func (j *Journal) SetAdmins(fn AdminFunc) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.admins = fn
}

// Log journals one decision. It refuses a record that breaks a hard rule.
func (j *Journal) Log(r DecisionRecord) (DecisionRecord, error) {
	if err := CheckRecord(r); err != nil {
		return DecisionRecord{}, err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	r.Seq = uint64(len(j.records) + 1)
	r.AtMs = j.clock()
	r.Rules = append([]string(nil), r.Rules...)
	j.records = append(j.records, r)
	return r, nil
}

// Records returns a copy of the journal.
func (j *Journal) Records() []DecisionRecord {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]DecisionRecord, 0, len(j.records))
	for _, r := range j.records {
		r.Rules = append([]string(nil), r.Rules...)
		out = append(out, r)
	}
	return out
}

// Len is the number of journalled decisions.
func (j *Journal) Len() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.records)
}

// Review builds the review list: the auto-allowed actions, the direction grants
// created or revoked and the widened auto-allow entries, each with revoke where
// it is possible.
func (j *Journal) Review() []ReviewItem {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.reviewLocked()
}

func (j *Journal) reviewLocked() []ReviewItem {
	var out []ReviewItem
	for _, r := range j.records {
		if !r.Reviewable() {
			continue
		}
		revoked := j.revoked[r.Seq]
		out = append(out, ReviewItem{
			Seq:        r.Seq,
			AtMs:       r.AtMs,
			TaskID:     r.TaskID,
			Kind:       r.Kind,
			Tier:       r.Tier,
			Reason:     r.Reason,
			Outcome:    r.Outcome,
			Approver:   r.Approver,
			RevokeKind: r.RevokeKind(),
			Revocable:  !revoked && r.Revocable(),
			Revoked:    revoked,
		})
	}
	return out
}

// Revoke withdraws a review list item and journals the revocation. A sensitive
// item needs an admin; the node never revokes for the user.
func (j *Journal) Revoke(seq uint64, by string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if strings.TrimSpace(by) == "" {
		return ErrNoApprover
	}
	if by == NodePrincipal {
		return ErrNodeCannotApprove
	}
	var src *DecisionRecord
	for i := range j.records {
		if j.records[i].Seq == seq {
			src = &j.records[i]
			break
		}
	}
	if src == nil {
		return ErrNoRecord
	}
	if j.revoked[seq] {
		return ErrAlreadyRevoked
	}
	if !src.Revocable() {
		return ErrNotRevocable
	}
	if src.Sensitive() {
		if j.admins == nil || !j.admins(by) {
			return ErrNotAdmin
		}
	}
	j.revoked[seq] = true
	rec := DecisionRecord{
		TaskID:       src.TaskID,
		Kind:         src.Kind,
		Tier:         src.Tier,
		Method:       MethodRevoke,
		Reason:       "revoked from the review list",
		Outcome:      DecisionRevoked,
		Approver:     by,
		GrantRevoked: src.GrantCreated,
		ListRemoved:  src.ListAdded || src.Widened || src.AutoAllow || src.Outcome == DecisionAutoAllowed,
	}
	if err := CheckRecord(rec); err != nil {
		return err
	}
	rec.Seq = uint64(len(j.records) + 1)
	rec.AtMs = j.clock()
	j.records = append(j.records, rec)
	return nil
}

// Summary builds the daily summary for the local day of dayMs from the journal.
// It counts every outcome, lists the auto-allowed actions, the direction grants
// created or revoked and the auto-allow list changes. It sends nothing.
func (j *Journal) Summary(dayMs int64) DailySummary {
	day := DayUTC(dayMs)
	j.mu.Lock()
	defer j.mu.Unlock()
	out := DailySummary{Day: day, Counts: map[DecisionOutcome]int{}}
	for _, r := range j.records {
		if DayUTC(r.AtMs) != day {
			continue
		}
		out.Total++
		out.Counts[r.Outcome]++
		if r.GrantCreated {
			out.GrantsCreated++
		}
		if r.GrantRevoked {
			out.GrantsRevoked++
		}
		if r.ListAdded {
			out.ListAdded++
		}
		if r.ListRemoved {
			out.ListRemoved++
		}
		if r.Outcome == DecisionAutoAllowed {
			revoked := j.revoked[r.Seq]
			out.AutoAllowed = append(out.AutoAllowed, ReviewItem{
				Seq:        r.Seq,
				AtMs:       r.AtMs,
				TaskID:     r.TaskID,
				Kind:       r.Kind,
				Tier:       r.Tier,
				Reason:     r.Reason,
				Outcome:    r.Outcome,
				Approver:   r.Approver,
				RevokeKind: RevokeAutoAllow,
				Revocable:  !revoked && r.Revocable(),
				Revoked:    revoked,
			})
		}
	}
	return out
}

// ShowSummary builds the daily summary and shows it on the local node UI sink.
// It never sends a message outside the node.
func (j *Journal) ShowSummary(dayMs int64) (DailySummary, error) {
	sum := j.Summary(dayMs)
	j.mu.Lock()
	sink := j.sink
	j.mu.Unlock()
	if sink == nil {
		return sum, nil
	}
	sink.Show(sum)
	return sum, nil
}
