package chatwire

import (
	"context"
	"sync"
	"time"

	"skeinworks/shim/internal/node/chatloop"
	"skeinworks/shim/internal/store"
)

// DB is the subset of the server store access the chat tool wiring needs.
type DB interface {
	Update(f func(db *store.DB) error) error
	View(f func(db *store.DB) error) error
}

// StoreAudit writes loop audit entries to the database.
type StoreAudit struct {
	DB  DB
	Now func() time.Time
}

func (a StoreAudit) Record(e chatloop.AuditEntry) {
	_ = a.DB.Update(func(db *store.DB) error {
		db.EnsureChatToolsTables()
		db.ChatToolAuditAdd(store.ChatToolAuditRow{Kind: e.Kind, TurnID: e.TurnID, BotID: e.BotID, CallID: e.CallID, Tool: e.Tool,
			ArgDigest: e.ArgDigest, Actor: e.Actor, Outcome: e.Outcome, Reason: e.Reason, GrantKind: e.GrantKind,
			Bytes: e.Bytes, ExitCode: e.ExitCode, DurationMs: e.DurationMs}, nowMs(a.Now))
		return nil
	})
}

func nowMs(f func() time.Time) int64 {
	if f == nil {
		return time.Now().UnixMilli()
	}
	return f().UnixMilli()
}

// StoreJournal keeps the journal of writes and commands in the database.
type StoreJournal struct {
	DB  DB
	Now func() time.Time
}

func (j StoreJournal) Started(turnID, callID, tool, digest string) error {
	return j.DB.Update(func(db *store.DB) error {
		db.EnsureChatToolsTables()
		db.ChatToolJournalStart(turnID, callID, tool, digest, nowMs(j.Now))
		return nil
	})
}

func (j StoreJournal) Finished(turnID, callID, status string) error {
	return j.DB.Update(func(db *store.DB) error {
		db.EnsureChatToolsTables()
		db.ChatToolJournalFinish(turnID, callID, status, nowMs(j.Now))
		return nil
	})
}

func (j StoreJournal) Unfinished() []chatloop.JournalEntry {
	var out []chatloop.JournalEntry
	_ = j.DB.View(func(db *store.DB) error {
		return nil
	})
	// Reads need the tables; create them in a write first.
	_ = j.DB.Update(func(db *store.DB) error {
		db.EnsureChatToolsTables()
		for _, r := range db.ChatToolJournalUnfinished() {
			out = append(out, chatloop.JournalEntry{TurnID: r.TurnID, CallID: r.CallID, Tool: r.Tool, Digest: r.Digest})
		}
		return nil
	})
	return out
}

func (j StoreJournal) MarkInterrupted(turnID, callID string) error {
	return j.Finished(turnID, callID, "interrupted")
}

// StoreCounters persists the child caps and hourly tainted-block count.
type StoreCounters struct {
	DB DB
}

func (c StoreCounters) MinorUsage(minor, day string) (int, int) {
	var p, d int
	_ = c.DB.Update(func(db *store.DB) error {
		db.EnsureChatToolsTables()
		p = db.ChatToolMinorPendingCount(minor)
		d = db.ChatToolMinorDaily(minor, day)
		return nil
	})
	return p, d
}

func (c StoreCounters) MinorAdd(proposalID, minor, day string) {
	_ = c.DB.Update(func(db *store.DB) error {
		db.EnsureChatToolsTables()
		db.ChatToolMinorPendingAdd(proposalID, minor, time.Now().UnixMilli())
		db.ChatToolMinorDailyAdd(minor, day)
		return nil
	})
}

func (c StoreCounters) MinorDone(proposalID string) {
	_ = c.DB.Update(func(db *store.DB) error {
		db.EnsureChatToolsTables()
		db.ChatToolMinorPendingRemove(proposalID)
		return nil
	})
}

func (c StoreCounters) TaintedBlock(bot string, now time.Time) int {
	var n int
	_ = c.DB.Update(func(db *store.DB) error {
		db.EnsureChatToolsTables()
		db.ChatToolTaintedBlockAdd(bot, now.UnixMilli())
		n = db.ChatToolTaintedBlocksSince(bot, now.Add(-time.Hour).UnixMilli())
		return nil
	})
	return n
}

// ClearStalePending drops child pending approvals left by a restart.
func ClearStalePending(db DB) {
	_ = db.Update(func(d *store.DB) error {
		d.EnsureChatToolsTables()
		d.ChatToolMinorPendingClear()
		return nil
	})
}

// BlockedApprovals is the approvals implementation used until the passkey
// approval work is merged. Every proposal is refused, so writes and
// commands never run. It is not an approver: nothing can approve through it.
type BlockedApprovals struct {
	mu    sync.Mutex
	props map[string]chatloop.Proposal
}

func (b *BlockedApprovals) Propose(ctx context.Context, p chatloop.Proposal) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.props == nil {
		b.props = map[string]chatloop.Proposal{}
	}
	b.props[p.ID] = p
	return nil
}

func (b *BlockedApprovals) Wait(ctx context.Context, id string) (chatloop.ApprovalDecision, error) {
	return chatloop.ApprovalDecision{Outcome: chatloop.DecisionDenied}, nil
}

func (b *BlockedApprovals) Close(id string) {
	b.mu.Lock()
	delete(b.props, id)
	b.mu.Unlock()
}

func (b *BlockedApprovals) Open(conversationID string) []chatloop.Proposal { return nil }
