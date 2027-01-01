package approvalctx

import (
	"strings"
	"testing"
)

// declogClock is an injected clock: no sleeps, no wall clock reads.
type declogClock struct{ ms int64 }

func (c *declogClock) Now() int64   { return c.ms }
func (c *declogClock) Set(ms int64) { c.ms = ms }

// 2024-03-01T12:00:00Z and 2024-03-02T12:00:00Z in milliseconds.
const (
	declogDayOneMs = int64(1709294400000)
	declogDayTwoMs = int64(1709380800000)
)

func declogJournal(t *testing.T) (*Journal, *declogClock) {
	t.Helper()
	c := &declogClock{ms: declogDayOneMs}
	return NewJournalWithClock(c.Now), c
}

func declogRecord(task, kind string, outcome DecisionOutcome) DecisionRecord {
	return DecisionRecord{
		TaskID:  task,
		Kind:    kind,
		Tier:    Tier(0),
		Rules:   []string{"r1", "r3"},
		Method:  MethodRule,
		Reason:  "short reason",
		Outcome: outcome,
	}
}

func TestG3Declog_EachOutcomeLogged(t *testing.T) {
	j, _ := declogJournal(t)
	for _, o := range Outcomes() {
		r := declogRecord("task-1", "tool_call", o)
		if o == DecisionRevoked {
			r.Method = MethodRevoke
			r.Approver = "owner-1"
		}
		if _, err := j.Log(r); err != nil {
			t.Fatalf("outcome %s refused: %v", o, err)
		}
	}
	recs := j.Records()
	if len(recs) != len(Outcomes()) {
		t.Fatalf("journal holds %d records, want %d", len(recs), len(Outcomes()))
	}
	for i, o := range Outcomes() {
		if recs[i].Outcome != o {
			t.Fatalf("record %d is %q, want %q", i, recs[i].Outcome, o)
		}
		if recs[i].Seq != uint64(i+1) {
			t.Fatalf("record %d has seq %d", i, recs[i].Seq)
		}
	}
}

func TestG3Declog_NoContentInLog(t *testing.T) {
	j, _ := declogJournal(t)
	body := strings.Repeat("a", MaxReasonRunes+1)

	blank := declogRecord("task-1", "tool_call", DecisionAllowed)
	blank.Reason = "   "
	if _, err := j.Log(blank); err == nil {
		t.Fatal("a record with no reason was journalled")
	}

	long := declogRecord("task-1", "tool_call", DecisionAllowed)
	long.Reason = body
	if _, err := j.Log(long); err == nil {
		t.Fatal("a reason longer than a reason was journalled")
	}

	pasted := declogRecord("task-1", "tool_call", DecisionAllowed)
	pasted.Reason = "first line\nsecond line of a pasted body"
	if _, err := j.Log(pasted); err == nil {
		t.Fatal("a reason carrying a message body was journalled")
	}

	good := declogRecord("task-1", "tool_call", DecisionAllowed)
	good.Reason = "rule r3 matched"
	rec, err := j.Log(good)
	if err != nil {
		t.Fatalf("a short reason was refused: %v", err)
	}
	if strings.Contains(rec.Line(), "rule r3 matched") {
		t.Fatal("the log line renders the reason")
	}
	for _, r := range j.Records() {
		if strings.Contains(r.Line(), body) {
			t.Fatal("the journal line carries content")
		}
		if strings.Contains(r.Line(), "rule r3 matched") {
			t.Fatal("the journal line carries the reason text")
		}
	}
}

func TestG3Declog_AutoAllowedListed(t *testing.T) {
	j, _ := declogJournal(t)
	if _, err := j.Log(declogRecord("task-1", "tool_call", DecisionAutoAllowed)); err != nil {
		t.Fatalf("auto-allowed decision refused: %v", err)
	}
	plain := declogRecord("task-2", "tool_call", DecisionDenied)
	plain.Reason = "denied by rule"
	if _, err := j.Log(plain); err != nil {
		t.Fatalf("denied decision refused: %v", err)
	}
	items := j.Review()
	if len(items) != 1 {
		t.Fatalf("review list holds %d items, want 1", len(items))
	}
	if items[0].TaskID != "task-1" || items[0].Outcome != DecisionAutoAllowed {
		t.Fatalf("review item is %+v", items[0])
	}
	if !items[0].Revocable {
		t.Fatal("an auto-allowed action is not revocable")
	}
}

func TestG3Declog_ReviewShowsGrantsAndWidenedEntries(t *testing.T) {
	j, _ := declogJournal(t)
	grant := declogRecord("task-1", KindDirectionGrant, DecisionAllowed)
	grant.GrantCreated = true
	if _, err := j.Log(grant); err != nil {
		t.Fatalf("direction grant refused: %v", err)
	}
	wide := declogRecord("task-2", KindAutoAllowChange, DecisionAllowed)
	wide.Widened = true
	wide.ListAdded = true
	if _, err := j.Log(wide); err != nil {
		t.Fatalf("widened entry refused: %v", err)
	}
	items := j.Review()
	if len(items) != 2 {
		t.Fatalf("review list holds %d items, want 2", len(items))
	}
	if items[0].RevokeKind != RevokeGrant {
		t.Fatalf("first item revoke kind is %q", items[0].RevokeKind)
	}
	if items[1].RevokeKind != RevokeWidened {
		t.Fatalf("second item revoke kind is %q", items[1].RevokeKind)
	}
}

func TestG3Declog_RevokeRemovesFromReview(t *testing.T) {
	j, _ := declogJournal(t)
	j.SetAdmins(func(p string) bool { return p == "owner-1" })
	g := declogRecord("task-1", KindDirectionGrant, DecisionAllowed)
	g.GrantCreated = true
	rec, err := j.Log(g)
	if err != nil {
		t.Fatalf("direction grant refused: %v", err)
	}
	if err := j.Revoke(rec.Seq, "owner-1"); err != nil {
		t.Fatalf("revoke refused: %v", err)
	}
	items := j.Review()
	if len(items) != 1 || !items[0].Revoked || items[0].Revocable {
		t.Fatalf("review after revoke is %+v", items)
	}
	recs := j.Records()
	last := recs[len(recs)-1]
	if last.Outcome != DecisionRevoked || last.Approver != "owner-1" || !last.GrantRevoked {
		t.Fatalf("revocation record is %+v", last)
	}
}

func TestG3Declog_SummaryCountsMatchJournal(t *testing.T) {
	j, _ := declogJournal(t)
	logged := []DecisionRecord{
		declogRecord("task-1", "tool_call", DecisionAutoAllowed),
		declogRecord("task-2", "tool_call", DecisionAllowed),
		declogRecord("task-3", "tool_call", DecisionDenied),
		declogRecord("task-4", "tool_call", DecisionRefused),
	}
	for _, r := range logged {
		if _, err := j.Log(r); err != nil {
			t.Fatalf("record refused: %v", err)
		}
	}
	rev := declogRecord("task-5", "tool_call", DecisionRevoked)
	rev.Method = MethodRevoke
	rev.Approver = "owner-1"
	if _, err := j.Log(rev); err != nil {
		t.Fatalf("revocation refused: %v", err)
	}
	sum := j.Summary(declogDayOneMs)
	if sum.Total != j.Len() {
		t.Fatalf("summary total %d, journal %d", sum.Total, j.Len())
	}
	total := 0
	for _, o := range Outcomes() {
		want := 0
		for _, r := range j.Records() {
			if r.Outcome == o {
				want++
			}
		}
		if sum.Counts[o] != want {
			t.Fatalf("outcome %s counted %d, journal %d", o, sum.Counts[o], want)
		}
		total += want
	}
	if total != sum.Total {
		t.Fatalf("counts add to %d, total %d", total, sum.Total)
	}
	if len(sum.AutoAllowed) != 1 || sum.AutoAllowed[0].TaskID != "task-1" {
		t.Fatalf("summary auto-allowed list is %+v", sum.AutoAllowed)
	}
	if sum.Shareable() {
		t.Fatal("the daily summary claims to be shareable")
	}
}

func TestG3Declog_SummaryExcludesOtherDays(t *testing.T) {
	j, c := declogJournal(t)
	if _, err := j.Log(declogRecord("task-1", "tool_call", DecisionAllowed)); err != nil {
		t.Fatalf("record refused: %v", err)
	}
	c.Set(declogDayTwoMs)
	if _, err := j.Log(declogRecord("task-2", "tool_call", DecisionDenied)); err != nil {
		t.Fatalf("record refused: %v", err)
	}
	first := j.Summary(declogDayOneMs)
	if first.Total != 1 || first.Day != DayUTC(declogDayOneMs) {
		t.Fatalf("first day summary is %+v", first)
	}
	if first.Counts[DecisionDenied] != 0 {
		t.Fatal("the first day summary counts a later day")
	}
	second := j.Summary(declogDayTwoMs)
	if second.Total != 1 || second.Counts[DecisionAllowed] != 0 {
		t.Fatalf("second day summary is %+v", second)
	}
}

func TestG3Declog_SummaryCountsGrantsAndListChanges(t *testing.T) {
	j, _ := declogJournal(t)
	g := declogRecord("task-1", KindDirectionGrant, DecisionAllowed)
	g.GrantCreated = true
	if _, err := j.Log(g); err != nil {
		t.Fatalf("grant refused: %v", err)
	}
	w := declogRecord("task-2", KindAutoAllowChange, DecisionAllowed)
	w.ListAdded = true
	if _, err := j.Log(w); err != nil {
		t.Fatalf("list change refused: %v", err)
	}
	sum := j.Summary(declogDayOneMs)
	if sum.GrantsCreated != 1 || sum.ListAdded != 1 || sum.GrantsRevoked != 0 || sum.ListRemoved != 0 {
		t.Fatalf("summary is %+v", sum)
	}
}

type declogSink struct{ shown []DailySummary }

func (s *declogSink) Show(daily DailySummary) { s.shown = append(s.shown, daily) }

type declogSender struct{ calls int }

func (s *declogSender) Send() { s.calls++ }

func TestG3Declog_SummarySendsNothing(t *testing.T) {
	j, _ := declogJournal(t)
	sender := &declogSender{}
	sink := &declogSink{}
	j.SetSummarySink(sink)
	if _, err := j.Log(declogRecord("task-1", "tool_call", DecisionAutoAllowed)); err != nil {
		t.Fatalf("record refused: %v", err)
	}
	sum, err := j.ShowSummary(declogDayOneMs)
	if err != nil {
		t.Fatalf("showing the summary failed: %v", err)
	}
	if len(sink.shown) != 1 || sink.shown[0].Total != sum.Total {
		t.Fatalf("the local sink did not show the summary: %+v", sink.shown)
	}
	if sender.calls != 0 {
		t.Fatal("the daily summary sent a message outside the node")
	}
	if sum.Shareable() {
		t.Fatal("the daily summary claims to be shareable")
	}
}

func TestG3Declog_RefusesNoTask(t *testing.T) {
	j, _ := declogJournal(t)
	r := declogRecord("", "tool_call", DecisionAllowed)
	if _, err := j.Log(r); err == nil {
		t.Fatal("a decision with no task was journalled")
	}
}

func TestG3Declog_RefusesNoKind(t *testing.T) {
	j, _ := declogJournal(t)
	r := declogRecord("task-1", "", DecisionAllowed)
	if _, err := j.Log(r); err == nil {
		t.Fatal("a decision with no action kind was journalled")
	}
}

func TestG3Declog_RefusesNoReason(t *testing.T) {
	j, _ := declogJournal(t)
	r := declogRecord("task-1", "tool_call", DecisionAllowed)
	r.Reason = "   "
	if _, err := j.Log(r); err == nil {
		t.Fatal("a decision with no short reason was journalled")
	}
}

func TestG3Declog_RefusesUnknownOutcome(t *testing.T) {
	j, _ := declogJournal(t)
	r := declogRecord("task-1", "tool_call", DecisionOutcome("maybe"))
	if _, err := j.Log(r); err == nil {
		t.Fatal("an unknown outcome was journalled")
	}
}

func TestG3Declog_RefusesReasonTooLong(t *testing.T) {
	j, _ := declogJournal(t)
	r := declogRecord("task-1", "tool_call", DecisionAllowed)
	r.Reason = strings.Repeat("x", MaxReasonRunes+1)
	if _, err := j.Log(r); err == nil {
		t.Fatal("an over-long reason was journalled")
	}
}

func TestG3Declog_RefusesBodyInReason(t *testing.T) {
	j, _ := declogJournal(t)
	r := declogRecord("task-1", "tool_call", DecisionAllowed)
	r.Reason = "line one\nline two"
	if _, err := j.Log(r); err == nil {
		t.Fatal("a reason carrying a body was journalled")
	}
}

func TestG3Declog_RefusesSignedWithoutApprover(t *testing.T) {
	j, _ := declogJournal(t)
	r := declogRecord("task-1", "tool_call", DecisionRevoked)
	r.Method = MethodRevoke
	if _, err := j.Log(r); err == nil {
		t.Fatal("a revoked decision with no approver was journalled")
	}
}

func TestG3Declog_RefusesApproverOnUnsigned(t *testing.T) {
	j, _ := declogJournal(t)
	r := declogRecord("task-1", "tool_call", DecisionAllowed)
	r.Approver = "owner-1"
	if _, err := j.Log(r); err == nil {
		t.Fatal("an approver on an unsigned decision was journalled")
	}
}

func TestG3Declog_RefusesNodeAsApprover(t *testing.T) {
	j, _ := declogJournal(t)
	r := declogRecord("task-1", "tool_call", DecisionRevoked)
	r.Method = MethodRevoke
	r.Approver = NodePrincipal
	if _, err := j.Log(r); err == nil {
		t.Fatal("the node signed for the user")
	}
	if err := j.Revoke(1, NodePrincipal); err == nil {
		t.Fatal("the node revoked for the user")
	}
}

func TestG3Declog_RefusesModelDownloadAutoAllow(t *testing.T) {
	j, _ := declogJournal(t)
	r := declogRecord("task-1", KindModelDownload, DecisionAutoAllowed)
	if _, err := j.Log(r); err == nil {
		t.Fatal("a model download was auto-allowed")
	}
	signed := declogRecord("task-1", KindModelDownload, DecisionAllowed)
	signed.Method = MethodSigned
	signed.Approver = "owner-1"
	if _, err := j.Log(signed); err != nil {
		t.Fatalf("a signed model download was refused: %v", err)
	}
}

func TestG3Declog_RefusesRevokeUnknown(t *testing.T) {
	j, _ := declogJournal(t)
	if err := j.Revoke(99, "owner-1"); err == nil {
		t.Fatal("revoking an unknown decision succeeded")
	}
}

func TestG3Declog_RefusesRevokeTwice(t *testing.T) {
	j, _ := declogJournal(t)
	g := declogRecord("task-1", KindDirectionGrant, DecisionAllowed)
	g.GrantCreated = true
	rec, err := j.Log(g)
	if err != nil {
		t.Fatalf("grant refused: %v", err)
	}
	if err := j.Revoke(rec.Seq, "owner-1"); err != nil {
		t.Fatalf("revoke refused: %v", err)
	}
	if err := j.Revoke(rec.Seq, "owner-1"); err == nil {
		t.Fatal("a decision was revoked twice")
	}
}

func TestG3Declog_RefusesRevokeNotRevocable(t *testing.T) {
	j, _ := declogJournal(t)
	rec, err := j.Log(declogRecord("task-1", "tool_call", DecisionDenied))
	if err != nil {
		t.Fatalf("record refused: %v", err)
	}
	if err := j.Revoke(rec.Seq, "owner-1"); err == nil {
		t.Fatal("a decision that is not on the review list was revoked")
	}
}

func TestG3Declog_RefusesRevokeWithoutAdmin(t *testing.T) {
	j, _ := declogJournal(t)
	j.SetAdmins(func(p string) bool { return p == "owner-1" })
	w := declogRecord("task-1", KindAutoAllowChange, DecisionAllowed)
	w.Widened = true
	rec, err := j.Log(w)
	if err != nil {
		t.Fatalf("widened entry refused: %v", err)
	}
	if err := j.Revoke(rec.Seq, "adult-1"); err == nil {
		t.Fatal("a widened entry was revoked without an admin")
	}
	if err := j.Revoke(rec.Seq, "owner-1"); err != nil {
		t.Fatalf("an admin revoke was refused: %v", err)
	}
}

func TestG3Declog_RefusesRevokeWithoutApprover(t *testing.T) {
	j, _ := declogJournal(t)
	g := declogRecord("task-1", KindDirectionGrant, DecisionAllowed)
	g.GrantCreated = true
	rec, err := j.Log(g)
	if err != nil {
		t.Fatalf("grant refused: %v", err)
	}
	if err := j.Revoke(rec.Seq, "  "); err == nil {
		t.Fatal("a revoke with no approver succeeded")
	}
}
