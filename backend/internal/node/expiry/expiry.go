// Package expiry is the only place in Gate 2 where the passage of time may
// take power away from a node entry.
//
// The rule (owner ruling item 7): a setup code may die after 24 hours, and an
// entry that has not been used for a while may go stale. Time moves in one
// direction only. Elapsed time never grants, never approves and never
// releases authority; it can only remove it.
//
// Limit carries at most two kinds of deadline. NotAfterMs is an absolute
// deadline in milliseconds. IdleMs is a deadline measured from the last time
// the entry was seen in use. Zero means "no limit of that kind", so a Limit
// with both fields zero is unbounded and never expires.
//
// Expired and Effective are the entire API. There is no way to express a
// start-of-validity, a waiting period before an entry may be used, or any
// other authority produced by the passage of time. Later gates that add real
// windows must edit TestG2Expiry_NoTimeUnlockFields in this package
// deliberately.
//
// Time source: for an entry check in Gate 2, nowMs is the node time of that
// entry's admission checkpoint. The verifier's own wall clock is never read.
// Callers pass nowMs in; nothing in this package reads a clock.
package expiry

// Limit is a pair of deadlines that may end an entry. Zero means "no limit of
// that kind". Both kinds are evaluated independently and either one is enough.
type Limit struct {
	// NotAfterMs is an absolute deadline. The entry is expired once
	// nowMs >= NotAfterMs. Zero disables this kind.
	NotAfterMs int64
	// IdleMs is a deadline measured from lastActiveMs. The entry is expired
	// once nowMs-lastActiveMs >= IdleMs. Zero disables this kind.
	IdleMs int64
}

// Expired reports whether l has been reached at nowMs, given that the entry
// was last seen in use at lastActiveMs. It is monotone in nowMs: with
// lastActiveMs fixed, once Expired is true it stays true for every later
// nowMs.
func Expired(l Limit, nowMs, lastActiveMs int64) bool {
	if l.NotAfterMs > 0 && nowMs >= l.NotAfterMs {
		return true
	}
	if l.IdleMs > 0 && lastActiveMs <= nowMs && nowMs-lastActiveMs >= l.IdleMs {
		return true
	}
	return false
}

// Effective reports whether an entry that is otherwise valid (valid) is still
// in force at nowMs. An entry that is not valid is never in force, at any
// time, whatever the limit says.
func Effective(valid bool, l Limit, nowMs, lastActiveMs int64) bool {
	return valid && !Expired(l, nowMs, lastActiveMs)
}
