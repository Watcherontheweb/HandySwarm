package expiry

// This file adds the two time-dependent checks Gate 3 calls over a confirmed
// interval (plan 4.3). The package stays a leaf: it imports nothing from
// internal (CONTRACTS 13) and reads no clock (R1). Every limit lives here.
//
// Windows are end-only (owner ruling R1). A window is in force from the moment
// its entry is admitted and only its end is checked: conservatively for use,
// eagerly for reduction. Nothing in this package, and nothing anywhere in
// Gate 3, can grant power because time has passed. The Gate 2 guard test in
// this package stays satisfied.

// Usable answers the conservative question a power-granting check asks: may
// this power be used now, judged against the confirmed interval of the
// admission checkpoint of the entry that carries it?
//
// ok is true only when the checkpoint is confirmed and the upper end of its
// confirmed interval is at or before notAfterMs: even the latest time the
// quorum will accept for that checkpoint is still inside the power's end.
//
// known is false while the checkpoint is unconfirmed. That is not a refusal:
// it is "no answer yet". The caller waits for citations, never for elapsed
// time. notAfterMs <= 0 means the power carries no end, so it is usable once
// the checkpoint is confirmed, exactly as Limit.NotAfterMs zero disables that
// kind of deadline in Gate 2.
func Usable(notAfterMs int64, confirmed bool, hiMs int64) (ok bool, known bool) {
	if !confirmed {
		return false, false
	}
	if notAfterMs <= 0 {
		return true, true
	}
	return hiMs <= notAfterMs, true
}

// ExpiredForReduce answers the eager question a power-reducing check asks: has
// this power expired? It fires when either the claimed time of the admission
// checkpoint or the confirmed lower end of the entry's causal past is at or
// after notAfterMs. Either one alone is enough: a reduction never waits for
// more citations.
//
// notAfterMs <= 0 means the power carries no end, so it never expires here.
// A floor of 0 (nothing confirmed yet) never fires, because 0 is below every
// positive deadline.
func ExpiredForReduce(notAfterMs, claimedMs, floorMs int64) bool {
	if notAfterMs <= 0 {
		return false
	}
	return claimedMs >= notAfterMs || floorMs >= notAfterMs
}
