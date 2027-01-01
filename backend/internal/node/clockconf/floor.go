package clockconf

// This file turns a confirmed clock interval into the two answers the fold and
// the later gates need about a power that carries an end:
//
//   - may this power be used now? (conservative: it waits for citations, never
//     for elapsed time)
//   - has this power expired? (eager: the claimed time or the confirmed lower
//     end of the causal past is enough)
//
// clockconf stays a pure helper package: it imports neither fold nor authlog
// (CONTRACTS 13). The fold owns the ancestry index, computes the causal-past
// checkpoint set itself and calls Floor with it. Nothing here reads a clock,
// a wall clock or the node's current heads (R1).

// Floor returns the largest confirmed lower end (Lo) among the checkpoints the
// caller passes as the entry's causal past: the admission checkpoints of its
// parents and the checkpoints those cite.
//
// The set is always the caller's. Floor never looks at the node's current
// heads, so a node that stalls, omits citations or colludes cannot move the
// floor except by adding evidence the quorum confirms. An unconfirmed
// checkpoint contributes nothing: it is not an answer, and waiting for it is
// not the same as waiting for time to pass.
//
// An empty causal past, or a causal past in which nothing is confirmed, gives
// 0. Callers read 0 as "no confirmed lower end yet": expiry.ExpiredForReduce
// only fires at or after a positive deadline, so 0 never reduces a power.
func Floor(causalPast []Point, chains map[string][]Point, quorum []string) int64 {
	floor := int64(0)
	for _, p := range causalPast {
		r := Confirm(quorum, chains, p)
		if !r.Confirmed {
			continue
		}
		if r.Lo > floor {
			floor = r.Lo
		}
	}
	return floor
}

// AdmittedAfterExpiry reports whether an entry was admitted at or after the
// moment the power it carries ended, so the fold may treat it as void.
//
// It is a pure function of the log: the fold calls it with values it computed
// (the admission checkpoint's confirmed interval, the claimed time of that
// checkpoint and the causal-past floor) and gets the same answer after any
// rebuild, in any arrival order. No entry is appended and no state is written
// (the S7 exception: a void entry leaves no trace).
//
// notAfterMs <= 0 means the power carries no end, so nothing can be admitted
// after it. Otherwise the entry is void when any of the three time sources
// says the end has passed: the claimed time of its admission checkpoint, the
// confirmed lower end of its causal past, or the confirmed lower end of its
// own admission checkpoint. A claimed time alone is enough for a reduction,
// exactly as in expiry.ExpiredForReduce: time only ever takes power away.
func AdmittedAfterExpiry(admission Result, claimedMs, floorMs, notAfterMs int64) bool {
	if notAfterMs <= 0 {
		return false
	}
	if claimedMs >= notAfterMs {
		return true
	}
	if floorMs >= notAfterMs {
		return true
	}
	return admission.Confirmed && admission.Lo >= notAfterMs
}
