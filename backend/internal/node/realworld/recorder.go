// Package realworld records the real-world-use metric from plain code
// observing events. It is kept separate from suite scores and never
// blended with them: nothing in this package computes, returns or
// combines a suite score. Signals come only from observed events, never
// from the model's own claims. No timestamps are stored; time to finish
// is kept as a duration only. The node wiring that calls
// Recorder.Observe lands in the next slice.
package realworld

import (
	"errors"
	"strings"
	"sync"
	"time"
)

// Outcome is the plain-language result of a piece of work.
type Outcome string

const (
	OutcomeAccepted Outcome = "accepted"
	OutcomeEdited   Outcome = "edited"
	OutcomeRedone   Outcome = "redone"
	OutcomeUnknown  Outcome = "unknown"
)

// Key identifies the thing being measured. Model and Category are
// required; Settings and Subtype are optional labels.
type Key struct {
	Model    string
	Settings string
	Category string
	Subtype  string
}

// EventKind names one observed signal.
type EventKind string

const (
	EventAccepted        EventKind = "accepted"
	EventEdited          EventKind = "edited"
	EventRedone          EventKind = "redone"
	EventRetry           EventKind = "retry"
	EventReviewFirstPass EventKind = "review.first_pass"
	EventReviewAfterFix  EventKind = "review.after_fix"
	EventThumbUp         EventKind = "thumb.up"
	EventThumbDown       EventKind = "thumb.down"
	EventFinish          EventKind = "finish"
	EventUnknown         EventKind = "unknown"
)

// Verdict values for reviewer events. An empty verdict means the
// reviewer gave no verdict; it is recorded as not reviewed, never as a
// pass.
const (
	VerdictPass = "pass"
	VerdictFail = "fail"
)

// Event is one observed signal. Duration is only meaningful for
// EventFinish and must never be negative.
type Event struct {
	Kind     EventKind
	Verdict  string
	Duration time.Duration
}

var (
	ErrEmptyModel       = errors.New("realworld: model is required")
	ErrEmptyCategory    = errors.New("realworld: category is required")
	ErrUnknownEvent     = errors.New("realworld: unknown event kind")
	ErrNegativeDuration = errors.New("realworld: duration must not be negative")
)

// Record holds the counters observed for one Key.
type Record struct {
	Key Key

	Accepted uint64
	Edited   uint64
	Redone   uint64
	Unknown  uint64
	Retries  uint64

	FirstPassPass        uint64
	FirstPassFail        uint64
	FirstPassNotReviewed uint64

	AfterFixPass        uint64
	AfterFixFail        uint64
	AfterFixNotReviewed uint64

	ThumbUp   uint64
	ThumbDown uint64

	FinishCount uint64
	FinishTotal time.Duration
}

// Rate pairs a rate with the number of samples it was computed from.
type Rate struct {
	Samples uint64
	Rate    float64
}

// Summary reports rates with their sample counts. It is not a score and
// is never combined with a suite score.
type Summary struct {
	Key Key

	Accepted Rate
	Edited   Rate
	Redone   Rate
	Unknown  Rate
	Retries  uint64

	FirstPassPass        Rate
	FirstPassFail        Rate
	FirstPassNotReviewed uint64

	AfterFixPass        Rate
	AfterFixFail        Rate
	AfterFixNotReviewed uint64

	ThumbUp   Rate
	ThumbDown Rate

	FinishCount uint64
	FinishMean  time.Duration
}

// Recorder accumulates real-world-use counters per Key.
type Recorder struct {
	mu   sync.Mutex
	recs map[Key]*Record
}

// NewRecorder returns an empty Recorder.
func NewRecorder() *Recorder {
	return &Recorder{recs: map[Key]*Record{}}
}

func knownEvent(k EventKind) bool {
	switch k {
	case EventAccepted, EventEdited, EventRedone, EventRetry,
		EventReviewFirstPass, EventReviewAfterFix,
		EventThumbUp, EventThumbDown, EventFinish, EventUnknown:
		return true
	}
	return false
}

// Observe records one event. It refuses an empty model or category, an
// unknown event kind and a negative duration.
func (r *Recorder) Observe(key Key, ev Event) error {
	if strings.TrimSpace(key.Model) == "" {
		return ErrEmptyModel
	}
	if strings.TrimSpace(key.Category) == "" {
		return ErrEmptyCategory
	}
	if ev.Duration < 0 {
		return ErrNegativeDuration
	}
	if !knownEvent(ev.Kind) {
		return ErrUnknownEvent
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.recs[key]
	if rec == nil {
		rec = &Record{Key: key}
		r.recs[key] = rec
	}
	switch ev.Kind {
	case EventAccepted:
		rec.Accepted++
	case EventEdited:
		rec.Edited++
	case EventRedone:
		rec.Redone++
	case EventRetry:
		rec.Retries++
	case EventReviewFirstPass:
		switch ev.Verdict {
		case VerdictPass:
			rec.FirstPassPass++
		case VerdictFail:
			rec.FirstPassFail++
		default:
			rec.FirstPassNotReviewed++
		}
	case EventReviewAfterFix:
		switch ev.Verdict {
		case VerdictPass:
			rec.AfterFixPass++
		case VerdictFail:
			rec.AfterFixFail++
		default:
			rec.AfterFixNotReviewed++
		}
	case EventThumbUp:
		rec.ThumbUp++
	case EventThumbDown:
		rec.ThumbDown++
	case EventFinish:
		rec.FinishCount++
		rec.FinishTotal += ev.Duration
	case EventUnknown:
		rec.Unknown++
	}
	return nil
}

// Counters returns a copy of the record for key, or false when nothing
// has been observed for it.
func (r *Recorder) Counters(key Key) (Record, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.recs[key]
	if !ok {
		return Record{Key: key}, false
	}
	return *rec, true
}

// Summary returns rates with sample counts for key, or false when
// nothing has been observed for it.
func (r *Recorder) Summary(key Key) (Summary, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.recs[key]
	if !ok {
		return Summary{Key: key}, false
	}
	outcomeTotal := rec.Accepted + rec.Edited + rec.Redone + rec.Unknown
	reviewTotal := rec.FirstPassPass + rec.FirstPassFail
	afterFixTotal := rec.AfterFixPass + rec.AfterFixFail
	thumbTotal := rec.ThumbUp + rec.ThumbDown
	s := Summary{
		Key:                  rec.Key,
		Accepted:             rate(rec.Accepted, outcomeTotal),
		Edited:               rate(rec.Edited, outcomeTotal),
		Redone:               rate(rec.Redone, outcomeTotal),
		Unknown:              rate(rec.Unknown, outcomeTotal),
		Retries:              rec.Retries,
		FirstPassPass:        rate(rec.FirstPassPass, reviewTotal),
		FirstPassFail:        rate(rec.FirstPassFail, reviewTotal),
		FirstPassNotReviewed: rec.FirstPassNotReviewed,
		AfterFixPass:         rate(rec.AfterFixPass, afterFixTotal),
		AfterFixFail:         rate(rec.AfterFixFail, afterFixTotal),
		AfterFixNotReviewed:  rec.AfterFixNotReviewed,
		ThumbUp:              rate(rec.ThumbUp, thumbTotal),
		ThumbDown:            rate(rec.ThumbDown, thumbTotal),
		FinishCount:          rec.FinishCount,
	}
	if rec.FinishCount > 0 {
		s.FinishMean = rec.FinishTotal / time.Duration(rec.FinishCount)
	}
	return s, true
}

func rate(n, total uint64) Rate {
	if total == 0 {
		return Rate{}
	}
	return Rate{Samples: total, Rate: float64(n) / float64(total)}
}

// OutcomeOf reports which outcome a record's counters point at: the
// most frequent of accepted, edited and redone. A record with none of
// those is OutcomeUnknown.
func OutcomeOf(rec Record) Outcome {
	best, bestN := OutcomeUnknown, uint64(0)
	for _, c := range []struct {
		outcome Outcome
		n       uint64
	}{
		{OutcomeAccepted, rec.Accepted},
		{OutcomeEdited, rec.Edited},
		{OutcomeRedone, rec.Redone},
	} {
		if c.n > bestN {
			best, bestN = c.outcome, c.n
		}
	}
	return best
}
