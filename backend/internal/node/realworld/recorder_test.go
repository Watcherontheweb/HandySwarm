package realworld

import (
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func testKey() Key {
	return Key{Model: "model-a", Settings: "default", Category: "writing", Subtype: "summary"}
}

func observeAll(t *testing.T, r *Recorder, evs ...Event) {
	t.Helper()
	for _, ev := range evs {
		if err := r.Observe(testKey(), ev); err != nil {
			t.Fatalf("Observe(%q): %v", ev.Kind, err)
		}
	}
}

func TestG3Realworld_AcceptedCounted(t *testing.T) {
	r := NewRecorder()
	observeAll(t, r, Event{Kind: EventAccepted}, Event{Kind: EventAccepted})
	rec, ok := r.Counters(testKey())
	if !ok {
		t.Fatal("no counters recorded")
	}
	if rec.Accepted != 2 {
		t.Fatalf("Accepted = %d, want 2", rec.Accepted)
	}
	if rec.Edited != 0 || rec.Redone != 0 || rec.Retries != 0 || rec.Unknown != 0 {
		t.Fatalf("unexpected counters: %+v", rec)
	}
}

func TestG3Realworld_EditedCounted(t *testing.T) {
	r := NewRecorder()
	observeAll(t, r, Event{Kind: EventEdited})
	rec, _ := r.Counters(testKey())
	if rec.Edited != 1 {
		t.Fatalf("Edited = %d, want 1", rec.Edited)
	}
}

func TestG3Realworld_RedoneCounted(t *testing.T) {
	r := NewRecorder()
	observeAll(t, r, Event{Kind: EventRedone}, Event{Kind: EventRedone}, Event{Kind: EventRedone})
	rec, _ := r.Counters(testKey())
	if rec.Redone != 3 {
		t.Fatalf("Redone = %d, want 3", rec.Redone)
	}
}

func TestG3Realworld_RetriesAccumulate(t *testing.T) {
	r := NewRecorder()
	observeAll(t, r, Event{Kind: EventRetry}, Event{Kind: EventRetry}, Event{Kind: EventRetry})
	rec, _ := r.Counters(testKey())
	if rec.Retries != 3 {
		t.Fatalf("Retries = %d, want 3", rec.Retries)
	}
	if rec.Accepted != 0 || rec.Edited != 0 || rec.Redone != 0 {
		t.Fatalf("unexpected counters: %+v", rec)
	}
}

func TestG3Realworld_ReviewFirstPassCounted(t *testing.T) {
	r := NewRecorder()
	observeAll(t, r,
		Event{Kind: EventReviewFirstPass, Verdict: VerdictPass},
		Event{Kind: EventReviewFirstPass, Verdict: VerdictFail},
		Event{Kind: EventReviewFirstPass, Verdict: VerdictPass},
	)
	rec, _ := r.Counters(testKey())
	if rec.FirstPassPass != 2 || rec.FirstPassFail != 1 || rec.FirstPassNotReviewed != 0 {
		t.Fatalf("first-pass counters = %+v", rec)
	}
}

func TestG3Realworld_ReviewAfterFixCounted(t *testing.T) {
	r := NewRecorder()
	observeAll(t, r,
		Event{Kind: EventReviewAfterFix, Verdict: VerdictFail},
		Event{Kind: EventReviewAfterFix, Verdict: VerdictPass},
	)
	rec, _ := r.Counters(testKey())
	if rec.AfterFixPass != 1 || rec.AfterFixFail != 1 || rec.AfterFixNotReviewed != 0 {
		t.Fatalf("after-fix counters = %+v", rec)
	}
}

func TestG3Realworld_ThumbUpDownCounted(t *testing.T) {
	r := NewRecorder()
	observeAll(t, r, Event{Kind: EventThumbUp}, Event{Kind: EventThumbUp}, Event{Kind: EventThumbDown})
	rec, _ := r.Counters(testKey())
	if rec.ThumbUp != 2 || rec.ThumbDown != 1 {
		t.Fatalf("thumb counters = %+v", rec)
	}
}

func TestG3Realworld_FinishDurationMean(t *testing.T) {
	r := NewRecorder()
	observeAll(t, r,
		Event{Kind: EventFinish, Duration: 2 * time.Second},
		Event{Kind: EventFinish, Duration: 4 * time.Second},
	)
	s, ok := r.Summary(testKey())
	if !ok {
		t.Fatal("no summary")
	}
	if s.FinishCount != 2 {
		t.Fatalf("FinishCount = %d, want 2", s.FinishCount)
	}
	if s.FinishMean != 3*time.Second {
		t.Fatalf("FinishMean = %v, want 3s", s.FinishMean)
	}
}

func TestG3Realworld_NotReviewedDistinctFromPass(t *testing.T) {
	r := NewRecorder()
	observeAll(t, r,
		Event{Kind: EventReviewFirstPass},
		Event{Kind: EventReviewAfterFix},
	)
	rec, _ := r.Counters(testKey())
	if rec.FirstPassPass != 0 || rec.FirstPassNotReviewed != 1 {
		t.Fatalf("missing verdict must be not reviewed, not a pass: %+v", rec)
	}
	if rec.AfterFixPass != 0 || rec.AfterFixNotReviewed != 1 {
		t.Fatalf("missing verdict must be not reviewed, not a pass: %+v", rec)
	}
}

func TestG3Realworld_SummaryRatesWithCounts(t *testing.T) {
	r := NewRecorder()
	observeAll(t, r,
		Event{Kind: EventAccepted},
		Event{Kind: EventEdited},
		Event{Kind: EventRedone},
		Event{Kind: EventRedone},
		Event{Kind: EventReviewFirstPass, Verdict: VerdictPass},
		Event{Kind: EventReviewFirstPass, Verdict: VerdictFail},
		Event{Kind: EventReviewFirstPass},
		Event{Kind: EventThumbUp},
		Event{Kind: EventThumbDown},
	)
	s, ok := r.Summary(testKey())
	if !ok {
		t.Fatal("no summary")
	}
	if s.Accepted.Samples != 4 || s.Accepted.Rate != 0.25 {
		t.Fatalf("Accepted rate = %+v", s.Accepted)
	}
	if s.Edited.Samples != 4 || s.Edited.Rate != 0.25 {
		t.Fatalf("Edited rate = %+v", s.Edited)
	}
	if s.Redone.Samples != 4 || s.Redone.Rate != 0.5 {
		t.Fatalf("Redone rate = %+v", s.Redone)
	}
	if s.FirstPassPass.Samples != 2 || s.FirstPassPass.Rate != 0.5 {
		t.Fatalf("FirstPassPass rate = %+v", s.FirstPassPass)
	}
	if s.FirstPassFail.Samples != 2 || s.FirstPassFail.Rate != 0.5 {
		t.Fatalf("FirstPassFail rate = %+v", s.FirstPassFail)
	}
	if s.FirstPassNotReviewed != 1 {
		t.Fatalf("FirstPassNotReviewed = %d, want 1", s.FirstPassNotReviewed)
	}
	if s.ThumbUp.Samples != 2 || s.ThumbUp.Rate != 0.5 {
		t.Fatalf("ThumbUp rate = %+v", s.ThumbUp)
	}
	if s.ThumbDown.Samples != 2 || s.ThumbDown.Rate != 0.5 {
		t.Fatalf("ThumbDown rate = %+v", s.ThumbDown)
	}
}

func TestG3Realworld_UnknownKeyHasNoSummary(t *testing.T) {
	r := NewRecorder()
	if _, ok := r.Summary(Key{Model: "model-z", Category: "writing"}); ok {
		t.Fatal("summary returned for a key with no observations")
	}
	if _, ok := r.Counters(Key{Model: "model-z", Category: "writing"}); ok {
		t.Fatal("counters returned for a key with no observations")
	}
}

func TestG3Realworld_EmptyModelRefused(t *testing.T) {
	r := NewRecorder()
	err := r.Observe(Key{Model: "", Category: "writing"}, Event{Kind: EventAccepted})
	if !errors.Is(err, ErrEmptyModel) {
		t.Fatalf("err = %v, want ErrEmptyModel", err)
	}
	if _, ok := r.Counters(Key{Model: "", Category: "writing"}); ok {
		t.Fatal("refused event must not create a record")
	}
}

func TestG3Realworld_EmptyCategoryRefused(t *testing.T) {
	r := NewRecorder()
	err := r.Observe(Key{Model: "model-a", Category: ""}, Event{Kind: EventAccepted})
	if !errors.Is(err, ErrEmptyCategory) {
		t.Fatalf("err = %v, want ErrEmptyCategory", err)
	}
	if _, ok := r.Counters(Key{Model: "model-a", Category: ""}); ok {
		t.Fatal("refused event must not create a record")
	}
}

func TestG3Realworld_UnknownEventRefused(t *testing.T) {
	r := NewRecorder()
	err := r.Observe(testKey(), Event{Kind: EventKind("nope")})
	if !errors.Is(err, ErrUnknownEvent) {
		t.Fatalf("err = %v, want ErrUnknownEvent", err)
	}
	if _, ok := r.Counters(testKey()); ok {
		t.Fatal("refused event must not create a record")
	}
}

func TestG3Realworld_NegativeDurationRefused(t *testing.T) {
	r := NewRecorder()
	err := r.Observe(testKey(), Event{Kind: EventFinish, Duration: -time.Second})
	if !errors.Is(err, ErrNegativeDuration) {
		t.Fatalf("err = %v, want ErrNegativeDuration", err)
	}
	if _, ok := r.Counters(testKey()); ok {
		t.Fatal("refused event must not create a record")
	}
}

func TestG3Realworld_NoTimestampFields(t *testing.T) {
	timeType := reflect.TypeOf(time.Time{})
	for _, typ := range []reflect.Type{reflect.TypeOf(Record{}), reflect.TypeOf(Summary{})} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if f.Type == timeType {
				t.Errorf("%s.%s is a timestamp field", typ.Name(), f.Name)
			}
			if strings.Contains(strings.ToLower(f.Name), "stamp") {
				t.Errorf("%s.%s looks like a timestamp field", typ.Name(), f.Name)
			}
		}
	}
}

func TestG3Realworld_OutcomeOf(t *testing.T) {
	r := NewRecorder()
	observeAll(t, r,
		Event{Kind: EventAccepted},
		Event{Kind: EventEdited},
		Event{Kind: EventEdited},
	)
	rec, _ := r.Counters(testKey())
	if got := OutcomeOf(rec); got != OutcomeEdited {
		t.Fatalf("OutcomeOf = %q, want %q", got, OutcomeEdited)
	}
	if got := OutcomeOf(Record{}); got != OutcomeUnknown {
		t.Fatalf("OutcomeOf(empty) = %q, want %q", got, OutcomeUnknown)
	}
}

func TestG3Realworld_ConcurrentObserve(t *testing.T) {
	r := NewRecorder()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if err := r.Observe(testKey(), Event{Kind: EventAccepted}); err != nil {
					t.Errorf("Observe: %v", err)
				}
			}
		}()
	}
	wg.Wait()
	rec, _ := r.Counters(testKey())
	if rec.Accepted != 160 {
		t.Fatalf("Accepted = %d, want 160", rec.Accepted)
	}
}
