package main

import (
	"testing"
)

func TestHeadlessStore_RoundTrip(t *testing.T) {
	st := newHeadlessStore(t.TempDir())
	if st.Get().RunHeadless {
		t.Fatalf("default should be false")
	}
	got, err := st.Set(true)
	if err != nil || !got.RunHeadless {
		t.Fatalf("Set(true) = %+v, %v", got, err)
	}
	if !st.Get().RunHeadless {
		t.Fatalf("persisted state should be true")
	}
	got, err = st.Set(false)
	if err != nil || got.RunHeadless {
		t.Fatalf("Set(false) = %+v, %v", got, err)
	}
}
