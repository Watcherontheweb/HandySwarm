package signing

import (
	"errors"
	"testing"
)

func TestG2SigningResult_OpenSubmittedCancelledExpired(t *testing.T) {
	clk := &fakeClock{now: 1000}
	s := newTestStore(clk, 5000)
	if _, _, err := s.Result("no-such-request"); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("unknown: %v", err)
	}

	id, nonce := openRequest(t, s, testPub, testNodeA, testEntry)
	if signed, done, err := s.Result(id); err != nil || done || signed != nil {
		t.Fatalf("open: %q %v %v", signed, done, err)
	}
	cred, err := s.Exchange(nonce, testNodeA, testTab1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Submit(cred, testNodeA, testTab1, []byte("signed-entry")); err != nil {
		t.Fatal(err)
	}
	signed, done, err := s.Result(id)
	if err != nil || !done || string(signed) != "signed-entry" {
		t.Fatalf("submitted: %q %v %v", signed, done, err)
	}
	signed[0] = 'X'
	if again, _, _ := s.Result(id); string(again) != "signed-entry" {
		t.Fatal("Result must return a copy")
	}
	// A submitted result stays readable after the request's lifetime.
	clk.Advance(100000)
	if signed, done, err := s.Result(id); err != nil || !done || string(signed) != "signed-entry" {
		t.Fatalf("submitted after lifetime: %q %v %v", signed, done, err)
	}

	id2, nonce2 := openRequest(t, s, testPub, testNodeA, testEntry)
	cred2, _ := s.Exchange(nonce2, testNodeA, testTab1)
	if err := s.Cancel(cred2, testNodeA, testTab1); err != nil {
		t.Fatal(err)
	}
	if _, done, err := s.Result(id2); !done || !errors.Is(err, ErrRequestCancelled) {
		t.Fatalf("cancelled: %v %v", done, err)
	}

	id3, _ := openRequest(t, s, testPub, testNodeA, testEntry)
	clk.Advance(5000)
	if _, done, err := s.Result(id3); !done || !errors.Is(err, ErrRequestExpired) {
		t.Fatalf("expired: %v %v", done, err)
	}
}
