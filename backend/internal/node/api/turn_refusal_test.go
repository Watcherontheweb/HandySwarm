package api

import (
	"errors"
	"net/http"
	"testing"
)

type fakeRefusal struct {
	status int
	code   string
}

func (fakeRefusal) Error() string      { return "fixed text that must never be sent" }
func (f fakeRefusal) TurnStatus() int  { return f.status }
func (f fakeRefusal) TurnCode() string { return f.code }

func TestG4TurnRefusal_ServiceChoosesStatusAndCode(t *testing.T) {
	err := fakeRefusal{status: http.StatusTooManyRequests, code: "pool_full"}
	if turnStatus(err) != http.StatusTooManyRequests || turnCode(err) != "pool_full" {
		t.Fatalf("got %d %q", turnStatus(err), turnCode(err))
	}
	wrapped := errors.Join(errors.New("context"), err)
	if turnStatus(wrapped) != http.StatusTooManyRequests || turnCode(wrapped) != "pool_full" {
		t.Fatalf("a wrapped refusal lost its code: %d %q", turnStatus(wrapped), turnCode(wrapped))
	}
}

func TestG4TurnRefusal_UnknownErrorStillRefused500(t *testing.T) {
	err := errors.New("something else")
	if turnStatus(err) != http.StatusInternalServerError || turnCode(err) != "refused" {
		t.Fatalf("got %d %q", turnStatus(err), turnCode(err))
	}
}
