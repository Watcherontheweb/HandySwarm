package server

import (
	"net/http"
	"testing"
)

func TestPopupSigningHostLocalOnlyUsesLoopback(t *testing.T) {
	s := &Server{opt: Options{LocalOnly: true}}
	r := &http.Request{Host: "localhost:46981"}
	if got := s.popupSigningHost(r, "handyswarm.local"); got != "localhost:46981" {
		t.Fatalf("local-only host = %q", got)
	}
	r.Host = "127.0.0.1:46981"
	if got := s.popupSigningHost(r, "handyswarm.local"); got != "localhost:46981" {
		t.Fatalf("loopback ip host = %q", got)
	}
}

func TestPopupSigningHostTailnetKeepsTicketHost(t *testing.T) {
	s := &Server{opt: Options{LocalOnly: false}}
	r := &http.Request{Host: "handyswarm.local"}
	if got := s.popupSigningHost(r, "handyswarm.local"); got != "handyswarm.local" {
		t.Fatalf("tailnet host = %q", got)
	}
}
