package main

import (
	"context"
	"testing"

	"skeinworks/shim/internal/node/session"
)

type stubLimits struct {
	seen string
}

func (s *stubLimits) IdleLimit(principal string) (int64, bool, error) {
	s.seen = principal
	return 15 * 60 * 1000, false, nil
}
func (s *stubLimits) LowerIdleLimit(principal string, ms int64) error {
	s.seen = principal
	return nil
}
func (s *stubLimits) ActiveUsers() (int, error) { return 1, nil }
func (s *stubLimits) DraftIdleLimit(principal string, ms int64, never bool) ([]session.IdleLimitDraft, error) {
	s.seen = principal
	return nil, nil
}
func (s *stubLimits) CommitIdleLimit(context.Context, session.IdleLimitDraft, []byte) error { return nil }

func TestLocalIdleLimitsMapGUIOwnerToLedgerOwner(t *testing.T) {
	prev := localOnlyActive
	localOnlyActive = true
	defer func() { localOnlyActive = prev }()
	stub := &stubLimits{}
	l := localIdleLimits{inner: stub, guiOwner: func() string { return "u-rt" }, ledgerOwner: func() string { return "owner-1" }}
	if err := l.LowerIdleLimit("u-rt", 60000); err != nil {
		t.Fatal(err)
	}
	if stub.seen != "owner-1" {
		t.Fatalf("lowered principal %q, want owner-1", stub.seen)
	}
	if _, _, err := l.IdleLimit("u-rt"); err != nil {
		t.Fatal(err)
	}
	if stub.seen != "owner-1" {
		t.Fatalf("read principal %q, want owner-1", stub.seen)
	}
}

func TestIdleLimitsDoNotRemapOutsideLocalOnly(t *testing.T) {
	prev := localOnlyActive
	localOnlyActive = false
	defer func() { localOnlyActive = prev }()
	stub := &stubLimits{}
	l := localIdleLimits{inner: stub, guiOwner: func() string { return "u-rt" }, ledgerOwner: func() string { return "owner-1" }}
	if err := l.LowerIdleLimit("u-rt", 60000); err != nil {
		t.Fatal(err)
	}
	if stub.seen != "u-rt" {
		t.Fatalf("principal %q, want unchanged", stub.seen)
	}
}
