package main

import (
	"errors"
	"testing"
)

func TestRotateNodeAdapterIsWired(t *testing.T) {
	_, err := rotateNodeHook("", "")
	if errors.Is(err, errRotateNodeNotWired) {
		t.Fatal("rotate-sheet still has no in-process node adapter")
	}
	if err == nil {
		t.Fatal("empty state should be refused")
	}
}
