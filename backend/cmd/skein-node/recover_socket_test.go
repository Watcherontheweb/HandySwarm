package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/recovery"
)

func TestG2RecoverCmd_WithoutTheServingNodeSaysStartServeFirst(t *testing.T) {
	_, err := recoveryNodeHook(context.Background(), filepath.Join(t.TempDir(), "n.sock"))
	if !errors.Is(err, recovery.ErrNodeNotRunning) || !strings.Contains(err.Error(), "start skein-node serve first") {
		t.Fatalf("got %v", err)
	}
}
