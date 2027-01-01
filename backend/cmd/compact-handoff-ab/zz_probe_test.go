package main

import (
	"context"
	"fmt"
	"testing"

	"skeinworks/shim/internal/node/swarmdecomp"
)

func TestZZProbe(t *testing.T) {
	r := swarmdecomp.NewSandboxedCommandRunner(swarmdecomp.SandboxRunnerConfig{ExtraPathDirs: goBinDirs()})
	out, err := r.Run(context.Background(), swarmdecomp.CommandRequest{WorkDir: "/workspace/hs-compact/sbtest", Argv: []string{"/usr/local/go/bin/go", "version"}})
	fmt.Println(out.Stdout, out.Stderr, err)
}
