package main

import (
	"io"
	"os"
	"path/filepath"

	"skeinworks/shim/internal/node/initcmd"
)

// runInit runs the init subcommand (internal/node/initcmd) on the process's own stdin, stdout and stderr. The
// adapters are the production ones over this build's tailnet driver (G2-53): the real tsnet node with -tags tsnet,
// the loopback development node with -tags devnode, and none in the default build, where init refuses with exit 2.
func runInit(args []string) int {
	return initcmd.Run(args, initcmd.Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Build: buildInitAdapters})
}

func buildInitAdapters(o initcmd.Options, in io.Reader) initcmd.Adapters {
	d, err := newServeDriver(filepath.Join(o.StateDir, "tailnet"))
	if err != nil || d == nil {
		return initcmd.Default()
	}
	o.Scheme = signingSchemeFor(o.SigningHost)
	return initcmd.Production(o, d, in)
}
