// Command botgit runs the built-in local git. HandySwarm builds this for
// Windows and carries the result inside the sandbox runner.
package main

import (
	"os"

	"skeinworks/shim/internal/node/botgit"
)

func main() {
	cwd, err := os.Getwd()
	if err != nil {
		os.Exit(128)
	}
	os.Exit(botgit.Main(os.Args[1:], cwd, cwd, os.Stdout, os.Stderr, os.Getenv))
}
