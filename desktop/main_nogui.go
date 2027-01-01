//go:build linux && !purego

// This stub keeps "go build ./..." and "go test ./..." working on Linux
// machines that do not have the GTK/WebKit development headers. The real
// desktop app is built with -tags purego (no headers needed) or with the
// default CGo build once the headers are installed. See README.md.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "skeinworks-desktop: built without the GUI; rebuild with -tags purego")
	os.Exit(1)
}
