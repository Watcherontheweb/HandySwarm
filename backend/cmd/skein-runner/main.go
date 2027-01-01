// Command skein-runner starts one tool invocation for a signed job. The node
// socket client that pulls invocations lands in the next slice; this command
// parses its flags and refuses until then (default deny). Nothing here reads a
// clock or approves anything.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

// run parses the invocation flags and returns the process exit code. It never
// exits the process itself.
func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("skein-runner", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		id     string
		token  uint64
		root   string
		socket string
	)
	fs.StringVar(&id, "id", "", "invocation id (required)")
	fs.Uint64Var(&token, "token", 0, "fencing token (required)")
	fs.StringVar(&root, "root", "", "workspace root (required)")
	fs.StringVar(&socket, "socket", "", "node socket path (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	seen := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { seen[f.Name] = true })
	if !seen["id"] || !seen["token"] || !seen["root"] || !seen["socket"] {
		fmt.Fprintln(stderr, "skein-runner: -id, -token, -root and -socket are required")
		return 2
	}
	fmt.Fprintln(stderr, "skein-runner: the node invocation client lands in the next slice; refusing")
	return 1
}
