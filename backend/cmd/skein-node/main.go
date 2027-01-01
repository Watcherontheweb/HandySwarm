package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/dock"
)

// subcommands are dispatched on os.Args[1] before any flag parsing (G2-47 A2.1). With no subcommand (the first
// argument is a flag, or there is none) the process is the plain -state/-socket node API server, as before.
var subcommands = map[string]func(args []string) int{
	"init":          runInit,
	"join":          runJoin,
	"recover":       runRecover,
	"rotate-sheet":  runRotateSheet,
	"serve":         runServe,
	"doctor":        runDoctor,
	"backup-target": runBackupTarget,
	"backup":        runBackup,
	"backup-check":  runBackupCheck,
	"export":        runExport,
	"update":        runUpdate,
	"egress-wizard": runEgressWizard,
	"model-bridge":  runModelBridge,
	"dock-bridge":   func(args []string) int { return dock.RunBridgeHelper(args, os.Stderr) },
}

func main() { os.Exit(dispatch(os.Args[1:], os.Stderr)) }

// dispatch runs the subcommand args[0] names and returns its exit code; it never exits the process itself.
func dispatch(args []string, stderr io.Writer) int {
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		run, ok := subcommands[args[0]]
		if !ok {
			fmt.Fprintf(stderr, "skein-node: unknown command %q\nusage: skein-node <init|join|serve|recover|rotate-sheet|doctor|backup-target|backup|backup-check|export|update|egress-wizard> [flags]\n", args[0])
			return 2
		}
		return run(args[1:])
	}
	return runAPIServer(args, stderr)
}

// runAPIServer is the node API process without the signing hostname (unchanged behaviour of the bare command).
func runAPIServer(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("skein-node", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		stateDir  string
		socket    string
		allowUIDs uidList
	)
	fs.StringVar(&stateDir, "state", "", "state directory (required)")
	fs.StringVar(&socket, "socket", "", "unix socket path (required)")
	fs.Var(&allowUIDs, "allow-uid", "allowed uid (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if stateDir == "" || socket == "" {
		fmt.Fprintln(stderr, "skein-node: -state and -socket are required")
		return 2
	}
	srv, err := api.New(api.Config{StateDir: stateDir, Socket: socket, AllowUIDs: []uint32(allowUIDs)})
	if err != nil {
		fmt.Fprintf(stderr, "skein-node: %v\n", err)
		return 1
	}
	if err := srv.Start(); err != nil {
		fmt.Fprintf(stderr, "skein-node: %v\n", err)
		return 1
	}
	if err := srv.Wait(); err != nil {
		fmt.Fprintf(stderr, "skein-node: %v\n", err)
		return 1
	}
	return 0
}

type uidList []uint32

func (u *uidList) String() string { return "" }
func (u *uidList) Set(s string) error {
	var v uint64
	if _, err := fmt.Sscanf(s, "%d", &v); err != nil {
		return err
	}
	*u = append(*u, uint32(v))
	return nil
}
