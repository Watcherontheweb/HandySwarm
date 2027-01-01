package dock

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
)

// RunBridgeHelper is the inside-sandbox loopback helper (skein-node dock-bridge).
// It listens on the sandbox's own loopback and forwards each connection to the
// matching Unix socket in /bridge, then runs the agent command and exits with
// its status. It holds no secrets.
func RunBridgeHelper(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("dock-bridge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var modelSock, toolsSock, lookupSock string
	var modelPort, toolsPort, lookupPort int
	fs.StringVar(&modelSock, "model-sock", "/bridge/model.sock", "model bridge unix socket")
	fs.StringVar(&toolsSock, "tools-sock", "/bridge/tools.sock", "tools bridge unix socket")
	fs.IntVar(&modelPort, "model-port", SandboxModelPort, "loopback port for the model bridge")
	fs.IntVar(&toolsPort, "tools-port", SandboxToolsPort, "loopback port for the tools bridge")
	fs.StringVar(&lookupSock, "lookup-sock", "", "lookup bridge unix socket (only when this task has a lookup grant)")
	fs.IntVar(&lookupPort, "lookup-port", SandboxLookupPort, "loopback port for the lookup bridge")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	agent := fs.Args()
	if len(agent) == 0 {
		fmt.Fprintln(stderr, "dock-bridge: no agent command")
		return 2
	}
	if err := serveLoopbackToUnix(modelPort, modelSock); err != nil {
		fmt.Fprintln(stderr, "dock-bridge: model bridge:", err)
		return 1
	}
	if err := serveLoopbackToUnix(toolsPort, toolsSock); err != nil {
		fmt.Fprintln(stderr, "dock-bridge: tools bridge:", err)
		return 1
	}
	if lookupSock != "" {
		if err := serveLoopbackToUnix(lookupPort, lookupSock); err != nil {
			fmt.Fprintln(stderr, "dock-bridge: lookup bridge:", err)
			return 1
		}
	}
	cmd := exec.Command(agent[0], agent[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, "dock-bridge: start agent:", err)
		return 127
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		for s := range sigs {
			_ = cmd.Process.Signal(s)
		}
	}()
	err := cmd.Wait()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}

func serveLoopbackToUnix(port int, sock string) error {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				up, err := net.Dial("unix", sock)
				if err != nil {
					return
				}
				defer up.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
				<-done
			}()
		}
	}()
	return nil
}
