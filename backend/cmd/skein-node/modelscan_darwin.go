//go:build darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func listModelListeners(ctx context.Context) ([]listeningModelPort, error) {
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	lsof := "/usr/sbin/lsof"
	cmd := exec.CommandContext(cctx, lsof, "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpcn")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err != nil && len(data) == 0 {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || stderr.Len() > 0 || cctx.Err() != nil {
			return nil, err
		}
	}
	out := parseLsofListeners(string(data))
	if len(out) == 0 {
		return out, nil
	}
	ps := map[int]bool{}
	var ids []string
	for _, l := range out {
		if l.PID > 0 && !ps[l.PID] {
			ps[l.PID] = true
			ids = append(ids, strconv.Itoa(l.PID))
		}
	}
	if len(ids) > 0 {
		pctx, pcancel := context.WithTimeout(ctx, 3*time.Second)
		defer pcancel()
		raw, _ := exec.CommandContext(pctx, "/bin/ps", "-ww", "-o", "pid=,command=", "-p", strings.Join(ids, ",")).Output()
		commands := map[int][]string{}
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			pid, e := strconv.Atoi(f[0])
			if e != nil {
				continue
			}
			rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), f[0]))
			commands[pid] = splitScanCommand(rest)
		}
		for i := range out {
			out[i].Args = commands[out[i].PID]
		}
	}
	return out, nil
}
