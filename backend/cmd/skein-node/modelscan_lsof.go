package main

import (
	"net"
	"strconv"
	"strings"
)

func parseLsofListeners(data string) []listeningModelPort {
	var out []listeningModelPort
	pid, name := 0, ""
	for _, line := range strings.Split(data, "\n") {
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			pid, _ = strconv.Atoi(line[1:])
			name = ""
		case 'c':
			name = line[1:]
		case 'n':
			addr := strings.TrimSpace(line[1:])
			if strings.HasPrefix(addr, "*:") {
				addr = "0.0.0.0" + strings.TrimPrefix(addr, "*")
			}
			h, ps, err := net.SplitHostPort(addr)
			if err != nil {
				continue
			}
			port, _ := strconv.Atoi(ps)
			if host := localListenerHost(net.ParseIP(h)); host != "" && port > 0 {
				out = append(out, listeningModelPort{Host: host, Port: port, PID: pid, Process: name})
			}
		}
	}
	return out
}
