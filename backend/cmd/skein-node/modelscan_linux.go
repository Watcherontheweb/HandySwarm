package main

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func parseProcAddress(s string, v6 bool) (net.IP, int) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return nil, 0
	}
	b, err := hex.DecodeString(parts[0])
	if err != nil || (v6 && len(b) != 16) || (!v6 && len(b) != 4) {
		return nil, 0
	}
	p, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return nil, 0
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+3] = b[i+3], b[i]
		b[i+1], b[i+2] = b[i+2], b[i+1]
	}
	return net.IP(b), int(p)
}

func linuxProcess(pid int) (string, []string) {
	dir := "/proc/" + strconv.Itoa(pid)
	name, _ := os.ReadFile(filepath.Join(dir, "comm"))
	proc := strings.TrimSpace(string(name))
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		exe = strings.TrimSuffix(exe, " (deleted)")
		if n := scanBaseName(exe); n != "" {
			// Prefer the real executable name; /proc comm is limited to 15 bytes.
			if knownEngineName(proc) == "" || knownEngineName(n) != "" {
				proc = n
			}
		}
	}
	raw, _ := os.Open(filepath.Join(dir, "cmdline"))
	var args []string
	if raw != nil {
		defer raw.Close()
		buf := make([]byte, 65536)
		total := 0
		for total < len(buf) {
			n, err := raw.Read(buf[total:])
			total += n
			if err != nil {
				break
			}
		}
		if total > 0 {
			args = strings.Split(strings.TrimRight(string(buf[:total]), "\x00"), "\x00")
			if len(args) == 1 && strings.Contains(args[0], " ") {
				args = splitScanCommand(args[0])
			}
		}
	}
	return proc, args
}

func listModelListeners(ctx context.Context) ([]listeningModelPort, error) {
	var out []listeningModelPort
	var inodes []string
	readAny := false
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		readAny = true
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "0A" {
				continue
			}
			ip, port := parseProcAddress(f[1], strings.HasSuffix(file, "6"))
			host := localListenerHost(ip)
			if host == "" || port == 0 {
				continue
			}
			out = append(out, listeningModelPort{Host: host, Port: port})
			inodes = append(inodes, f[9])
		}
	}
	if readAny {
		want := map[string][]int{}
		for i, in := range inodes {
			want["socket:["+in+"]"] = append(want["socket:["+in+"]"], i)
		}
		procs, _ := os.ReadDir("/proc")
		for _, p := range procs {
			if ctx.Err() != nil {
				break
			}
			pid, err := strconv.Atoi(p.Name())
			if err != nil {
				continue
			}
			dir := "/proc/" + p.Name() + "/fd"
			fds, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, fd := range fds {
				target, err := os.Readlink(dir + "/" + fd.Name())
				if err != nil || !strings.HasPrefix(target, "socket:") {
					continue
				}
				if idx, ok := want[target]; ok {
					proc, args := linuxProcess(pid)
					for _, i := range idx {
						old := out[i]
						next := listeningModelPort{Host: old.Host, Port: old.Port, PID: pid, Process: proc, Args: args}
						if old.PID == 0 || (listenerEngine(old) == "" && listenerEngine(next) != "") {
							out[i] = next
						}
					}
				}
			}
		}
		return out, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	data, err := exec.CommandContext(cctx, "ss", "-H", "-lntp").Output()
	if err != nil {
		return nil, errors.New("could not list listening ports")
	}
	re := regexp.MustCompile("\\(\"([^\"]*)\",pid=([0-9]+)")
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		addr := strings.Replace(f[3], "*:", "0.0.0.0:", 1)
		h, ps, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		port, _ := strconv.Atoi(ps)
		host := localListenerHost(net.ParseIP(h))
		if host == "" || port == 0 {
			continue
		}
		l := listeningModelPort{Host: host, Port: port}
		if m := re.FindStringSubmatch(line); m != nil {
			l.Process = m[1]
			l.PID, _ = strconv.Atoi(m[2])
		}
		out = append(out, l)
	}
	return out, nil
}
