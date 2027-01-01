//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	scanIPHelper = windows.NewLazySystemDLL("iphlpapi.dll")
	scanTCPTable = scanIPHelper.NewProc("GetExtendedTcpTable")
	scanNTDLL    = windows.NewLazySystemDLL("ntdll.dll")
	scanQuery    = scanNTDLL.NewProc("NtQueryInformationProcess")
)

func windowsTCPTable(family uint32) ([]byte, error) {
	if err := scanTCPTable.Find(); err != nil {
		return nil, err
	}
	var size uint32
	const ownerPIDListener = 3
	scanTCPTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), ownerPIDListener, 0)
	for attempt := 0; attempt < 5; attempt++ {
		if size < 4 {
			size = 4
		}
		if size > 32<<20 {
			return nil, errors.New("TCP table is too large")
		}
		// Use uint64 storage to keep the Windows table aligned.
		mem := make([]uint64, (int(size)+7)/8)
		r, _, _ := scanTCPTable.Call(uintptr(unsafe.Pointer(&mem[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), ownerPIDListener, 0)
		if r == 0 {
			n := int(size)
			if n > len(mem)*8 {
				n = len(mem) * 8
			}
			out := make([]byte, n)
			copy(out, unsafe.Slice((*byte)(unsafe.Pointer(&mem[0])), n))
			runtime.KeepAlive(mem)
			return out, nil
		}
		if r != 122 { // ERROR_INSUFFICIENT_BUFFER: the table grew.
			return nil, fmt.Errorf("GetExtendedTcpTable: %w", windows.Errno(r))
		}
	}
	return nil, errors.New("TCP table kept changing")
}

func windowsProcesses() map[int]string {
	out := map[int]string{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		out[int(e.ProcessID)] = windows.UTF16ToString(e.ExeFile[:])
	}
	return out
}

func windowsCommandLine(pid int) []string {
	if pid <= 4 || scanQuery.Find() != nil {
		return nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	const processCommandLineInformation = 60
	var size uint32
	scanQuery.Call(uintptr(h), processCommandLineInformation, 0, 0, uintptr(unsafe.Pointer(&size)))
	if size == 0 || size > 1<<20 {
		return nil
	}
	mem := make([]uint64, (int(size)+7)/8)
	r, _, _ := scanQuery.Call(uintptr(h), processCommandLineInformation, uintptr(unsafe.Pointer(&mem[0])), uintptr(size), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		return nil
	}
	u := (*windows.NTUnicodeString)(unsafe.Pointer(&mem[0]))
	if u.Buffer == nil || u.Length == 0 {
		return nil
	}
	start := uintptr(unsafe.Pointer(&mem[0]))
	end := start + uintptr(len(mem)*8)
	ptr := uintptr(unsafe.Pointer(u.Buffer))
	if ptr < start || ptr+uintptr(u.Length) > end {
		return nil
	}
	command := windows.UTF16ToString(unsafe.Slice(u.Buffer, int(u.Length)/2))
	runtime.KeepAlive(mem)
	args, err := windows.DecomposeCommandLine(command)
	if err != nil {
		return splitScanCommand(command)
	}
	return args
}

func hiddenScanCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	root, err := windows.GetSystemWindowsDirectory()
	if err != nil || root == "" {
		root = "C:\\Windows"
	}
	path := filepath.Join(root, "System32", name)
	if name == "powershell.exe" {
		path = filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.SysProcAttr = &windows.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	cmd.WaitDelay = time.Second
	return cmd
}

func parseWindowsListeners(data []byte, v6 bool) []listeningModelPort {
	var out []listeningModelPort
	if len(data) < 4 {
		return out
	}
	count := int(binary.LittleEndian.Uint32(data[:4]))
	size := 24
	if v6 {
		size = 56
	}
	for i := 0; i < count; i++ {
		off := 4 + i*size
		if off+size > len(data) {
			break
		}
		row := data[off : off+size]
		var ip net.IP
		var port, pid int
		if v6 {
			ip = net.IP(append([]byte(nil), row[:16]...))
			port = int(binary.BigEndian.Uint16(row[20:22]))
			pid = int(binary.LittleEndian.Uint32(row[52:56]))
		} else {
			ip = net.IP(append([]byte(nil), row[4:8]...))
			port = int(binary.BigEndian.Uint16(row[8:10]))
			pid = int(binary.LittleEndian.Uint32(row[20:24]))
		}
		if host := localListenerHost(ip); host != "" && port > 0 {
			out = append(out, listeningModelPort{Host: host, Port: port, PID: pid})
		}
	}
	return out
}

func listModelListeners(ctx context.Context) ([]listeningModelPort, error) {
	var out []listeningModelPort
	var errs []error
	ok := false
	for _, family := range []uint32{2, 23} {
		data, err := windowsTCPTable(family)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		ok = true
		out = append(out, parseWindowsListeners(data, family == 23)...)
	}
	if !ok {
		var err error
		out, err = powershellModelListeners(ctx)
		if err != nil {
			return nil, errors.Join(append(errs, err)...)
		}
	}
	names := windowsProcesses()
	type info struct {
		args []string
	}
	cache := map[int]info{}
	var mu sync.Mutex
	for i := range out {
		l := &out[i]
		l.Process = names[l.PID]
		c, exists := cache[l.PID]
		if !exists {
			c.args = windowsCommandLine(l.PID)
			mu.Lock()
			cache[l.PID] = c
			mu.Unlock()
		}
		l.Args = c.args
	}
	return out, nil
}

func powershellModelListeners(ctx context.Context) ([]listeningModelPort, error) {
	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	script := "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; " +
		"@(Get-NetTCPConnection -State Listen -ErrorAction Stop | ForEach-Object { [pscustomobject]@{host=[string]$_.LocalAddress;port=[int]$_.LocalPort;pid=[int]$_.OwningProcess} }) | ConvertTo-Json -Compress"
	data, err := hiddenScanCommand(cctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script).Output()
	if err == nil {
		data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
		if len(data) == 0 {
			return []listeningModelPort{}, nil
		}
		type row struct {
			Host string `json:"host"`
			Port int    `json:"port"`
			PID  int    `json:"pid"`
		}
		var rows []row
		if data[0] == '{' {
			var one row
			err = json.Unmarshal(data, &one)
			rows = []row{one}
		} else {
			err = json.Unmarshal(data, &rows)
		}
		if err == nil {
			out := []listeningModelPort{}
			for _, r := range rows {
				if host := localListenerHost(net.ParseIP(r.Host)); host != "" && r.Port > 0 {
					out = append(out, listeningModelPort{Host: host, Port: r.Port, PID: r.PID})
				}
			}
			return out, nil
		}
	}
	// Last fallback; numeric netstat output still lists local listeners.
	nctx, ncancel := context.WithTimeout(ctx, 3*time.Second)
	defer ncancel()
	raw, nerr := hiddenScanCommand(nctx, "netstat.exe", "-ano").Output()
	if nerr != nil {
		return nil, errors.Join(err, nerr)
	}
	out := []listeningModelPort{}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) != 5 || !strings.EqualFold(f[0], "TCP") {
			continue
		}
		// A listener has no remote port, independent of the Windows display language.
		if f[2] != "0.0.0.0:0" && f[2] != "[::]:0" {
			continue
		}
		h, ps, e := net.SplitHostPort(f[1])
		if e != nil {
			continue
		}
		port, _ := strconv.Atoi(ps)
		pid, _ := strconv.Atoi(f[4])
		if host := localListenerHost(net.ParseIP(h)); host != "" && port > 0 {
			out = append(out, listeningModelPort{Host: host, Port: port, PID: pid})
		}
	}
	return out, nil
}
