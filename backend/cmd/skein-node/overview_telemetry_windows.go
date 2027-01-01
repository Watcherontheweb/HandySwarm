//go:build windows

package main

import (
	"context"
	"io"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type winCPUSample struct {
	idle   uint64
	kernel uint64
	user   uint64
	valid  bool
}

var (
	winCPUMu   sync.Mutex
	winCPUPrev winCPUSample
)

func filetimeToUint64(ft windows.Filetime) uint64 {
	return uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
}

func readWindowsSystemTimes() (idle, kernel, user uint64, ok bool) {
	var iFT, kFT, uFT windows.Filetime
	r1, _, _ := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&iFT)),
		uintptr(unsafe.Pointer(&kFT)),
		uintptr(unsafe.Pointer(&uFT)),
	)
	if r1 == 0 {
		return 0, 0, 0, false
	}
	return filetimeToUint64(iFT), filetimeToUint64(kFT), filetimeToUint64(uFT), true
}

// readWindowsLoadPct returns a CPU-utilization percentage using kernel32
// GetSystemTimes. Windows has no Unix load average, so this reports real
// CPU busy percentage and never invents a number when unavailable.
func readWindowsLoadPct() (float64, bool) {
	winCPUMu.Lock()
	defer winCPUMu.Unlock()

	if !winCPUPrev.valid {
		i1, k1, u1, ok := readWindowsSystemTimes()
		if !ok {
			return 0, false
		}
		time.Sleep(150 * time.Millisecond)
		i2, k2, u2, ok := readWindowsSystemTimes()
		if !ok {
			return 0, false
		}
		winCPUPrev = winCPUSample{idle: i2, kernel: k2, user: u2, valid: true}
		return winCPUBusyPct(i1, k1, u1, i2, k2, u2)
	}

	i2, k2, u2, ok := readWindowsSystemTimes()
	if !ok {
		return 0, false
	}
	pct, ok := winCPUBusyPct(winCPUPrev.idle, winCPUPrev.kernel, winCPUPrev.user, i2, k2, u2)
	if !ok {
		time.Sleep(100 * time.Millisecond)
		i3, k3, u3, ok3 := readWindowsSystemTimes()
		if !ok3 {
			return 0, false
		}
		winCPUPrev = winCPUSample{idle: i3, kernel: k3, user: u3, valid: true}
		return winCPUBusyPct(i2, k2, u2, i3, k3, u3)
	}
	winCPUPrev = winCPUSample{idle: i2, kernel: k2, user: u2, valid: true}
	return pct, true
}

// readWindowsCPUTempC returns (0, false) because Windows has no unprivileged
// standard Win32 API for CPU package temperature.
func readWindowsCPUTempC() (float64, bool) {
	if v, ok := readLHMWebCPUTempC(); ok {
		return v, true
	}
	return readLHMWMITempC()
}

func readLHMWebCPUTempC() (float64, bool) {
	client := &http.Client{Timeout: 700 * time.Millisecond}
	resp, err := client.Get("http://127.0.0.1:8085/data.json")
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, false
	}
	return parseLHMDataJSON(data)
}

// readLHMWMITempC asks Libre Hardware Monitor's WMI provider. It does nothing when LHM is not running.
func readLHMWMITempC() (float64, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command",
		"Get-CimInstance -Namespace root/LibreHardwareMonitor -ClassName Sensor -ErrorAction Stop | Where-Object { $_.SensorType -eq 'Temperature' } | ForEach-Object { $_.Name + '|' + $_.SensorType + '|' + $_.Parent + '|' + $_.Value }")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return 0, false
	}
	var sensors []lhmWMISensor
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(strings.TrimSpace(line), "|")
		if len(parts) != 4 {
			continue
		}
		v, err := strconv.ParseFloat(strings.ReplaceAll(parts[3], ",", "."), 64)
		if err != nil {
			continue
		}
		sensors = append(sensors, lhmWMISensor{Name: parts[0], SensorType: parts[1], Parent: parts[2], Value: v})
	}
	return pickLHMCPUTemp(sensors)
}

// localCPUModelWindows reads ProcessorNameString from the read-only hardware
// description registry key (accessible without elevated privileges).
func localCPUModelWindows() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	name, _, err := k.GetStringValue("ProcessorNameString")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(name)
}
