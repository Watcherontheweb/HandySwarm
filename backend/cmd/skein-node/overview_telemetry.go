package main

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Compact local machine telemetry for the Overview strip.
// Reads are read-only. No sudo, and drivers are never changed.

type overviewTelemetry struct {
	CPUTempC    *float64 `json:"cpu_temp_c,omitempty"`
	GPUTempC    *float64 `json:"gpu_temp_c,omitempty"`
	RAMUsedPct  *float64 `json:"ram_used_pct,omitempty"`
	VRAMUsedPct *float64 `json:"vram_used_pct,omitempty"`
	LoadPct     *float64 `json:"load_pct,omitempty"`
	Alert       string   `json:"alert,omitempty"`
	SampledMs   int64    `json:"sampled_ms"`
	CPUModel    string   `json:"cpu_model,omitempty"`
}

var (
	telemetryMu   sync.Mutex
	telemetryLast overviewTelemetry
	telemetryAt   time.Time
)

func readOverviewTelemetry() overviewTelemetry {
	telemetryMu.Lock()
	defer telemetryMu.Unlock()
	now := time.Now()
	next := sampleOverviewTelemetry(now)
	if telemetryAt.IsZero() || now.Sub(telemetryAt) >= 20*time.Second || telemetryDelta(telemetryLast, next) || next.Alert != "" && next.Alert != telemetryLast.Alert {
		telemetryLast = next
		telemetryAt = now
	}
	// Threshold alerts are always taken from the fresh sample so a heat-up is not held back.
	if next.Alert != "" {
		telemetryLast.Alert = next.Alert
		telemetryLast.CPUTempC = next.CPUTempC
		telemetryLast.GPUTempC = next.GPUTempC
		telemetryLast.RAMUsedPct = next.RAMUsedPct
	}
	return telemetryLast
}

func telemetryDelta(a, b overviewTelemetry) bool {
	if pctDelta(a.RAMUsedPct, b.RAMUsedPct) >= 5 || pctDelta(a.VRAMUsedPct, b.VRAMUsedPct) >= 5 || pctDelta(a.LoadPct, b.LoadPct) >= 5 {
		return true
	}
	if tempDelta(a.CPUTempC, b.CPUTempC) >= 3 || tempDelta(a.GPUTempC, b.GPUTempC) >= 3 {
		return true
	}
	return false
}

func pctDelta(a, b *float64) float64 {
	if a == nil || b == nil {
		return 0
	}
	d := *a - *b
	if d < 0 {
		return -d
	}
	return d
}

func tempDelta(a, b *float64) float64 { return pctDelta(a, b) }

func sampleOverviewTelemetry(now time.Time) overviewTelemetry {
	out := overviewTelemetry{SampledMs: now.UnixMilli()}
	if pct, ok := readRAMUsedPct(); ok {
		out.RAMUsedPct = &pct
	}
	if load, ok := readLoadPct(); ok {
		out.LoadPct = &load
	}
	if temp, ok := readCPUTempC(); ok {
		out.CPUTempC = &temp
	}
	if gpu, vram, ok := readNvidiaTelemetry(); ok {
		if gpu != nil {
			out.GPUTempC = gpu
		}
		if vram != nil {
			out.VRAMUsedPct = vram
		}
	}
	switch {
	case out.GPUTempC != nil && *out.GPUTempC >= 80:
		out.Alert = "gpu_hot"
	case out.CPUTempC != nil && *out.CPUTempC >= 85:
		out.Alert = "cpu_hot"
	case out.RAMUsedPct != nil && *out.RAMUsedPct >= 92:
		out.Alert = "memory_critical"
	case out.VRAMUsedPct != nil && *out.VRAMUsedPct >= 92:
		out.Alert = "memory_critical"
	}
	return out
}

func readRAMUsedPct() (float64, bool) {
	if runtime.GOOS == "darwin" {
		return readDarwinRAMUsedPct()
	}
	if runtime.GOOS == "windows" {
		return readWindowsRAMUsedPct()
	}
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, false
	}
	defer f.Close()
	var total, avail float64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseFloat(fields[1], 64)
		switch fields[0] {
		case "MemTotal:":
			total = v
		case "MemAvailable:":
			avail = v
		}
	}
	if total <= 0 {
		return 0, false
	}
	used := (total - avail) / total * 100
	if used < 0 {
		used = 0
	}
	return used, true
}

func readLoadPct() (float64, bool) {
	if runtime.GOOS == "darwin" {
		return readDarwinLoadPct()
	}
	if runtime.GOOS == "windows" {
		return readWindowsLoadPct()
	}
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0, false
	}
	load, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, false
	}
	cpus := float64(runtimeNumCPU())
	if cpus < 1 {
		cpus = 1
	}
	pct := load / cpus * 100
	if pct > 100 {
		pct = 100
	}
	return pct, true
}

func runtimeNumCPU() int {
	if n := runtime.NumCPU(); n > 0 {
		return n
	}
	return 1
}

func readCPUTempC() (float64, bool) {
	if runtime.GOOS == "darwin" {
		return readDarwinCPUTempC()
	}
	if runtime.GOOS == "windows" {
		return readWindowsCPUTempC()
	}
	return readLinuxCPUTempC("/sys/class/thermal", "/sys/class/hwmon")
}

// readLinuxCPUTempC reads the CPU temperature from thermal zones first. Some
// machines, AMD desktops among them, expose no thermal zones at all and publish
// the CPU sensor only through hwmon (k10temp, coretemp and similar). Those are
// read when the thermal zones give nothing. A missing sensor stays missing.
func readLinuxCPUTempC(thermalRoot, hwmonRoot string) (float64, bool) {
	if temp, ok := readThermalZoneCPUTempC(thermalRoot); ok {
		return temp, true
	}
	return readHwmonCPUTempC(hwmonRoot)
}

func readThermalZoneCPUTempC(thermalRoot string) (float64, bool) {
	matches, _ := filepath.Glob(filepath.Join(thermalRoot, "thermal_zone*", "temp"))
	best := 0.0
	found := false
	for _, path := range matches {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
		if err != nil {
			continue
		}
		if v > 1000 {
			v = v / 1000
		}
		if !found || v > best {
			best = v
			found = true
		}
	}
	return best, found
}

func readNvidiaTelemetry() (*float64, *float64, bool) {
	path, err := exec.LookPath("nvidia-smi")
	if err != nil {
		return nil, nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--query-gpu=temperature.gpu,memory.used,memory.total", "--format=csv,noheader,nounits")
	out, err := cmd.Output()
	if err != nil {
		return nil, nil, false
	}
	line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	parts := strings.Split(line, ",")
	if len(parts) < 3 {
		return nil, nil, false
	}
	var tempPtr, vramPtr *float64
	if t, err := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64); err == nil {
		tempPtr = &t
	}
	used, err1 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
	total, err2 := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
	if err1 == nil && err2 == nil && total > 0 {
		p := used / total * 100
		vramPtr = &p
	}
	return tempPtr, vramPtr, tempPtr != nil || vramPtr != nil
}

var cpuHwmonNames = map[string]bool{
	"k10temp": true, "coretemp": true, "zenpower": true, "cpu_thermal": true,
}

func readHwmonCPUTempC(hwmonRoot string) (float64, bool) {
	dirs, _ := filepath.Glob(filepath.Join(hwmonRoot, "hwmon*"))
	best := 0.0
	found := false
	for _, dir := range dirs {
		name, err := os.ReadFile(filepath.Join(dir, "name"))
		if err != nil || !cpuHwmonNames[strings.TrimSpace(string(name))] {
			continue
		}
		inputs, _ := filepath.Glob(filepath.Join(dir, "temp*_input"))
		for _, path := range inputs {
			b, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
			if err != nil {
				continue
			}
			if v > 1000 {
				v = v / 1000
			}
			if v <= 0 || v > 150 {
				continue
			}
			if !found || v > best {
				best = v
				found = true
			}
		}
	}
	return best, found
}
