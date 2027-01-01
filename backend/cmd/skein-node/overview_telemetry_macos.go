package main

import (
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func readDarwinRAMUsedPct() (float64, bool) {
	mem, ok := sysctlUint("hw.memsize")
	if !ok || mem == 0 {
		return 0, false
	}
	out, ok := runReadOnly("vm_stat")
	if !ok {
		return 0, false
	}
	return parseDarwinVMStat(out, mem)
}

func readDarwinLoadPct() (float64, bool) {
	loadOut, ok := runReadOnly("sysctl", "-n", "vm.loadavg")
	if !ok {
		return 0, false
	}
	load, ok := parseDarwinLoadAvg(loadOut)
	if !ok {
		return 0, false
	}
	cpus, ok := sysctlUint("hw.ncpu")
	if !ok || cpus < 1 {
		cpus = 1
	}
	pct := load / float64(cpus) * 100
	if pct > 100 {
		pct = 100
	}
	if pct < 0 {
		pct = 0
	}
	return pct, true
}

func readDarwinCPUTempC() (float64, bool) {
	// powermetrics needs sudo, so it is not used. Some Macs expose a readable
	// temperature through ioreg without elevated privileges.
	out, ok := runReadOnly("ioreg", "-r", "-n", "AppleSMC", "-l")
	if !ok {
		return 0, false
	}
	return parseDarwinIORegTemp(out)
}

func sysctlUint(name string) (uint64, bool) {
	out, ok := runReadOnly("sysctl", "-n", name)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func runReadOnly(name string, args ...string) (string, bool) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, args...).Output()
	if err != nil {
		return "", false
	}
	return string(out), true
}

var darwinPageSizeRE = regexp.MustCompile(`page size of ([0-9]+) bytes`)

func parseDarwinVMStat(text string, memBytes uint64) (float64, bool) {
	if memBytes == 0 {
		return 0, false
	}
	pageSize := uint64(4096)
	if m := darwinPageSizeRE.FindStringSubmatch(text); len(m) == 2 {
		if v, err := strconv.ParseUint(m[1], 10, 64); err == nil && v > 0 {
			pageSize = v
		}
	}
	pages := map[string]uint64{}
	for _, line := range strings.Split(text, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		num := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(val), "."))
		v, err := strconv.ParseUint(num, 10, 64)
		if err != nil {
			continue
		}
		pages[strings.TrimSpace(key)] = v
	}
	free := pages["Pages free"] + pages["Pages speculative"]
	// Inactive pages are reclaimable, so treat them as available.
	avail := free + pages["Pages inactive"]
	if avail > 0 && pageSize > 0 && avail*pageSize > memBytes {
		avail = memBytes / pageSize
	}
	usedPages := uint64(0)
	if pageSize > 0 {
		totalPages := memBytes / pageSize
		if avail < totalPages {
			usedPages = totalPages - avail
		}
	}
	if usedPages == 0 && avail == 0 {
		usedPages = pages["Pages active"] + pages["Pages wired down"] + pages["Pages occupied by compressor"]
	}
	if pageSize == 0 {
		return 0, false
	}
	used := float64(usedPages*pageSize) / float64(memBytes) * 100
	if used < 0 {
		used = 0
	}
	if used > 100 {
		used = 100
	}
	return used, true
}

func parseDarwinLoadAvg(text string) (float64, bool) {
	clean := strings.NewReplacer("{", " ", "}", " ").Replace(text)
	fields := strings.Fields(clean)
	if len(fields) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseDarwinIORegTemp(text string) (float64, bool) {
	re := regexp.MustCompile(`"Temperature"\s*=\s*([0-9]+)`)
	m := re.FindStringSubmatch(text)
	if len(m) != 2 {
		return 0, false
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, false
	}
	// AppleSMC temperatures are often reported in hundredths of a degree.
	if v > 1000 {
		v = v / 100
	}
	if v <= 0 || v > 125 {
		return 0, false
	}
	return v, true
}
