package main

// Pure conversion helpers for Windows kernel32 memory and CPU time readings,
// kept OS-independent so unit tests run on every platform.

func winTotalMemGB(totalPhys uint64) int {
	if totalPhys == 0 {
		return 0
	}
	const gib = uint64(1) << 30
	return int((totalPhys + gib - 1) / gib)
}

func winRAMUsedPct(totalPhys, availPhys uint64, memLoad uint32) (float64, bool) {
	if totalPhys > 0 {
		if availPhys > totalPhys {
			availPhys = totalPhys
		}
		used := float64(totalPhys-availPhys) / float64(totalPhys) * 100
		if used < 0 {
			used = 0
		}
		if used > 100 {
			used = 100
		}
		return used, true
	}
	if memLoad > 0 && memLoad <= 100 {
		return float64(memLoad), true
	}
	return 0, false
}

// winCPUBusyPct computes CPU utilization (0-100%) from two GetSystemTimes
// snapshots (100-nanosecond ticks). On Windows, kernel time includes idle time.
func winCPUBusyPct(idle1, kernel1, user1, idle2, kernel2, user2 uint64) (float64, bool) {
	if idle2 < idle1 || kernel2 < kernel1 || user2 < user1 {
		return 0, false
	}
	dIdle := idle2 - idle1
	dKernel := kernel2 - kernel1
	dUser := user2 - user1
	total := dKernel + dUser
	if total == 0 {
		return 0, false
	}
	if dIdle >= total {
		return 0, true
	}
	pct := float64(total-dIdle) / float64(total) * 100
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return pct, true
}
