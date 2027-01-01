package training

import "time"

// Helpers for the automatic training scheduler.

// CaptureCounts returns how many captured tasks exist per model.
func (m *Manager) CaptureCounts() map[string]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]int{}
	for _, c := range m.captures {
		if c.Model != "" {
			out[c.Model]++
		}
	}
	return out
}

// StorageDir returns the folder the Training Suite currently stores data in.
func (m *Manager) CurrentStorageDir() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dir
}

// RunningTraining reports whether a recorded run is in progress.
func (m *Manager) RunningTraining() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.runs {
		if r.Status == "running" {
			return true
		}
	}
	return false
}

func windowDays(w DowntimeWindow) []int {
	if len(w.DaysOfWeek) == 0 {
		return []int{0, 1, 2, 3, 4, 5, 6}
	}
	return w.DaysOfWeek
}

func dayListed(days []int, d int) bool {
	for _, x := range days {
		if x == d {
			return true
		}
	}
	return false
}

// InWindow reports whether t is inside any scheduled window. Days are the days
// a window starts on, so an overnight window that starts Friday runs into
// Saturday morning.
func (p Policy) InWindow(t time.Time) bool {
	cur := t.Hour()*60 + t.Minute()
	wd := int(t.Weekday())
	prev := (wd + 6) % 7
	for _, w := range p.DowntimeWindows {
		start := w.StartHour*60 + w.StartMinute
		end := w.EndHour*60 + w.EndMinute
		days := windowDays(w)
		if start == end {
			if dayListed(days, wd) {
				return true
			}
			continue
		}
		if start < end {
			if dayListed(days, wd) && cur >= start && cur < end {
				return true
			}
			continue
		}
		if dayListed(days, wd) && cur >= start {
			return true
		}
		if dayListed(days, prev) && cur < end {
			return true
		}
	}
	return false
}

// NextWindowStart returns the next time a scheduled window opens after t.
func (p Policy) NextWindowStart(t time.Time) (time.Time, bool) {
	if len(p.DowntimeWindows) == 0 {
		return time.Time{}, false
	}
	base := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
	for d := 0; d < 8; d++ {
		day := base.AddDate(0, 0, d)
		best := time.Time{}
		for _, w := range p.DowntimeWindows {
			if !dayListed(windowDays(w), int(day.Weekday())) {
				continue
			}
			s := time.Date(day.Year(), day.Month(), day.Day(), w.StartHour, w.StartMinute, 0, 0, t.Location())
			if !s.After(t) {
				continue
			}
			if best.IsZero() || s.Before(best) {
				best = s
			}
		}
		if !best.IsZero() {
			return best, true
		}
	}
	return time.Time{}, false
}
