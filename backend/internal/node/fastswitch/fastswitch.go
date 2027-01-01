// Package fastswitch detects when a swarm machine keeps switching back and
// forth between two or more models for the current task, remembers each
// machine's fast model switching setting, and describes the fast-swap
// technique each model runtime supports.
//
// Detection is deterministic: it counts model uses (events), never wall-clock
// time, and uses no timers or randomness.
package fastswitch

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const (
	// WindowUses is how many recent model uses on a machine count as "the current task".
	WindowUses = 8
	// MinSwitches is how many changes between different models in the window count as frequent.
	MinSwitches = 3
)

// Use is one model use on one swarm machine.
type Use struct {
	MachineID   string
	MachineName string
	Model       string
	Runtime     string
	Task        string
}

// Suggestion is a pending offer to turn on fast model switching for a machine.
type Suggestion struct {
	MachineID            string   `json:"machine_id"`
	MachineName          string   `json:"machine_name"`
	Models               []string `json:"models"`
	Runtime              string   `json:"runtime"`
	Technique            string   `json:"technique"`
	TechniqueDescription string   `json:"technique_description"`
	Supported            bool     `json:"supported"`
}

// MachineSetting is the persisted per-machine fast model switching setting.
type MachineSetting struct {
	MachineID     string     `json:"machine_id"`
	MachineName   string     `json:"machine_name,omitempty"`
	Runtime       string     `json:"runtime,omitempty"`
	Enabled       bool       `json:"enabled"`
	DismissedSets [][]string `json:"dismissed_sets,omitempty"`
}

type history struct {
	name, runtime, task string
	models              []string
}

type fileShape struct {
	Machines []MachineSetting `json:"machines"`
}

// Detector keeps recent model-use history per machine and the saved settings.
type Detector struct {
	mu       sync.Mutex
	path     string
	hist     map[string]*history
	settings map[string]*MachineSetting
}

// New loads saved settings from path (missing file means no settings yet).
func New(path string) *Detector {
	d := &Detector{path: path, hist: map[string]*history{}, settings: map[string]*MachineSetting{}}
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			var f fileShape
			if json.Unmarshal(raw, &f) == nil {
				for i := range f.Machines {
					s := f.Machines[i]
					d.settings[s.MachineID] = &s
				}
			}
		}
	}
	return d
}

// Observe records one model use.
func (d *Detector) Observe(u Use) {
	u.Model = strings.TrimSpace(u.Model)
	if u.MachineID == "" || u.Model == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.hist[u.MachineID]
	if h == nil || h.task != u.Task {
		h = &history{task: u.Task}
		d.hist[u.MachineID] = h
	}
	if u.MachineName != "" {
		h.name = u.MachineName
	}
	if u.Runtime != "" {
		h.runtime = u.Runtime
	}
	h.models = append(h.models, u.Model)
	if len(h.models) > WindowUses {
		h.models = append([]string(nil), h.models[len(h.models)-WindowUses:]...)
	}
}

func setKey(models []string) string {
	c := append([]string(nil), models...)
	sort.Strings(c)
	return strings.Join(c, "\x00")
}

func frequentModels(models []string) []string {
	switches, revisited := 0, false
	seen := map[string]bool{}
	for i, m := range models {
		if i > 0 && models[i-1] != m {
			switches++
			if seen[m] {
				revisited = true
			}
		}
		seen[m] = true
	}
	if switches < MinSwitches || len(seen) < 2 || !revisited {
		return nil
	}
	out := make([]string, 0, len(seen))
	for m := range seen {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// Suggestions lists pending offers, sorted by machine id.
func (d *Detector) Suggestions() []Suggestion {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []Suggestion{}
	for id, h := range d.hist {
		models := frequentModels(h.models)
		if models == nil {
			continue
		}
		if s := d.settings[id]; s != nil {
			if s.Enabled {
				continue
			}
			dismissed := false
			for _, set := range s.DismissedSets {
				if setKey(set) == setKey(models) {
					dismissed = true
				}
			}
			if dismissed {
				continue
			}
		}
		c := CapabilityFor(h.runtime)
		name := h.name
		if name == "" {
			name = id
		}
		out = append(out, Suggestion{MachineID: id, MachineName: name, Models: models, Runtime: h.runtime,
			Technique: c.Technique, TechniqueDescription: c.Description, Supported: c.Supported})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MachineID < out[j].MachineID })
	return out
}

func (d *Detector) settingLocked(id string) *MachineSetting {
	s := d.settings[id]
	if s == nil {
		s = &MachineSetting{MachineID: id}
		d.settings[id] = s
	}
	if h := d.hist[id]; h != nil {
		if h.name != "" {
			s.MachineName = h.name
		}
		if h.runtime != "" {
			s.Runtime = h.runtime
		}
	}
	return s
}

// Enabled reports whether fast model switching is on for a machine.
func (d *Detector) Enabled(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.settings[id]
	return s != nil && s.Enabled
}

// SetEnabled turns fast model switching on or off for a machine and saves it.
func (d *Detector) SetEnabled(id string, on bool) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("fastswitch: machine id required")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.settingLocked(id).Enabled = on
	return d.saveLocked()
}

// Dismiss records "not now" for a machine and model set and saves it.
func (d *Detector) Dismiss(id string, models []string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("fastswitch: machine id required")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(models) == 0 {
		if h := d.hist[id]; h != nil {
			models = frequentModels(h.models)
		}
	}
	s := d.settingLocked(id)
	if len(models) > 0 {
		key := setKey(models)
		found := false
		for _, set := range s.DismissedSets {
			if setKey(set) == key {
				found = true
			}
		}
		if !found {
			c := append([]string(nil), models...)
			sort.Strings(c)
			s.DismissedSets = append(s.DismissedSets, c)
		}
	}
	return d.saveLocked()
}

// Machines lists known machines (seen or configured) with their settings.
func (d *Detector) Machines() []MachineSetting {
	d.mu.Lock()
	defer d.mu.Unlock()
	ids := map[string]bool{}
	for id := range d.settings {
		ids[id] = true
	}
	for id := range d.hist {
		ids[id] = true
	}
	out := []MachineSetting{}
	for id := range ids {
		m := MachineSetting{MachineID: id}
		if s := d.settings[id]; s != nil {
			m = *s
		}
		if h := d.hist[id]; h != nil {
			if m.MachineName == "" {
				m.MachineName = h.name
			}
			if h.runtime != "" {
				m.Runtime = h.runtime
			}
		}
		if m.MachineName == "" {
			m.MachineName = id
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MachineID < out[j].MachineID })
	return out
}

func (d *Detector) saveLocked() error {
	if d.path == "" {
		return nil
	}
	f := fileShape{Machines: []MachineSetting{}}
	ids := make([]string, 0, len(d.settings))
	for id := range d.settings {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		f.Machines = append(f.Machines, *d.settings[id])
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
		return err
	}
	tmp := d.path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.path)
}
