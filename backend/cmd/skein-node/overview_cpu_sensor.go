package main

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Libre Hardware Monitor can publish CPU temperature without a kernel driver of ours.
// Two read-only sources are supported:
//   - its optional local web server: http://127.0.0.1:8085/data.json
//   - its WMI provider, namespace root/LibreHardwareMonitor, class Sensor
// HWiNFO shared memory is not read.

type lhmNode struct {
	Text     string    `json:"Text"`
	Value    string    `json:"Value"`
	Children []lhmNode `json:"Children"`
}

func parseTempValue(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, ",", ".")
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(strings.TrimSuffix(fields[0], "°C"), 64)
	if err != nil || v <= 0 || v > 125 {
		return 0, false
	}
	return v, true
}

func cpuSensorRank(name string) int {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "package"):
		return 3
	case strings.Contains(n, "tctl") || strings.Contains(n, "tdie"):
		return 3
	case strings.Contains(n, "core max"):
		return 2
	case strings.Contains(n, "core average") || strings.Contains(n, "cpu"):
		return 1
	}
	return 0
}

// parseLHMDataJSON finds the CPU temperature in Libre Hardware Monitor's data.json.
func parseLHMDataJSON(data []byte) (float64, bool) {
	var root lhmNode
	if json.Unmarshal(data, &root) != nil {
		return 0, false
	}
	best, bestRank := 0.0, 0
	var walk func(n lhmNode, underCPU bool)
	walk = func(n lhmNode, underCPU bool) {
		text := strings.ToLower(n.Text)
		cpu := underCPU || strings.Contains(text, "cpu") || strings.Contains(text, "ryzen") || strings.Contains(text, "intel")
		if cpu && n.Value != "" {
			if v, ok := parseTempValue(n.Value); ok {
				if r := cpuSensorRank(n.Text); r > bestRank {
					best, bestRank = v, r
				}
			}
		}
		for _, c := range n.Children {
			walk(c, cpu)
		}
	}
	walk(root, false)
	return best, bestRank > 0
}

type lhmWMISensor struct {
	Name       string
	SensorType string
	Parent     string
	Value      float64
}

// pickLHMCPUTemp chooses the CPU package / Tctl / Tdie reading from WMI sensors.
func pickLHMCPUTemp(sensors []lhmWMISensor) (float64, bool) {
	best, bestRank := 0.0, 0
	for _, s := range sensors {
		if !strings.EqualFold(s.SensorType, "Temperature") {
			continue
		}
		parent := strings.ToLower(s.Parent)
		if !(strings.Contains(parent, "cpu") || strings.Contains(parent, "amdcpu") || strings.Contains(parent, "intelcpu")) {
			continue
		}
		if s.Value <= 0 || s.Value > 125 {
			continue
		}
		if r := cpuSensorRank(s.Name); r > bestRank {
			best, bestRank = s.Value, r
		}
	}
	return best, bestRank > 0
}
