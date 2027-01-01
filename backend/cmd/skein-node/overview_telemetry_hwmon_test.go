package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCPUTemp_HwmonK10tempWhenNoThermalZones(t *testing.T) {
	root := t.TempDir()
	thermal := filepath.Join(root, "thermal")
	hwmon := filepath.Join(root, "hwmon")
	if err := os.MkdirAll(thermal, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(hwmon, "hwmon0", "name"), "k10temp\n")
	writeFile(t, filepath.Join(hwmon, "hwmon0", "temp1_input"), "23250\n")
	writeFile(t, filepath.Join(hwmon, "hwmon1", "name"), "nvme\n")
	writeFile(t, filepath.Join(hwmon, "hwmon1", "temp1_input"), "90000\n")
	temp, ok := readLinuxCPUTempC(thermal, hwmon)
	if !ok || temp != 23.25 {
		t.Fatalf("k10temp reading = %v, %v; want 23.25, true", temp, ok)
	}
}

func TestCPUTemp_ThermalZoneStillPreferred(t *testing.T) {
	root := t.TempDir()
	thermal := filepath.Join(root, "thermal")
	hwmon := filepath.Join(root, "hwmon")
	writeFile(t, filepath.Join(thermal, "thermal_zone0", "temp"), "41000\n")
	writeFile(t, filepath.Join(hwmon, "hwmon0", "name"), "coretemp\n")
	writeFile(t, filepath.Join(hwmon, "hwmon0", "temp1_input"), "55000\n")
	temp, ok := readLinuxCPUTempC(thermal, hwmon)
	if !ok || temp != 41 {
		t.Fatalf("thermal zone reading = %v, %v; want 41, true", temp, ok)
	}
}

func TestCPUTemp_NoSensorStaysUnavailable(t *testing.T) {
	root := t.TempDir()
	hwmon := filepath.Join(root, "hwmon")
	writeFile(t, filepath.Join(hwmon, "hwmon0", "name"), "nvme\n")
	writeFile(t, filepath.Join(hwmon, "hwmon0", "temp1_input"), "40000\n")
	if temp, ok := readLinuxCPUTempC(filepath.Join(root, "thermal"), hwmon); ok {
		t.Fatalf("invented a CPU temperature %v with no CPU sensor", temp)
	}
}
