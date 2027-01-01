package main

import "testing"

func TestParseLHMDataJSONPrefersPackage(t *testing.T) {
	data := []byte(`{"Text":"Sensor","Children":[{"Text":"DESKTOP","Children":[{"Text":"AMD Ryzen 5 8400F","Children":[{"Text":"Temperatures","Children":[
	  {"Text":"Core #1","Value":"41.0 °C"},
	  {"Text":"Core (Tctl/Tdie)","Value":"52.5 °C"}]}]}]}]}`)
	v, ok := parseLHMDataJSON(data)
	if !ok || v != 52.5 {
		t.Fatalf("got %v %v", v, ok)
	}
}

func TestParseLHMDataJSONIgnoresGPU(t *testing.T) {
	data := []byte(`{"Children":[{"Text":"NVIDIA GeForce RTX 4060 Ti","Children":[{"Text":"GPU Core","Value":"70.0 °C"}]}]}`)
	if _, ok := parseLHMDataJSON(data); ok {
		t.Fatal("gpu temperature must not be used as cpu temperature")
	}
}

func TestPickLHMCPUTemp(t *testing.T) {
	v, ok := pickLHMCPUTemp([]lhmWMISensor{
		{Name: "GPU Core", SensorType: "Temperature", Parent: "/gpu-nvidia/0", Value: 66},
		{Name: "Core #1", SensorType: "Temperature", Parent: "/amdcpu/0", Value: 44},
		{Name: "CPU Package", SensorType: "Temperature", Parent: "/intelcpu/0", Value: 57},
		{Name: "CPU Package", SensorType: "Load", Parent: "/intelcpu/0", Value: 12},
	})
	if !ok || v != 57 {
		t.Fatalf("got %v %v", v, ok)
	}
}
