package main

import "skeinworks/shim/internal/node/swarmoverview"

func telemetryFromOverview(t overviewTelemetry) *swarmoverview.Telemetry {
	if t.CPUTempC == nil && t.GPUTempC == nil && t.RAMUsedPct == nil && t.VRAMUsedPct == nil && t.LoadPct == nil && t.Alert == "" {
		return nil
	}
	return &swarmoverview.Telemetry{
		CPUTempC:    t.CPUTempC,
		GPUTempC:    t.GPUTempC,
		RAMUsedPct:  t.RAMUsedPct,
		VRAMUsedPct: t.VRAMUsedPct,
		LoadPct:     t.LoadPct,
		Alert:       t.Alert,
		SampledMs:   t.SampledMs,
	}
}
