package swarmoverview

import "testing"

func TestBuildPropagatesRemotePeerTelemetry(t *testing.T) {
	ram := 41.5
	load := 12.0
	cpu := 48.0
	seen := int64(1000)
	ov := Build(2000, LocalNode{NodeID: "local-node"}, []PeerNode{{
		NodeID:     "remote-mac",
		Registered: true,
		Label:      "Mac",
		Heartbeat: &PeerHeartbeat{
			Status:     ConnOnline,
			ObservedMs: 2000,
			LastSeenMs: &seen,
			Telemetry: &Telemetry{
				CPUTempC:   &cpu,
				RAMUsedPct: &ram,
				LoadPct:    &load,
				SampledMs:  1990,
			},
		},
	}})
	var remote *Machine
	for i := range ov.Machines {
		if ov.Machines[i].NodeID == "remote-mac" {
			remote = &ov.Machines[i]
		}
	}
	if remote == nil {
		t.Fatal("remote machine missing from overview")
	}
	if remote.Telemetry == nil || remote.Telemetry.RAMUsedPct == nil || *remote.Telemetry.RAMUsedPct != ram {
		t.Fatalf("remote telemetry not propagated: %+v", remote.Telemetry)
	}
	if remote.Telemetry.LoadPct == nil || *remote.Telemetry.LoadPct != load {
		t.Fatalf("remote load not propagated: %+v", remote.Telemetry)
	}
	if remote.Telemetry.CPUTempC == nil || *remote.Telemetry.CPUTempC != cpu {
		t.Fatalf("remote cpu temp not propagated: %+v", remote.Telemetry)
	}
}
