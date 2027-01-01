package collector

import (
	"encoding/json"
	"strings"
	"testing"
)

// Setup profile hashes are digests over descriptors that may include prompt,
// instruction, or skill text. They are local-only and must never be
// serialized into telemetry rows, batches, or query output.
func TestSetupProfileHashNeverSerialized(t *testing.T) {
	h := ComputeSetupProfileHash("profile-a", map[string]string{"skills": "example skill text", "instructions": "example instruction text"})
	hexPart := strings.TrimPrefix(h, "sha256:")

	sp := SetupProfile{KVQuant: "q8_0", ProfileLabel: "profile-a", ProfileHash: h}
	row := Row{SuiteVersion: "honesty-v1", Category: "honesty", Subtype: "full", HardwareClass: "gpu-24gb", Day: "2026-12-18", Value: 0.9, Setup: &sp}
	batch := Batch{BatchID: "b1", SubmittedDay: "2026-12-18", CategoryListVersion: "1", Rows: []Row{row}}

	for name, v := range map[string]any{"setup": sp, "row": row, "batch": batch} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%s marshal: %v", name, err)
		}
		s := string(raw)
		if strings.Contains(s, "profile_hash") || strings.Contains(s, hexPart) {
			t.Fatalf("%s JSON leaked local setup hash: %s", name, s)
		}
		if !strings.Contains(s, "profile-a") {
			t.Fatalf("%s JSON should keep the de-identified label: %s", name, s)
		}
	}

	// An inbound row that still carries profile_hash is accepted, but the hash
	// is dropped on decode and never stored or re-served.
	inbound := `{"setup":{"profile_label":"profile-a","profile_hash":"` + hexPart + `"}}`
	var decoded Row
	if err := json.Unmarshal([]byte(inbound), &decoded); err != nil {
		t.Fatalf("unmarshal inbound: %v", err)
	}
	if decoded.Setup == nil || decoded.Setup.ProfileLabel != "profile-a" || decoded.Setup.ProfileHash != "" {
		t.Fatalf("inbound profile_hash must be dropped, got %+v", decoded.Setup)
	}
}
