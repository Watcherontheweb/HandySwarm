package honesty

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// RunCheckpoint persists completed item grades atomically (0600) after each
// item so an interrupted, stalled, or paused battery run resumes cleanly from
// the last completed item instead of restarting from scratch.
type RunCheckpoint struct {
	HarnessVersion   string        `json:"harness_version"`
	GeneratorVersion string        `json:"generator_version"`
	SuiteVersion     string        `json:"suite_version"`
	Mode             string        `json:"mode"`
	Role             string        `json:"role"`
	Model            string        `json:"model"`
	Settings         string        `json:"settings,omitempty"`
	Seed             uint64        `json:"seed"`
	ItemSetHash      string        `json:"item_set_hash"`
	CompletedGrades  []ItemGrade   `json:"completed_grades"`
	TokensUsed       int           `json:"tokens_used"`
	RuntimeHealth    RuntimeHealth `json:"runtime_health"`
	UpdatedAtMs      int64         `json:"updated_at_ms"`
}

func loadCheckpoint(path string, gen GeneratedSet, model, role, mode string) (*RunCheckpoint, bool) {
	if path == "" {
		return nil, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var cp RunCheckpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil, false
	}
	if cp.ItemSetHash != gen.ItemSetHash ||
		cp.Seed != gen.Seed ||
		cp.Mode != mode ||
		cp.Role != role ||
		cp.Model != model ||
		cp.HarnessVersion != HarnessVersion {
		return nil, false
	}
	return &cp, true
}

func saveCheckpointAtomic(path string, cp *RunCheckpoint) error {
	if path == "" || cp == nil {
		return nil
	}
	cp.UpdatedAtMs = time.Now().UnixMilli()
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
