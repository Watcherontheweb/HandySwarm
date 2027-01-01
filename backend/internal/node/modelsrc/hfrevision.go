package modelsrc

import (
	"encoding/json"
	"regexp"
	"strings"
)

var hfRevisionPattern = regexp.MustCompile("^[0-9a-f]{40}$")

// HFRevision is the publisher revision and provenance information for a model.
type HFRevision struct {
	Revision string
	Tags     []string
	Gated    bool
}

func ParseHFRevision(body []byte) HFRevision {
	var m struct {
		SHA   string          `json:"sha"`
		Tags  []string        `json:"tags"`
		Gated json.RawMessage `json:"gated"`
	}
	if json.Unmarshal(body, &m) != nil {
		return HFRevision{}
	}
	out := HFRevision{Tags: m.Tags}
	if hfRevisionPattern.MatchString(m.SHA) {
		out.Revision = m.SHA
	}
	g := strings.TrimSpace(string(m.Gated))
	out.Gated = g != "" && g != "false" && g != "null"
	return out
}

// PinnedHFPlan builds the download plan from the same metadata the user was shown.
func PinnedHFPlan(modelID string, f File, revision string) (Plan, error) {
	if !validHFID(modelID) {
		return Plan{}, ErrHFModelID
	}
	if !validHFFile(f.Name) {
		return Plan{}, ErrHFFileName
	}
	if !hfRevisionPattern.MatchString(revision) {
		return Plan{}, ErrHFReply
	}
	return NormalizePlan(Plan{
		URL:            hfBase + "/" + modelID + "/resolve/" + revision + "/" + escapePath(f.Name),
		SizeBytes:      f.SizeBytes,
		ExpectedSHA256: f.SHA256,
	}), nil
}
