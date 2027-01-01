package engines

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

const slotsProbeTimeout = 600 * time.Millisecond

// ProbeSlotsBusy checks a llama.cpp-compatible /slots endpoint and returns true
// only when the server replies 200 OK with a non-empty slot list where every
// slot reports is_processing == true. Non-llama.cpp servers return false.
func ProbeSlotsBusy(ctx context.Context, baseEndpoint string) bool {
	ep := strings.TrimRight(strings.TrimSpace(baseEndpoint), "/")
	if ep == "" {
		return false
	}
	if err := ValidateLoopbackEndpoint(ep); err != nil {
		return false
	}
	ep = strings.TrimSuffix(ep, "/v1")
	pctx, cancel := context.WithTimeout(ctx, slotsProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, ep+"/slots", nil)
	if err != nil {
		return false
	}
	resp, err := loopbackClient(slotsProbeTimeout).Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return false
	}
	var slots []struct {
		IsProcessing bool `json:"is_processing"`
	}
	if err := json.Unmarshal(raw, &slots); err != nil || len(slots) == 0 {
		return false
	}
	for _, s := range slots {
		if !s.IsProcessing {
			return false
		}
	}
	return true
}
