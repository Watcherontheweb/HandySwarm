// Live skein-node opt-in rich honesty telemetry sender.
//
// Submits de-identified honesty battery rows as a collector.Batch to a
// collector endpoint (POST /v1/collect/batch) using community.StrippedHTTPSPoster
// so identifying headers are stripped. One attempt, no retries, no timers.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"skeinworks/shim/internal/collector"
	"skeinworks/shim/internal/node/community"
)

type benchRichTelemetrySendReq struct {
	Endpoint string `json:"endpoint,omitempty"`
}

var forbiddenTelemetryKeys = map[string]bool{
	"profile_hash": true,
	"prompt":       true,
	"prompts":      true,
	"skill":        true,
	"skill_text":   true,
	"messages":     true,
	"response":     true,
	"hostname":     true,
}

// checkTelemetryPrivacyJSON walks a marshaled JSON payload and rejects it if
// any object key matches a forbidden privacy key (defense in depth on top of
// the collector.Batch and SetupProfile struct rules).
func checkTelemetryPrivacyJSON(raw []byte) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	return walkTelemetryPrivacyValue(v)
}

func walkTelemetryPrivacyValue(v any) error {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if forbiddenTelemetryKeys[strings.ToLower(strings.TrimSpace(k))] {
				return fmt.Errorf("forbidden telemetry key %q", k)
			}
			if err := walkTelemetryPrivacyValue(val); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range x {
			if err := walkTelemetryPrivacyValue(item); err != nil {
				return err
			}
		}
	}
	return nil
}

func randomTelemetryBatchID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func richTelemetryCollectURL(endpoint string) string {
	base := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if strings.HasSuffix(base, "/v1/collect/batch") {
		return base
	}
	return base + "/v1/collect/batch"
}

// buildRichTelemetryBatchLocked builds a validated collector.Batch from the
// stored honesty reports. Caller must hold b.mu.
func (b *benchWiring) buildRichTelemetryBatchLocked() (collector.Batch, error) {
	keys := make([]string, 0, len(b.honestyReports))
	for k := range b.honestyReports {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	day := b.now().UTC().Format("2006-01-02")
	rows := make([]collector.Row, 0, len(keys))
	for _, k := range keys {
		rep := b.honestyReports[k]
		rows = append(rows, rep.ToCollectorRow("local-gpu", day, rep.Model, ""))
	}
	if len(rows) == 0 {
		return collector.Batch{}, collector.ErrTooFewRows
	}
	batchID, err := randomTelemetryBatchID()
	if err != nil {
		return collector.Batch{}, err
	}
	batch := collector.Batch{
		BatchID:             batchID,
		SubmittedDay:        day,
		CategoryListVersion: "1",
		Rows:                rows,
	}
	if err := collector.ValidateBatch(batch); err != nil {
		return collector.Batch{}, err
	}
	return batch, nil
}

// sendRichTelemetryBatch marshals, privacy-checks, and sends batch once with
// stripped headers. No retries, no timers.
func sendRichTelemetryBatch(ctx context.Context, batch collector.Batch, endpoint string, poster community.TorPoster) error {
	if err := collector.ValidateBatch(batch); err != nil {
		return err
	}
	raw, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	if err := checkTelemetryPrivacyJSON(raw); err != nil {
		return errTelemetryPrivacyViolation
	}
	if poster == nil {
		poster = community.NewStrippedHTTPSPoster(nil)
	}
	return poster.Post(ctx, richTelemetryCollectURL(endpoint), raw)
}

var errTelemetryPrivacyViolation = errors.New("telemetry_privacy_violation")

// handleHonestyTelemetrySend serves POST /v1/bench/honesty/telemetry/send (admin-only).
func (b *benchWiring) handleHonestyTelemetrySend(w http.ResponseWriter, r *http.Request) {
	raw, ok := b.adminRoute(w, r)
	if !ok {
		return
	}
	var req benchRichTelemetrySendReq
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			writeBenchErr(w, refuse(http.StatusBadRequest, "bad_request"))
			return
		}
	}
	b.mu.Lock()
	if !b.policy.CommunityShareOpt {
		b.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusForbidden, "community_share_not_opted_in"))
		return
	}
	endpoint := strings.TrimSpace(req.Endpoint)
	if endpoint == "" {
		endpoint = b.communityEndpoint
	}
	if endpoint == "" {
		b.mu.Unlock()
		writeBenchErr(w, refuse(http.StatusBadRequest, "missing_endpoint"))
		return
	}
	batch, err := b.buildRichTelemetryBatchLocked()
	poster := b.directPoster
	b.mu.Unlock()
	if err != nil {
		if errors.Is(err, collector.ErrTooFewRows) {
			writeBenchErr(w, refuse(http.StatusForbidden, "nothing_to_share"))
			return
		}
		writeBenchErr(w, refuse(http.StatusBadRequest, "invalid_telemetry_batch"))
		return
	}
	if err := sendRichTelemetryBatch(r.Context(), batch, endpoint, poster); err != nil {
		if errors.Is(err, errTelemetryPrivacyViolation) {
			writeBenchErr(w, refuse(http.StatusInternalServerError, "telemetry_privacy_violation"))
			return
		}
		writeBenchErr(w, refuse(http.StatusBadGateway, "send_failed"))
		return
	}
	writeBenchJSON(w, http.StatusOK, map[string]any{
		"sent":          true,
		"batch_id":      batch.BatchID,
		"submitted_day": batch.SubmittedDay,
		"rows":          len(batch.Rows),
	})
}
