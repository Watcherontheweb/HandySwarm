package remotemodel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// TransportClient sends authenticated peer model-control requests to a remote
// machine over /lan/v1/models/* or /sync/v1/models/*.
type TransportClient interface {
	FetchStatus(ctx context.Context, peerID, baseURL, transport string) (InventoryView, error)
	SendControl(ctx context.Context, peerID, baseURL, transport string, req ControlRequest) (ControlResult, error)
}

// HTTPClient implements TransportClient using caller-provided HTTP client and
// optional request signer (used by lanpeer Ed25519 signing).
type HTTPClient struct {
	Client *http.Client
	Sign   func(req *http.Request, body []byte, transport string) error
	Audit  func(rec AuditRecord)
}

// NewHTTPClient creates an HTTPClient with sensible defaults.
func NewHTTPClient(client *http.Client, sign func(req *http.Request, body []byte, transport string) error, audit func(rec AuditRecord)) *HTTPClient {
	if client == nil {
		client = &http.Client{Timeout: 90 * time.Second}
	}
	return &HTTPClient{Client: client, Sign: sign, Audit: audit}
}

func routePrefix(transport string) string {
	if transport == "lan" {
		return "/lan/v1/models"
	}
	return "/sync/v1/models"
}

// FetchStatus calls GET /{lan|sync}/v1/models/status on a paired peer.
func (c *HTTPClient) FetchStatus(ctx context.Context, peerID, baseURL, transport string) (InventoryView, error) {
	url := strings.TrimRight(baseURL, "/") + routePrefix(transport) + "/status"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return InventoryView{}, err
	}
	if c.Sign != nil {
		if err := c.Sign(req, nil, transport); err != nil {
			return InventoryView{}, err
		}
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return InventoryView{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode != http.StatusOK {
		return InventoryView{}, fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var inv InventoryView
	if err := json.Unmarshal(raw, &inv); err != nil {
		return InventoryView{}, err
	}
	return inv, nil
}

// SendControl calls POST /{lan|sync}/v1/models/{start|stop|swap} on a paired peer.
func (c *HTTPClient) SendControl(ctx context.Context, peerID, baseURL, transport string, ctrlReq ControlRequest) (ControlResult, error) {
	start := time.Now()
	body, err := json.Marshal(ctrlReq)
	if err != nil {
		return ControlResult{}, err
	}
	url := strings.TrimRight(baseURL, "/") + routePrefix(transport) + "/" + ctrlReq.Action
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return ControlResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Sign != nil {
		if err := c.Sign(req, body, transport); err != nil {
			return ControlResult{}, err
		}
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		if c.Audit != nil {
			c.Audit(AuditRecord{
				Timestamp:      time.Now().UTC(),
				Direction:      "sent",
				PeerNodeID:     peerID,
				RequestID:      ctrlReq.RequestID,
				Action:         ctrlReq.Action,
				ProfileID:      ctrlReq.ProfileID,
				StopProfileIDs: append([]string(nil), ctrlReq.StopProfileIDs...),
				Status:         StatusFailed,
				Reason:         err.Error(),
				DurationMS:     time.Since(start).Milliseconds(),
			})
		}
		return ControlResult{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))

	var res ControlResult
	if err := json.Unmarshal(raw, &res); err != nil || res.Status == "" {
		// Peer returned an error envelope (e.g. 401/403 from link layer).
		var errEnv map[string]string
		_ = json.Unmarshal(raw, &errEnv)
		reason := errEnv["error"]
		if reason == "" {
			reason = fmt.Sprintf("http_%d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		res = ControlResult{
			RequestID:  ctrlReq.RequestID,
			Action:     ctrlReq.Action,
			Status:     StatusRefused,
			MachineID:  peerID,
			Reason:     reason,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	if c.Audit != nil {
		c.Audit(AuditRecord{
			Timestamp:      time.Now().UTC(),
			Direction:      "sent",
			PeerNodeID:     peerID,
			RequestID:      ctrlReq.RequestID,
			Action:         ctrlReq.Action,
			ProfileID:      ctrlReq.ProfileID,
			StopProfileIDs: append([]string(nil), ctrlReq.StopProfileIDs...),
			Status:         res.Status,
			Reason:         res.Reason,
			DurationMS:     time.Since(start).Milliseconds(),
		})
	}
	return res, nil
}
