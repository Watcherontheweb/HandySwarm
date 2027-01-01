package remotejob

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// HTTPClientConfig supplies transport hooks for local, nodelink, and lanpeer targets.
type HTTPClientConfig struct {
	LocalNodeID string
	LocalServer *Server
	// DoPeer sends an authenticated HTTP request for the given target (lanpeer or nodelink).
	DoPeer func(ctx context.Context, target Target, method, subpath string, body []byte) (*http.Response, error)
}

// HTTPClient implements Client over local execution, nodelink, and lanpeer.
type HTTPClient struct {
	cfg HTTPClientConfig
}

// NewHTTPClient creates a multi-transport remotejob Client.
func NewHTTPClient(cfg HTTPClientConfig) *HTTPClient {
	return &HTTPClient{cfg: cfg}
}

func (c *HTTPClient) Submit(ctx context.Context, target Target, unit Unit) (StatusView, error) {
	if target.Transport == "local" {
		if c.cfg.LocalServer == nil {
			return StatusView{}, errors.New("remotejob: local server unavailable")
		}
		sv, _, _, err := c.cfg.LocalServer.Start(c.cfg.LocalNodeID, unit)
		return sv, err
	}
	raw, err := json.Marshal(unit)
	if err != nil {
		return StatusView{}, err
	}
	var sv StatusView
	if err := c.callJSON(ctx, target, http.MethodPost, "/start", raw, &sv); err != nil {
		return StatusView{}, err
	}
	return sv, nil
}

func (c *HTTPClient) Status(ctx context.Context, target Target, jobID string) (StatusView, error) {
	if target.Transport == "local" {
		if c.cfg.LocalServer == nil {
			return StatusView{}, errors.New("remotejob: local server unavailable")
		}
		return c.cfg.LocalServer.Status(c.cfg.LocalNodeID, jobID)
	}
	var sv StatusView
	q := "/status?job_id=" + url.QueryEscape(strings.TrimSpace(jobID))
	if err := c.callJSON(ctx, target, http.MethodGet, q, nil, &sv); err != nil {
		return StatusView{}, err
	}
	return sv, nil
}

func (c *HTTPClient) Result(ctx context.Context, target Target, jobID string) (Result, error) {
	if target.Transport == "local" {
		if c.cfg.LocalServer == nil {
			return Result{}, errors.New("remotejob: local server unavailable")
		}
		return c.cfg.LocalServer.Result(c.cfg.LocalNodeID, jobID)
	}
	var res Result
	q := "/result?job_id=" + url.QueryEscape(strings.TrimSpace(jobID))
	if err := c.callJSON(ctx, target, http.MethodGet, q, nil, &res); err != nil {
		return Result{}, err
	}
	return res, nil
}

func (c *HTTPClient) Cancel(ctx context.Context, target Target, jobID string) (StatusView, error) {
	if target.Transport == "local" {
		if c.cfg.LocalServer == nil {
			return StatusView{}, errors.New("remotejob: local server unavailable")
		}
		return c.cfg.LocalServer.Cancel(c.cfg.LocalNodeID, jobID)
	}
	raw, _ := json.Marshal(map[string]string{"job_id": strings.TrimSpace(jobID)})
	var sv StatusView
	if err := c.callJSON(ctx, target, http.MethodPost, "/cancel", raw, &sv); err != nil {
		return StatusView{}, err
	}
	return sv, nil
}

func (c *HTTPClient) callJSON(ctx context.Context, target Target, method, subpath string, body []byte, out any) error {
	if c.cfg.DoPeer == nil {
		return errors.New("remotejob: no peer transport configured")
	}
	resp, err := c.cfg.DoPeer(ctx, target, method, subpath, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var re struct {
			Error  string `json:"error"`
			Reason string `json:"reason"`
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(raw, &re)
		reason := re.Reason
		if reason == "" {
			reason = re.Error
		}
		if reason == "" {
			reason = http.StatusText(resp.StatusCode)
		}
		return &RemoteError{StatusCode: resp.StatusCode, Reason: reason, Detail: re.Detail}
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("remotejob: decode response: %w", err)
		}
	}
	return nil
}
