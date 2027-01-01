package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"

	"skeinworks/shim/internal/node/entry"
)

// ErrNodeNotRunning reports that nothing answers on the node socket. Recovery runs inside the serving node; the
// terminal is only its client.
var ErrNodeNotRunning = errors.New("recovery: the node is not running; start skein-node serve first")

// SocketClient is the NodeAPI the terminal uses: every call goes to the serving node over its unix socket
// (POST /v1/recover/...). The context ends every call, including the wait for the page's passkey (Ctrl-C).
type SocketClient struct {
	ctx context.Context
	hc  *http.Client
}

var _ NodeAPI = (*SocketClient)(nil)

// DialNode checks that the serving node answers on socketPath and returns its client. ctx ends every call.
func DialNode(ctx context.Context, socketPath string) (*SocketClient, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if socketPath == "" {
		return nil, ErrNodeNotRunning
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, ErrNodeNotRunning
	}
	_ = c.Close()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return d.DialContext(ctx, "unix", socketPath)
	}}
	return &SocketClient{ctx: ctx, hc: &http.Client{Transport: tr}}, nil
}

func (c *SocketClient) call(path string, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(c.ctx, http.MethodPost, "http://node"+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.hc.Do(req)
	if err != nil {
		if c.ctx.Err() != nil {
			return c.ctx.Err()
		}
		return ErrNodeNotRunning
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		return fmt.Errorf("recovery: the node answered %d %s", res.StatusCode, e.Error)
	}
	return json.Unmarshal(body, out)
}

// ActiveSheet implements NodeAPI.
func (c *SocketClient) ActiveSheet() (Active, error) {
	var a Active
	err := c.call("/v1/recover/active", struct{}{}, &a)
	return a, err
}

// PendingNew implements NodeAPI.
func (c *SocketClient) PendingNew() (bool, error) {
	var out struct{ Pending bool }
	err := c.call("/v1/recover/pending", struct{}{}, &out)
	return out.Pending, err
}

// OpenCeremony implements NodeAPI.
func (c *SocketClient) OpenCeremony(req CeremonyRequest) (Ceremony, error) {
	var cer Ceremony
	err := c.call("/v1/recover/open", req, &cer)
	return cer, err
}

// AwaitCredential implements NodeAPI: the request stays open until the page registered; ending the client's
// context (Ctrl-C) closes it.
func (c *SocketClient) AwaitCredential(token string) (Registration, error) {
	var reg Registration
	err := c.call("/v1/recover/await", struct{ Token string }{token}, &reg)
	return reg, err
}

// Submit implements NodeAPI.
func (c *SocketClient) Submit(e entry.Entry) (uint64, error) {
	var out struct {
		FoldPos uint64 `json:"fold_pos"`
	}
	err := c.call("/v1/recover/submit", e, &out)
	return out.FoldPos, err
}
