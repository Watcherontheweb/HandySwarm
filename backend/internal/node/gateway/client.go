// Package gateway is the node's client for the local model server
// (llama-server) listening on a Unix socket, plus the function that builds
// the server's argument list so the plan's hardening is not left to a shell
// script.
//
// Slots reads the server's slot list. It is used only by skein-node code;
// the HTTP API of this node never exposes it.
//
// The client deliberately has no method that writes a slot's state to disk
// or reads a slot's state back, and no function that calls a browser
// interface path.
package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

// Chunk is one piece of a streamed completion. Exactly one field is
// meaningful per chunk: Text carries model output, Err carries a stream
// failure, Done marks the end of the stream.
type Chunk struct {
	Text string
	Err  error
	Done bool
}

// Client talks to the model server over a Unix socket.
type Client struct {
	Socket string
	hc     *http.Client
}

const baseURL = "http://unix/"

// NewClient refuses any address that is not an absolute Unix socket path:
// no host:port, no URL scheme.
func NewClient(socket string) (*Client, error) {
	if socket == "" {
		return nil, errors.New("gateway: socket path is empty")
	}
	if !strings.HasPrefix(socket, "/") {
		return nil, fmt.Errorf("gateway: %q is not an absolute unix socket path", socket)
	}
	if strings.Contains(socket, "://") {
		return nil, fmt.Errorf("gateway: %q carries a URL scheme", socket)
	}
	c := &Client{Socket: socket}
	c.hc = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}}
	return c, nil
}

type completeRequest struct {
	Prompt      string `json:"prompt"`
	Stream      bool   `json:"stream"`
	Slot        int    `json:"id_slot"`
	CachePrompt bool   `json:"cache_prompt"`
}

type streamEvent struct {
	Content string `json:"content"`
	Done    bool   `json:"done"`
}

// Complete POSTs to the server's completion endpoint with stream true,
// id_slot set to slot and cache_prompt FALSE on every request; there is no
// way to turn the prompt cache on. Chunks arrive on the returned channel;
// cancelling ctx closes the connection and surfaces a final error chunk.
func (c *Client) Complete(ctx context.Context, prompt string, slot int) (<-chan Chunk, error) {
	body, err := json.Marshal(completeRequest{
		Prompt:      prompt,
		Stream:      true,
		Slot:        slot,
		CachePrompt: false,
	})
	if err != nil {
		return nil, fmt.Errorf("gateway: encode completion request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"completion", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("gateway: build completion request: %w", err)
	}
	req.Header.Set("content-type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gateway: completion request failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return nil, fmt.Errorf("gateway: completion endpoint returned status %d", resp.StatusCode)
	}
	ch := make(chan Chunk)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var ev streamEvent
			if err := json.Unmarshal(line, &ev); err != nil {
				ch <- Chunk{Err: fmt.Errorf("gateway: bad stream event: %w", err)}
				return
			}
			if ev.Content != "" {
				select {
				case ch <- Chunk{Text: ev.Content}:
				case <-ctx.Done():
					return
				}
			}
			if ev.Done {
				select {
				case ch <- Chunk{Done: true}:
				case <-ctx.Done():
				}
				return
			}
		}
		if err := sc.Err(); err != nil {
			ch <- Chunk{Err: fmt.Errorf("gateway: stream read failed: %w", err)}
			return
		}
		if ctx.Err() != nil {
			ch <- Chunk{Err: fmt.Errorf("gateway: stream closed: %w", ctx.Err())}
		}
	}()
	return ch, nil
}

// EraseSlot calls the slot erase action.
func (c *Client) EraseSlot(ctx context.Context, slot int) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("%sslots/%d/erase", baseURL, slot), nil)
	if err != nil {
		return fmt.Errorf("gateway: build erase request: %w", err)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("gateway: erase request failed: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("gateway: slot erase returned status %d", resp.StatusCode)
	}
	return nil
}

// SlotInfo is one entry of the server's slot list.
type SlotInfo struct {
	ID int `json:"id"`
}

// Slots reads the slot list. It is used only by skein-node code; the HTTP
// API of this node never exposes it.
func (c *Client) Slots(ctx context.Context) ([]SlotInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"slots", nil)
	if err != nil {
		return nil, fmt.Errorf("gateway: build slots request: %w", err)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gateway: slots request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body)
		return nil, fmt.Errorf("gateway: slots endpoint returned status %d", resp.StatusCode)
	}
	var out []SlotInfo
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("gateway: decode slot list: %w", err)
	}
	return out, nil
}
