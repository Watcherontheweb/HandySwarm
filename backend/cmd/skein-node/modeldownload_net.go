package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"skeinworks/shim/internal/node/egress"
	"skeinworks/shim/internal/node/modelsrc"
)

// The Tor route uses only the local Tor SOCKS port. An operator may set
// HANDYSWARM_TOR_SOCKS to another loopback address (for example Tor Browser's).
func modelTorAddress() (string, error) {
	addr := strings.TrimSpace(os.Getenv("HANDYSWARM_TOR_SOCKS"))
	if addr == "" {
		return "127.0.0.1:9050", nil
	}
	host, port, err := net.SplitHostPort(addr)
	ip, perr := netip.ParseAddr(host)
	n, nerr := strconv.Atoi(port)
	if err != nil || perr != nil || !ip.IsLoopback() || nerr != nil || n < 1 || n > 65535 {
		return "", errors.New("the Tor proxy must be a loopback address")
	}
	return addr, nil
}

// dialModelTor sends the destination hostname to Tor, so DNS is not resolved
// locally. There is no direct fallback.
func dialModelTor(ctx context.Context, proxy, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || len(host) == 0 || len(host) > 255 {
		return nil, errors.New("invalid destination")
	}
	c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", proxy)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	ok := false
	defer func() {
		stop()
		if !ok {
			_ = c.Close()
		} else {
			_ = c.SetDeadline(time.Time{})
		}
	}()
	_ = c.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err = io.ReadFull(c, reply); err != nil {
		return nil, err
	}
	if reply[0] != 5 || reply[1] != 0 {
		return nil, errors.New("the Tor proxy refused the connection")
	}
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, []byte(host)...)
	req = binary.BigEndian.AppendUint16(req, uint16(n))
	if _, err = c.Write(req); err != nil {
		return nil, err
	}
	head := make([]byte, 4)
	if _, err = io.ReadFull(c, head); err != nil {
		return nil, err
	}
	if head[0] != 5 || head[1] != 0 {
		return nil, fmt.Errorf("the Tor proxy could not reach the source (code %d)", head[1])
	}
	size := 0
	switch head[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		l := make([]byte, 1)
		if _, err = io.ReadFull(c, l); err != nil {
			return nil, err
		}
		size = int(l[0])
	default:
		return nil, errors.New("invalid reply from the Tor proxy")
	}
	if _, err = io.ReadFull(c, make([]byte, size+2)); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	ok = true
	return c, nil
}

func publicModelHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") {
		return false
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return egress.Allowed(ip, nil) == nil
	}
	return strings.Contains(h, ".") || strings.HasSuffix(h, ".onion")
}

func modelHTTPClient(route string) (*http.Client, error) {
	tr := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    true,
	}
	switch route {
	case modelsrc.RouteDirect:
		d := &egress.Dialer{}
		tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			return d.DialContext(ctx, network, address)
		}
	case modelsrc.RouteTor:
		proxy, err := modelTorAddress()
		if err != nil {
			return nil, err
		}
		tr.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
			h, _, err := net.SplitHostPort(address)
			if err != nil || !publicModelHost(h) {
				return nil, errors.New("model source address refused")
			}
			return dialModelTor(ctx, proxy, address)
		}
	default:
		return nil, errors.New("unknown model download route")
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" || req.URL.User != nil || !publicModelHost(req.URL.Hostname()) {
				return errors.New("the source redirected to an unsafe address")
			}
			return nil
		},
	}, nil
}

// modelTorFetcher connects the existing model metadata source to the same Tor
// transport used for downloads.
type modelTorFetcher struct{}

func (modelTorFetcher) Fetch(ctx context.Context, rawURL string) ([]byte, error) {
	c, err := modelHTTPClient(modelsrc.RouteTor)
	if err != nil {
		return nil, err
	}
	defer c.CloseIdleConnections()
	c.Timeout = 45 * time.Second
	return fetchModelMetadata(ctx, c, rawURL)
}

func fetchModelMetadata(ctx context.Context, c *http.Client, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if req.URL.Scheme != "https" || req.URL.User != nil {
		return nil, errors.New("model source must use HTTPS")
	}
	req.Header.Set("User-Agent", "HandySwarm/1.0")
	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New("model source unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("model source returned HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, modelMaxFetch+1))
	if err != nil {
		return nil, errors.New("model source reply was interrupted")
	}
	if len(b) > modelMaxFetch {
		return nil, errors.New("model source reply exceeded size cap")
	}
	return b, nil
}
