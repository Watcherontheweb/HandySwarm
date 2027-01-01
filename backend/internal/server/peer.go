package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"skeinworks/shim/internal/store"
)

// Peer is the identity of a request that arrived on the Unix-socket listener behind the tailnet proxy. A Whois
// returns the tailnet stable node id in NodeID (plus the tailnet user when the daemon reports one); PeerIdentity
// resolves it through the device mirror, so the peer a handler sees has the id of the enrolled device in NodeID and
// the raw tailnet id in Tailnet. On the enrolment routes a caller no device is bound to keeps the raw id in both.
type Peer struct {
	NodeID  string
	Tailnet string // the raw tailnet stable node id the whois returned
	User    string // tailnet user login; "" when the daemon does not report one
}

// DeviceDirectory looks up mirrored devices by their tailnet id. *store.SQLite is the production one.
type DeviceDirectory interface {
	DevicesByTailnetID(id string) ([]store.MirrorDevice, error)
}

// enrolmentPrefixes are the routes a device that is not enrolled yet may use, as on the node side: the recovery
// ceremony (its token gates it) and static assets.
var enrolmentPrefixes = []string{"/recover/", "/static/"}

func enrolmentRoute(path string) bool {
	for _, p := range enrolmentPrefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// resolveDevice maps a tailnet id to the node id of the one active device bound to it, as the node's fold does:
// rows that are not active are ignored, and zero or several active rows are refused (never a pick).
func (s *Server) resolveDevice(tailnetID string) (string, bool) {
	if s.opt.Devices == nil || tailnetID == "" {
		return "", false
	}
	rows, err := s.opt.Devices.DevicesByTailnetID(tailnetID)
	if err != nil {
		s.opt.Logf("device lookup failed: %v", err)
		return "", false
	}
	node := ""
	for _, d := range rows {
		if d.Status != "active" || d.TailnetID != tailnetID {
			continue
		}
		if node != "" || d.NodeID == "" {
			return "", false
		}
		node = d.NodeID
	}
	return node, node != ""
}

// Whois resolves a tailnet address to a node identity. It is read-only; production uses the tailnet daemon's local
// API (WhoisClient), tests use a fake.
type Whois interface {
	Whois(addr string) (Peer, error)
}

type peerCtxKey struct{}

func withPeer(r *http.Request, p Peer) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), peerCtxKey{}, p))
}

// peerFrom returns the tailnet peer of a request resolved on the Unix-socket listener. On TCP listeners it is never
// set: forwarded headers are ignored there and RemoteAddr is used instead.
func peerFrom(r *http.Request) (Peer, bool) {
	p, ok := r.Context().Value(peerCtxKey{}).(Peer)
	return p, ok
}

// forwardedFor is the proxy-set forwarded-for address: the first X-Forwarded-For entry, port stripped.
func forwardedFor(r *http.Request) string {
	v := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
	if i := strings.IndexByte(v, ','); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	if v == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = strings.TrimSpace(host)
	}
	return v
}

// PeerIdentity wraps h for the Unix-socket listener: every request must resolve to a tailnet peer through the
// server's Whois, and the tailnet id it returns to exactly one active enrolled device in the mirror, or it is refused
// with 403 (G2-54c): unbound, unknown, revoked and ambiguous callers fail closed. The enrolment routes
// (enrolmentPrefixes) let any other caller through as its raw tailnet id. The resolved peer is put in the request
// context (peerFrom).
func (s *Server) PeerIdentity(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opt.Whois == nil {
			writeErr(w, http.StatusForbidden, "No tailnet whois is configured")
			return
		}
		addr := forwardedFor(r)
		if addr == "" {
			writeErr(w, http.StatusForbidden, "No tailnet peer")
			return
		}
		p, err := s.opt.Whois.Whois(addr)
		if err != nil || p.NodeID == "" {
			s.opt.Logf("tailnet whois failed for %q: %v", addr, err)
			writeErr(w, http.StatusForbidden, "Unknown tailnet peer")
			return
		}
		raw := p.NodeID
		node, ok := s.resolveDevice(raw)
		switch {
		case ok:
			p = Peer{NodeID: node, Tailnet: raw, User: p.User}
		case enrolmentRoute(r.URL.Path):
			p = Peer{NodeID: raw, Tailnet: raw, User: p.User}
		default:
			s.opt.Logf("tailnet peer %q is not an enrolled device", addr)
			writeErr(w, http.StatusForbidden, "Unknown tailnet peer")
			return
		}
		h.ServeHTTP(w, withPeer(r, p))
	})
}

// WhoisClient talks to the tailnet daemon's local whois API (read-only): GET {base}/whois?addr=<address> answers
// {"node_id": "...", "user": "..."}.
type WhoisClient struct {
	base   string
	client *http.Client
}

// NewWhoisClient builds a whois client for a loopback base URL.
func NewWhoisClient(base string) (*WhoisClient, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("bad whois base URL %q", base)
	}
	host, _, err := net.SplitHostPort(u.Host)
	if err != nil {
		host = u.Host
	}
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("whois base %q is not loopback", base)
		}
	}
	return &WhoisClient{base: strings.TrimRight(base, "/"), client: &http.Client{Timeout: 2 * time.Second}}, nil
}

// Whois resolves one tailnet address; any failure (including "no node") is an error.
func (c *WhoisClient) Whois(addr string) (Peer, error) {
	req, err := http.NewRequest(http.MethodGet, c.base+"/whois?addr="+url.QueryEscape(addr), nil)
	if err != nil {
		return Peer{}, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return Peer{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Peer{}, fmt.Errorf("whois %s: status %d", addr, resp.StatusCode)
	}
	var out struct {
		NodeID string `json:"node_id"`
		User   string `json:"user"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&out); err != nil {
		return Peer{}, err
	}
	if out.NodeID == "" {
		return Peer{}, errors.New("whois returned no node")
	}
	return Peer{NodeID: out.NodeID, User: out.User}, nil
}
