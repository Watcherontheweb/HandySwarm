package community

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

// TorPoster is the egress poster a contribution batch is handed to. The node
// does not build it: the caller supplies the Tor egress client (skein-egress).
// The poster takes no headers, so nothing it sends can identify the node.
type TorPoster interface {
	Post(ctx context.Context, url string, body []byte) error
}

// Sender posts contribution batches through the Tor egress poster the caller
// supplied. A zero Sender holds no poster and refuses every send; there is no
// direct-connection fallback anywhere in this package.
type Sender struct {
	// Tor is the egress poster. It is never replaced by a direct dial.
	Tor TorPoster
}

var (
	// ErrNoTor is returned when no egress poster was supplied.
	ErrNoTor = errors.New("community: no tor egress poster is configured")
	// ErrBadEndpoint is returned for an endpoint that is not https and not an
	// onion address.
	ErrBadEndpoint = errors.New("community: endpoint must be https or an onion address")
)

const onionSuffix = ".onion"

// Send posts the batch JSON to endpoint through the Tor poster. It makes exactly
// one attempt: retries, back-off and giving up belong to the caller, never to a
// timer in here.
func (s Sender) Send(ctx context.Context, batch Batch, endpoint string) error {
	return sendBatch(ctx, s.Tor, batch, endpoint)
}

// Send is the package-level form of Sender.Send for callers that hold a poster
// directly instead of a Sender value.
func Send(ctx context.Context, batch Batch, endpoint string, tor TorPoster) error {
	return sendBatch(ctx, tor, batch, endpoint)
}

func sendBatch(ctx context.Context, tor TorPoster, batch Batch, endpoint string) error {
	if tor == nil {
		return ErrNoTor
	}
	if err := checkEndpoint(endpoint); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	return tor.Post(ctx, endpoint, body)
}

// checkEndpoint allows https to any host and plain http only to an onion
// service, because an onion address is already end-to-end addressed and the
// rest of the world must be reached over TLS.
func checkEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return ErrBadEndpoint
	}
	if u.User != nil {
		return ErrBadEndpoint
	}
	host := u.Hostname()
	if host == "" {
		return ErrBadEndpoint
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if !isOnionHost(host) {
			return ErrBadEndpoint
		}
		return nil
	default:
		return ErrBadEndpoint
	}
}

func isOnionHost(host string) bool {
	h := strings.ToLower(host)
	if !strings.HasSuffix(h, onionSuffix) {
		return false
	}
	label := strings.TrimSuffix(h, onionSuffix)
	if label == "" || strings.Contains(label, ".") {
		return false
	}
	if len(label) != 16 && len(label) != 56 {
		return false
	}
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= '2' && r <= '7') {
			continue
		}
		return false
	}
	return true
}
