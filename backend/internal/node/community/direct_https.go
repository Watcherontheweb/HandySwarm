package community

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// DefaultDirectTimeout bounds one community HTTPS submission attempt.
const DefaultDirectTimeout = 15 * time.Second

// ErrDirectStatus is returned when the collector answers with a non-2xx status.
var ErrDirectStatus = errors.New("community: collector refused the submission")

// StripIdentifyingHeaders removes identifying headers from an outbound HTTP
// request so direct HTTPS requests carry no user-agent, cookies, forwarded IP
// headers, referrer, locale, or node identifiers.
func StripIdentifyingHeaders(req *http.Request) {
	if req == nil {
		return
	}
	// Setting User-Agent to an empty slice entry suppresses net/http's default
	// "Go-http-client/1.1" header completely.
	req.Header["User-Agent"] = []string{""}
	for _, h := range []string{
		"Cookie",
		"X-Forwarded-For",
		"X-Real-IP",
		"Forwarded",
		"Via",
		"Referer",
		"Origin",
		"Accept-Language",
		"Authorization",
		"X-Skein-Session",
		"X-Skein-Node-Id",
	} {
		req.Header.Del(h)
	}
}

// StrippedHTTPSPoster sends contribution batches directly over HTTPS with
// identifying headers stripped, paired with a strict zero-IP-logging collector
// policy. It never attaches cookies and refuses non-HTTPS redirects.
type StrippedHTTPSPoster struct {
	Client *http.Client
}

// NewStrippedHTTPSPoster builds a direct HTTPS poster with identifying headers
// stripped and no cookie jar.
func NewStrippedHTTPSPoster(client *http.Client) *StrippedHTTPSPoster {
	if client == nil {
		client = &http.Client{
			Timeout: DefaultDirectTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return errors.New("community: too many redirects")
				}
				if req.URL.Scheme != "https" {
					return ErrBadEndpoint
				}
				StripIdentifyingHeaders(req)
				return nil
			},
		}
	}
	return &StrippedHTTPSPoster{Client: client}
}

// Post submits body as application/json to endpoint with identifying headers
// stripped. It makes one attempt and never retries on a timer.
func (p *StrippedHTTPSPoster) Post(ctx context.Context, endpoint string, body []byte) error {
	if err := checkEndpoint(endpoint); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return ErrBadEndpoint
	}
	req.Header.Set("Content-Type", "application/json")
	StripIdentifyingHeaders(req)
	c := p.Client
	if c == nil {
		c = NewStrippedHTTPSPoster(nil).Client
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%w: status %d", ErrDirectStatus, resp.StatusCode)
	}
	return nil
}

// SendDirect posts batch to endpoint over direct HTTPS with identifying headers
// stripped. If poster is nil, a default StrippedHTTPSPoster is used.
func SendDirect(ctx context.Context, batch Batch, endpoint string, poster TorPoster) error {
	if poster == nil {
		poster = NewStrippedHTTPSPoster(nil)
	}
	return sendBatch(ctx, poster, batch, endpoint)
}
