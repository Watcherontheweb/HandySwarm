package workers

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
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

// Skeind is the adapter for skeind's worker queue. Wire contract (all JSON; NDJSON = one JSON object per line):
//
//	POST {base}/v1/jobs              body JobRequest           → 200, Content-Type application/x-ndjson, stream of Event
//	POST {base}/v1/jobs/{id}/cancel                            → 200/202 (the job's stream then ends with "canceled")
//	GET  {base}/v1/health                                      → {"ok":bool,"workers":n,"queue":n,"detail":"..."}
//
// Every request carries "Authorization: Bearer <SKEIND_TOKEN>" when a token is configured. The base must be a
// loopback http:// URL or a unix:// socket path: skeind is never reached over the network from here.
type Skeind struct {
	base   string // http://host:port or http://skeind (unix)
	token  string
	client *http.Client // no overall timeout: job streams are long-lived
	opt    SkeindOptions
}

// SkeindOptions tunes timeouts (zero values get the defaults).
type SkeindOptions struct {
	DialTimeout   time.Duration // default 5s
	HeaderTimeout time.Duration // response headers after POST /v1/jobs; default 15s
	IdleTimeout   time.Duration // max silence between stream events; default 2m
	MaxDuration   time.Duration // max job length; default 2h
	HealthTimeout time.Duration // default 3s
}

// ParseSkeindURL validates -skeind-url. Allowed: http://127.0.0.0/8|[::1]|localhost:port[/prefix] and
// unix:///absolute/path.sock. Everything else (https to a remote, LAN addresses, user:pass@, queries) is refused.
func ParseSkeindURL(raw string) (base string, socket string, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("bad -skeind-url: %w", err)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", errors.New("-skeind-url must not carry credentials, a query or a fragment (use SKEIND_TOKEN)")
	}
	switch u.Scheme {
	case "unix":
		if u.Host != "" || !filepath.IsAbs(u.Path) || filepath.Clean(u.Path) == "/" || strings.HasSuffix(u.Path, "/") {
			return "", "", errors.New("-skeind-url unix sockets need an absolute path: unix:///path/to/skeind.sock")
		}
		return "http://skeind", filepath.Clean(u.Path), nil
	case "http":
		host, port, err := net.SplitHostPort(u.Host)
		if err != nil || port == "" {
			return "", "", errors.New("-skeind-url needs an explicit port, e.g. http://127.0.0.1:8090")
		}
		if host != "localhost" {
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				return "", "", fmt.Errorf("refusing -skeind-url host %q: skeind must be on loopback or a unix socket", host)
			}
		}
		return "http://" + u.Host + strings.TrimRight(u.Path, "/"), "", nil
	default:
		return "", "", fmt.Errorf("refusing -skeind-url scheme %q: use http://127.0.0.1:port or unix:///path", u.Scheme)
	}
}

// NewSkeind builds the adapter. token may be empty (skeind then decides whether to accept).
func NewSkeind(rawURL, token string, opt SkeindOptions) (*Skeind, error) {
	base, socket, err := ParseSkeindURL(rawURL)
	if err != nil {
		return nil, err
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&opt.DialTimeout, 5*time.Second)
	def(&opt.HeaderTimeout, 15*time.Second)
	def(&opt.IdleTimeout, 2*time.Minute)
	def(&opt.MaxDuration, 2*time.Hour)
	def(&opt.HealthTimeout, 3*time.Second)
	d := &net.Dialer{Timeout: opt.DialTimeout}
	tr := &http.Transport{ResponseHeaderTimeout: opt.HeaderTimeout, MaxIdleConns: 4, IdleConnTimeout: time.Minute, DisableCompression: true}
	if socket != "" {
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "unix", socket) }
	} else {
		tr.DialContext = d.DialContext
		tr.Proxy = nil // never via HTTP_PROXY
	}
	return &Skeind{base: base, token: token, opt: opt, client: &http.Client{Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (k *Skeind) Name() string { return "skeind" }

func (k *Skeind) req(ctx context.Context, method, path string, body any) (*http.Request, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, k.base+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if k.token != "" {
		r.Header.Set("Authorization", "Bearer "+k.token)
	}
	r.Header.Set("User-Agent", "skein-shim")
	return r, nil
}

// statusErr turns a non-2xx response into an error with skeind's message (never the token).
func statusErr(res *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	var e struct{ Error string }
	msg := strings.TrimSpace(string(b))
	if json.Unmarshal(b, &e) == nil && e.Error != "" {
		msg = e.Error
	}
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return fmt.Errorf("skeind refused the request (%d): check SKEIND_TOKEN", res.StatusCode)
	}
	return fmt.Errorf("skeind returned %d: %s", res.StatusCode, Shorten(msg, 200))
}

func (k *Skeind) Dispatch(ctx context.Context, jr JobRequest) (<-chan Event, error) {
	sctx, cancel := context.WithTimeout(ctx, k.opt.MaxDuration)
	r, err := k.req(sctx, http.MethodPost, "/v1/jobs", jr)
	if err != nil {
		cancel()
		return nil, err
	}
	r.Header.Set("Accept", "application/x-ndjson")
	res, err := k.client.Do(r)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("skeind unreachable: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		defer res.Body.Close()
		cancel()
		return nil, statusErr(res)
	}
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-ndjson") {
		res.Body.Close()
		cancel()
		return nil, fmt.Errorf("skeind answered %q, want application/x-ndjson", ct)
	}
	out := make(chan Event, 8)
	go func() {
		defer close(out)
		defer cancel()
		defer res.Body.Close()
		lines := make(chan []byte)
		errc := make(chan error, 1)
		go func() { // reader: one decoded line at a time, 1 MiB max per line
			sc := bufio.NewScanner(res.Body)
			sc.Buffer(make([]byte, 64<<10), 1<<20)
			for sc.Scan() {
				b := append([]byte(nil), sc.Bytes()...)
				select {
				case lines <- b:
				case <-sctx.Done():
					return
				}
			}
			errc <- sc.Err()
		}()
		emit := func(e Event) {
			select {
			case out <- e:
			case <-ctx.Done():
			}
		}
		idle := time.NewTimer(k.opt.IdleTimeout)
		defer idle.Stop()
		for {
			select {
			case b := <-lines:
				if !idle.Stop() {
					select {
					case <-idle.C:
					default:
					}
				}
				idle.Reset(k.opt.IdleTimeout)
				if len(bytes.TrimSpace(b)) == 0 {
					continue // keep-alive
				}
				var e Event
				if err := json.Unmarshal(b, &e); err != nil || e.Type == "" {
					emit(Event{Type: EvFailed, Error: "skeind sent a malformed event"})
					return
				}
				emit(e)
				if e.Terminal() {
					return
				}
			case err := <-errc:
				if ctx.Err() != nil {
					return
				}
				msg := "skeind closed the stream before the job finished"
				if err != nil {
					msg = "skeind stream error: " + err.Error()
				}
				if sctx.Err() == context.DeadlineExceeded {
					msg = "job exceeded the maximum duration"
				}
				emit(Event{Type: EvFailed, Error: msg})
				return
			case <-idle.C:
				emit(Event{Type: EvFailed, Error: fmt.Sprintf("skeind sent nothing for %s: worker timed out", k.opt.IdleTimeout)})
				return
			case <-sctx.Done():
				if ctx.Err() == nil {
					emit(Event{Type: EvFailed, Error: "job exceeded the maximum duration"})
				}
				return
			}
		}
	}()
	return out, nil
}

func (k *Skeind) Cancel(ctx context.Context, jobID string) error {
	ctx, cancel := context.WithTimeout(ctx, k.opt.HeaderTimeout)
	defer cancel()
	r, err := k.req(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(jobID)+"/cancel", map[string]string{})
	if err != nil {
		return err
	}
	res, err := k.client.Do(r)
	if err != nil {
		return fmt.Errorf("skeind unreachable: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusAccepted {
		return statusErr(res)
	}
	return nil
}

func (k *Skeind) Health(ctx context.Context) Health {
	h := Health{Adapter: "skeind"}
	ctx, cancel := context.WithTimeout(ctx, k.opt.HealthTimeout)
	defer cancel()
	r, err := k.req(ctx, http.MethodGet, "/v1/health", nil)
	if err != nil {
		h.Detail = err.Error()
		return h
	}
	res, err := k.client.Do(r)
	if err != nil {
		h.Detail = "skeind unreachable"
		return h
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		h.Detail = statusErr(res).Error()
		return h
	}
	var body struct {
		OK      bool   `json:"ok"`
		Workers int    `json:"workers"`
		Queue   int    `json:"queue"`
		Detail  string `json:"detail"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&body); err != nil {
		h.Detail = "skeind sent malformed health"
		return h
	}
	h.OK, h.Workers, h.Queue, h.Detail = body.OK, body.Workers, body.Queue, Shorten(body.Detail, 200)
	return h
}
