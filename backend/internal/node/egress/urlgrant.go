package egress

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// Fixed refusal errors for URL grants. They carry no URL text (CONTRACT 6).
var (
	ErrGrantMissing       = errors.New("egress: no grant for this URL")
	ErrGrantUsed          = errors.New("egress: this URL grant was already used")
	ErrMethodNotAllowed   = errors.New("egress: only GET is allowed")
	ErrSchemeNotAllowed   = errors.New("egress: scheme must be https")
	ErrUserinfoNotAllowed = errors.New("egress: userinfo is not allowed")
	ErrBadURL             = errors.New("egress: URL is not valid")
	ErrHostMismatch       = errors.New("egress: URL does not match the grant")
	ErrRedirect           = errors.New("egress: redirects are not followed")
)

// ExactURL is a read grant for one exact URL. Used records that the single
// allowed fetch has been spent.
type ExactURL struct {
	URL  string
	Used bool
}

// canonicalURL parses raw, enforces the grant rules (https only, no userinfo,
// valid host) and returns a canonical form with the host lowercased after IDNA
// lowercasing. The path and query are kept as-is.
func canonicalURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", ErrBadURL
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", ErrSchemeNotAllowed
	}
	if u.User != nil {
		return "", ErrUserinfoNotAllowed
	}
	if u.Hostname() == "" {
		return "", ErrBadURL
	}
	u.Scheme = "https"
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}

// Plan checks whether a fetch of rawURL with method is allowed by grant g.
// It enforces: grant present, not already used, GET only, https only, no
// userinfo, and the URL matches the grant after IDNA lowercasing of the host.
func Plan(g *ExactURL, method, rawURL string) error {
	if g == nil {
		return ErrGrantMissing
	}
	if g.Used {
		return ErrGrantUsed
	}
	if method != http.MethodGet {
		return ErrMethodNotAllowed
	}
	want, err := canonicalURL(g.URL)
	if err != nil {
		return err
	}
	got, err := canonicalURL(rawURL)
	if err != nil {
		return err
	}
	if want != got {
		return ErrHostMismatch
	}
	return nil
}

// Doer is the minimal interface Fetch needs, so tests can inject a fake.
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Fetch performs the single allowed GET for grant g against rawURL using do.
// It runs the plan checks first, spends the grant (one fetch per URL), refuses
// any 3xx response (redirects are not followed), and returns the response on
// success.
func Fetch(g *ExactURL, method, rawURL string, do Doer) (*http.Response, error) {
	if err := Plan(g, method, rawURL); err != nil {
		return nil, err
	}
	// Spend the grant: one fetch per URL, even if the fetch then fails.
	g.Used = true

	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		return nil, ErrBadURL
	}
	resp, err := do.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Body.Close()
		return nil, ErrRedirect
	}
	return resp, nil
}
