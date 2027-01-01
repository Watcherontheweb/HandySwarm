package server

import "net/http"

// G2-39aR3: a client of the node's Unix socket can be given a check that runs before every request it sends. The shim
// uses it to re-check the socket's directory and the socket itself on every connect (the clients open a fresh
// connection per request), and a failed check refuses the request as a transport error, which the GUI treats as the
// node being unavailable (503, session kept).

type guardedTransport struct {
	base  http.RoundTripper
	check func() error
}

func (g guardedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := g.check(); err != nil {
		return nil, err
	}
	return g.base.RoundTrip(r)
}

// SetConnectCheck makes check run before every request of c. A nil check removes it.
func (c *Client) SetConnectCheck(check func() error) {
	tr := c.httpClient.Transport.(*http.Transport)
	tr.DisableKeepAlives = true // every request is its own connect, so every request is checked
	if check == nil {
		return
	}
	c.httpClient.Transport = guardedTransport{base: tr, check: check}
}
