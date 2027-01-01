package server

import (
	"crypto/ed25519"
	"net/http"
	"testing"
)

// G2-39aR: the passkey routes act for the enrolled device the mirror resolved (G2-54c), never for the raw tailnet id
// the whois returned, and a caller no device is bound to reaches none of them, whatever path it dresses the request in.

// pkRawWhois answers one tailnet id for every address.
type pkRawWhois struct{ raw string }

func (w pkRawWhois) Whois(string) (Peer, error) { return Peer{NodeID: w.raw}, nil }

func TestG239aR_StartOpensTheSignInForTheDeviceNodeNotTheRawTailnetId(t *testing.T) {
	p := newPKEnv(t, true, nil)
	p.start(pkKey(1), nil)
	p.fake.mu.Lock()
	defer p.fake.mu.Unlock()
	if len(p.fake.opens) != 1 {
		t.Fatalf("opens = %d", len(p.fake.opens))
	}
	if got := p.fake.opens[0].clientNode; got != pkNode {
		t.Fatalf("the sign-in was opened for client node %q, want the enrolled device %q (raw tailnet id is %q)", got, pkNode, "tn-"+pkNode)
	}
}

func TestG239aR_AnUnenrolledCallerCannotOpenASignIn(t *testing.T) {
	p := newPKEnv(t, true, func(o *Options) { o.Whois = pkRawWhois{raw: "tn-not-enrolled"} })
	r := p.req("POST", "/api/auth/passkey/start", map[string]string{"session_pub": b64u(pkKey(1).Public().(ed25519.PublicKey)), "tier": "personal"}, pkReq{})
	if r.status != http.StatusForbidden {
		t.Fatalf("status %d: %s", r.status, r.body)
	}
	if n := p.openCount(); n != 0 {
		t.Fatalf("the node was asked to open %d sign-ins for an unenrolled caller", n)
	}
}

// The enrolment exemption is for /recover/ and /static/ only: dressing a passkey route in one of those prefixes must
// not carry an unenrolled caller to it.
func TestG239aR_ExemptPrefixesDoNotLeadToPasskeyRoutes(t *testing.T) {
	p := newPKEnv(t, true, func(o *Options) { o.Whois = pkRawWhois{raw: "tn-not-enrolled"} })
	body := map[string]string{"session_pub": b64u(pkKey(1).Public().(ed25519.PublicKey)), "tier": "personal"}
	for _, path := range []string{
		"/static/../api/auth/passkey/start", "/recover/../api/auth/passkey/start",
		"/static/%2e%2e/api/auth/passkey/start", "/static/..%2fapi/auth/passkey/start", "/static//..//api/auth/passkey/start",
	} {
		r := p.req("POST", path, body, pkReq{})
		if r.status == http.StatusOK {
			t.Errorf("%s: status 200: %s", path, r.body)
		}
	}
	if n := p.openCount(); n != 0 {
		t.Fatalf("the node was asked to open %d sign-ins for an unenrolled caller", n)
	}
}

func (p *pkEnv) openCount() int {
	p.fake.mu.Lock()
	defer p.fake.mu.Unlock()
	return len(p.fake.opens)
}
