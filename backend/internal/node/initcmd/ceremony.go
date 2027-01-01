package initcmd

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"skeinworks/shim/internal/brand"
	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/wauthn"
)

//go:embed assets/init.js
var initJS []byte

const initHTML = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>__PRODUCT_NAME__ setup</title></head>
<body>
<main id="app"><h1>__PRODUCT_NAME__ setup</h1><p id="status"></p><p id="what"></p><button id="go" type="button" hidden>Continue</button></main>
<script src="/init/init.js"></script>
</body>
</html>
`

// ceremonyBodyMax bounds every ceremony POST body.
const ceremonyBodyMax = 64 << 10

// ErrCeremonyClosed ends a wait when init stops before the browser answered.
var ErrCeremonyClosed = errors.New("skein-node init: the setup page was closed")

// Ceremony is the one-shot setup page "skein-node init" serves on the signing hostname: the browser registers the
// owner passkey and then signs exactly the entries the terminal asks for. It holds no timers and no goroutines: Register
// and Sign block on the browser's answer or on the context.
//
// Whois, when set, names the caller's tailnet node from its connection address; the first passkey answer fixes the
// caller, and every later step must come from the same tailnet node.
type Ceremony struct {
	Config wauthn.Config // RP id and the exact origin of the signing hostname
	Whois  func(remoteAddr string) (string, error)
	Rand   io.Reader

	mu      sync.Mutex
	step    map[string]any // what /init/step answers now
	regChal []byte
	sigChal []byte
	sigHash string
	cred    *wauthn.Credential
	caller  string
	sig     *entry.Signature
	wake    chan struct{}
	closed  bool
}

func (c *Ceremony) rnd() io.Reader {
	if c.Rand == nil {
		return rand.Reader
	}
	return c.Rand
}

func (c *Ceremony) wakeLocked() {
	if c.wake != nil {
		close(c.wake)
		c.wake = nil
	}
}

// waitLocked returns a channel closed at the next state change. Called with c.mu held.
func (c *Ceremony) waitLocked() chan struct{} {
	if c.wake == nil {
		c.wake = make(chan struct{})
	}
	return c.wake
}

// Close ends the ceremony: pending waits return ErrCeremonyClosed and the page answers done.
func (c *Ceremony) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.step = map[string]any{"step": "done"}
	c.wakeLocked()
}

// Waiting tells the page the terminal has work to do.
func (c *Ceremony) Waiting(message string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.step = map[string]any{"step": "wait", "message": message}
	}
}

// Caller is the tailnet node id the passkey was registered from ("" without Whois).
func (c *Ceremony) Caller() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.caller
}

// CredentialID is the registered credential's id, base64url without padding.
func (c *Ceremony) CredentialID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cred == nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(c.cred.ID)
}

// Register asks the page for a new owner passkey and returns its COSE public key and algorithm once a verified
// registration arrived.
func (c *Ceremony) Register(ctx context.Context) ([]byte, int, error) {
	var nonce [32]byte
	if _, err := io.ReadFull(c.rnd(), nonce[:]); err != nil {
		return nil, 0, err
	}
	var user [16]byte
	if _, err := io.ReadFull(c.rnd(), user[:]); err != nil {
		return nil, 0, err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, 0, ErrCeremonyClosed
	}
	c.regChal = wauthn.Challenge(wauthn.Register, nonce[:])
	c.cred = nil
	c.step = map[string]any{"step": "register", "rp_id": c.Config.RPID, "rp_name": brand.ProductName,
		"user_id": b64(user[:]), "user_name": "owner", "challenge": b64(c.regChal)}
	for c.cred == nil {
		if c.closed {
			c.mu.Unlock()
			return nil, 0, ErrCeremonyClosed
		}
		w := c.waitLocked()
		c.mu.Unlock()
		select {
		case <-w:
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
		c.mu.Lock()
	}
	cred := *c.cred
	c.mu.Unlock()
	return wauthn.MarshalKey(cred.Key), cred.Key.Alg, nil
}

// Sign asks the page to sign the entry hash (64 lower case hex) with the registered passkey and returns the
// signature in the form the authority log carries (api.PasskeySignature).
func (c *Ceremony) Sign(ctx context.Context, what, hash string) (entry.Signature, error) {
	if !lowerHex(hash, 64) {
		return entry.Signature{}, errors.New("skein-node init: not an entry hash")
	}
	c.mu.Lock()
	if c.cred == nil {
		c.mu.Unlock()
		return entry.Signature{}, errors.New("skein-node init: no passkey registered yet")
	}
	c.sigChal = wauthn.Challenge(wauthn.EntrySign, []byte(hash))
	c.sigHash = hash
	c.sig = nil
	c.step = map[string]any{"step": "sign", "what": what, "hash": hash, "challenge": b64(c.sigChal),
		"cred_id": b64(c.cred.ID)}
	for c.sig == nil {
		if c.closed {
			c.mu.Unlock()
			return entry.Signature{}, ErrCeremonyClosed
		}
		w := c.waitLocked()
		c.mu.Unlock()
		select {
		case <-w:
		case <-ctx.Done():
			return entry.Signature{}, ctx.Err()
		}
		c.mu.Lock()
	}
	s := *c.sig
	c.sigChal, c.sigHash, c.sig = nil, "", nil
	c.step = map[string]any{"step": "wait", "message": "Signed. Follow the terminal."}
	c.mu.Unlock()
	return s, nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// ServeHTTP serves the setup page and its three POST routes. Every answer carries the signing page's headers.
func (c *Ceremony) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/init":
		h.Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, strings.ReplaceAll(initHTML, "__PRODUCT_NAME__", brand.ProductName))
	case r.Method == http.MethodGet && r.URL.Path == "/init/init.js":
		h.Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(initJS)
	case r.Method == http.MethodPost && (r.URL.Path == "/init/step" || r.URL.Path == "/init/register" || r.URL.Path == "/init/sign"):
		if !c.sameOrigin(r) {
			ceremonyErr(w, http.StatusForbidden, "wrong origin")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, ceremonyBodyMax))
		if err != nil {
			ceremonyErr(w, http.StatusBadRequest, "bad request")
			return
		}
		switch r.URL.Path {
		case "/init/step":
			c.mu.Lock()
			st := c.step
			c.mu.Unlock()
			if st == nil {
				st = map[string]any{"step": "wait", "message": "Follow the terminal, then press Continue."}
			}
			ceremonyJSON(w, st)
		case "/init/register":
			c.register(w, r, body)
		default:
			c.sign(w, r, body)
		}
	default:
		http.NotFound(w, r)
	}
}

func (c *Ceremony) sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	for _, want := range c.Config.Origins {
		if o == want {
			return true
		}
	}
	return false
}

// who checks the caller's tailnet node: the first passkey answer fixes it, later ones must match.
func (c *Ceremony) whoLocked(r *http.Request) (string, error) {
	if c.Whois == nil {
		return "", nil
	}
	id, err := c.Whois(r.RemoteAddr)
	if err != nil || id == "" {
		return "", errors.New("unknown caller")
	}
	if c.caller != "" && c.caller != id {
		return "", errors.New("another device")
	}
	return id, nil
}

func (c *Ceremony) register(w http.ResponseWriter, r *http.Request, body []byte) {
	var in struct {
		ClientDataJSON    string `json:"client_data_json"`
		AttestationObject string `json:"attestation_object"`
	}
	cd, ao, ok := decode2(body, &in, func() (string, string) { return in.ClientDataJSON, in.AttestationObject })
	if !ok {
		ceremonyErr(w, http.StatusBadRequest, "bad request")
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.regChal == nil || c.cred != nil || c.closed {
		ceremonyErr(w, http.StatusConflict, "no registration is open")
		return
	}
	who, err := c.whoLocked(r)
	if err != nil {
		ceremonyErr(w, http.StatusForbidden, err.Error())
		return
	}
	cred, err := wauthn.VerifyRegistration(c.Config, wauthn.RegistrationInput{ClientDataJSON: cd, AttestationObject: ao, ExpectedChallenge: c.regChal})
	if err != nil {
		ceremonyErr(w, http.StatusBadRequest, "the passkey was refused")
		return
	}
	c.cred = &cred
	c.caller = who
	c.regChal = nil
	c.step = map[string]any{"step": "wait", "message": "Passkey created. Follow the terminal, then press Continue."}
	c.wakeLocked()
	ceremonyJSON(w, map[string]bool{"ok": true})
}

func (c *Ceremony) sign(w http.ResponseWriter, r *http.Request, body []byte) {
	var in struct {
		CredID            string `json:"cred_id"`
		ClientDataJSON    string `json:"client_data_json"`
		AuthenticatorData string `json:"authenticator_data"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"user_handle"`
	}
	if err := strictJSON(body, &in); err != nil {
		ceremonyErr(w, http.StatusBadRequest, "bad request")
		return
	}
	cd, e1 := unb64(in.ClientDataJSON)
	ad, e2 := unb64(in.AuthenticatorData)
	sg, e3 := unb64(in.Signature)
	id, e4 := unb64(in.CredID)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || len(cd) == 0 || len(ad) == 0 || len(sg) == 0 {
		ceremonyErr(w, http.StatusBadRequest, "bad request")
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sigChal == nil || c.cred == nil || c.closed {
		ceremonyErr(w, http.StatusConflict, "nothing to sign")
		return
	}
	if _, err := c.whoLocked(r); err != nil {
		ceremonyErr(w, http.StatusForbidden, err.Error())
		return
	}
	if string(id) != string(c.cred.ID) {
		ceremonyErr(w, http.StatusBadRequest, "another passkey")
		return
	}
	count, err := wauthn.VerifyAssertion(c.Config, wauthn.AssertionInput{ClientDataJSON: cd, AuthenticatorData: ad, Signature: sg, ExpectedChallenge: c.sigChal}, *c.cred)
	if err != nil {
		ceremonyErr(w, http.StatusBadRequest, "the signature was refused")
		return
	}
	if count != 0 || c.cred.SignCount != 0 {
		if count <= c.cred.SignCount {
			ceremonyErr(w, http.StatusBadRequest, "the passkey's counter went back")
			return
		}
		c.cred.SignCount = count
	}
	s, err := api.PasskeySignature(b64(c.cred.ID), cd, ad, sg)
	if err != nil {
		ceremonyErr(w, http.StatusInternalServerError, "could not record the signature")
		return
	}
	c.sig = &s
	c.wakeLocked()
	ceremonyJSON(w, map[string]bool{"ok": true})
}

func decode2(body []byte, v any, get func() (string, string)) ([]byte, []byte, bool) {
	if err := strictJSON(body, v); err != nil {
		return nil, nil, false
	}
	a, b := get()
	x, e1 := unb64(a)
	y, e2 := unb64(b)
	return x, y, e1 == nil && e2 == nil && len(x) > 0 && len(y) > 0
}

func strictJSON(body []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

func ceremonyJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func ceremonyErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
