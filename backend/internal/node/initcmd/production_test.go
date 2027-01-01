package initcmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/embedded"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/wauthn"
)

// g53Driver is a loopback tailnet driver: one pre-made listener, a fixed identity once joined, and one known caller.
type g53Driver struct {
	dir    string
	ln     net.Listener
	joined bool
	key    string
}

func (d *g53Driver) Start(_ context.Context, cfg embedded.DriverConfig) error {
	d.dir, d.key, d.joined = cfg.StateDir, cfg.AuthKey, true
	return nil
}
func (d *g53Driver) Identity() (string, bool) { return "tn-node-1", d.joined }
func (d *g53Driver) WhoIs(_ context.Context, addr string) (string, []string, error) {
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		return "", nil, errors.New("unknown")
	}
	return "tn-phone-1", nil, nil
}
func (d *g53Driver) ListenTLS(string, string) (net.Listener, error) { return d.ln, nil }
func (d *g53Driver) Close() error                                   { return nil }

// g53Auth is a synthetic platform authenticator (EdDSA, "none" attestation).
type g53Auth struct {
	priv   ed25519.PrivateKey
	id     []byte
	origin string
	rpID   string
	count  uint32
}

func (a *g53Auth) clientData(typ string, chal []byte) []byte {
	return []byte(fmt.Sprintf("{\"type\":%q,\"challenge\":%q,\"origin\":%q,\"crossOrigin\":false}",
		typ, base64.RawURLEncoding.EncodeToString(chal), a.origin))
}

func g53Head(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}

func (a *g53Auth) create(chal []byte) (cd, att []byte) {
	cd = a.clientData("webauthn.create", chal)
	rp := sha256.Sum256([]byte(a.rpID))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, wauthn.FlagUserPresent|wauthn.FlagUserVerified|wauthn.FlagHasAttested, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...)
	ad = append(ad, byte(len(a.id)>>8), byte(len(a.id)))
	ad = append(ad, a.id...)
	ad = append(ad, wauthn.MarshalKey(wauthn.Key{Alg: wauthn.AlgEdDSA, Pub: a.priv.Public().(ed25519.PublicKey)})...)
	att = g53Head(5, 3)
	att = append(att, append(g53Head(3, 3), "fmt"...)...)
	att = append(att, append(g53Head(3, 4), "none"...)...)
	att = append(att, append(g53Head(3, 7), "attStmt"...)...)
	att = append(att, g53Head(5, 0)...)
	att = append(att, append(g53Head(3, 8), "authData"...)...)
	att = append(att, append(g53Head(2, len(ad)), ad...)...)
	return cd, att
}

func (a *g53Auth) get(chal []byte) (cd, ad, sig []byte) {
	a.count++
	cd = a.clientData("webauthn.get", chal)
	rp := sha256.Sum256([]byte(a.rpID))
	ad = append(append([]byte{}, rp[:]...), wauthn.FlagUserPresent|wauthn.FlagUserVerified, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(ad[33:], a.count)
	h := sha256.Sum256(cd)
	return cd, ad, ed25519.Sign(a.priv, append(append([]byte{}, ad...), h[:]...))
}

type g53Display struct{ words []string }

func (d *g53Display) Show(w []string) error              { d.words = w; return nil }
func (d *g53Display) ReadBack(w []string, p []int) error { return nil }

// browser plays the setup page's script against the ceremony: it answers register and sign steps until done.
func g53Browser(t *testing.T, base, host, origin string, a *g53Auth, signs int) []string {
	t.Helper()
	post := func(path string, body any) map[string]any {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(raw))
		req.Host = host
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return map[string]any{"step": "unreachable"} // the page is not up yet
		}
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s answered %d %v", path, res.StatusCode, out)
		}
		return out
	}
	var what []string
	registered, signed := false, 0
	for i := 0; i < 4000 && (!registered || signed < signs); i++ {
		st := post("/init/step", map[string]any{})
		if st == nil {
			return what
		}
		switch st["step"] {
		case "register":
			if st["rp_id"] != a.rpID {
				t.Errorf("rp id %v", st["rp_id"])
			}
			chal, _ := base64.RawURLEncoding.DecodeString(st["challenge"].(string))
			cd, att := a.create(chal)
			post("/init/register", map[string]string{"client_data_json": b64(cd), "attestation_object": b64(att)})
			registered = true
		case "sign":
			hash := st["hash"].(string)
			chal, _ := base64.RawURLEncoding.DecodeString(st["challenge"].(string))
			if !bytes.Equal(chal, wauthn.Challenge(wauthn.EntrySign, []byte(hash))) {
				t.Errorf("the sign step's challenge is not over its hash")
			}
			cd, ad, sig := a.get(chal)
			post("/init/sign", map[string]string{"cred_id": b64(a.id), "client_data_json": b64(cd),
				"authenticator_data": b64(ad), "signature": b64(sig), "user_handle": ""})
			what = append(what, st["what"].(string))
			signed++
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	return what
}

// G2-53: a production init over a (loopback) tailnet driver registers the owner passkey on the setup page, commits a
// genesis that verifies with the real passkey verifier, and enrolls the first device bound to its tailnet id, so
// whois for that device resolves through the fold (G2-54).
func TestG2Init53_ProductionInitCommitsGenesisAndFirstDevice(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	host := fmt.Sprintf("localhost:%d", port)
	origin := "http://" + host
	drv := &g53Driver{ln: ln}
	a := &g53Auth{priv: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, 32)), id: bytes.Repeat([]byte{0x35}, 16), origin: origin, rpID: "localhost"}

	var out, errOut bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- Run([]string{"-state", dir, "-signing-host", host}, Env{
			Stdin: strings.NewReader("stored\n"), Stdout: &out, Stderr: &errOut,
			Display:       &g53Display{},
			PromptAuthKey: func() (string, error) { return "synthetic-key", nil },
			Build: func(o Options, in io.Reader) Adapters {
				o.Scheme = "http"
				return Production(o, drv, in)
			},
		})
	}()
	what := g53Browser(t, "http://"+ln.Addr().String(), host, origin, a, 2)
	rc := <-done
	if rc != 0 {
		t.Fatalf("init rc %d: %s / %s", rc, out.String(), errOut.String())
	}
	if len(what) != 2 || what[0] != "household genesis" || what[1] != "first device" {
		t.Fatalf("signed %v", what)
	}
	if drv.key != "synthetic-key" {
		t.Fatalf("the auth key did not reach the driver")
	}
	if !strings.Contains(out.String(), origin+"/init") || !strings.Contains(out.String(), "first device enrolled") {
		t.Fatalf("output %q", out.String())
	}
	if strings.Contains(out.String()+errOut.String(), "synthetic-key") {
		t.Fatal("the auth key was printed")
	}

	log, err := authlog.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	all, err := log.All()
	if err != nil || len(all) != 2 {
		t.Fatalf("log: %v %d entries", err, len(all))
	}
	pv, err := api.NewPasskeyVerifier(wauthn.Config{RPID: "localhost", Origins: []string{origin}})
	if err != nil {
		t.Fatal(err)
	}
	f := fold.NewFolder(api.NewSignatureVerifier(pv))
	for _, e := range all {
		if _, err := f.Add(e); err != nil {
			t.Fatalf("fold %s: %v", e.Kind, err)
		}
	}
	if n := len(f.State().Rejected); n != 0 {
		t.Fatalf("fold rejected %v", f.State().Rejected)
	}
	d, ok := f.State().DeviceByTailnet("tn-phone-1")
	if !ok || d.Principal != OwnerID {
		t.Fatalf("the first device is not bound: %+v %v", d, ok)
	}
}

// G2-53: the setup page refuses another origin, another host and another device, and serves no inline script.
func TestG2Init53_CeremonyRefusals(t *testing.T) {
	c := &Ceremony{Config: wauthn.Config{RPID: "localhost", Origins: []string{"http://localhost:1"}},
		Whois: func(addr string) (string, error) { return "tn-a", nil }}
	h := hostOnly("localhost:1", c)
	do := func(method, path, host, origin, body string) *http.Response {
		req, _ := http.NewRequest(method, "http://x"+path, strings.NewReader(body))
		req.Host = host
		req.RemoteAddr = "127.0.0.1:9"
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		w := &g53Rec{h: http.Header{}}
		h.ServeHTTP(w, req)
		return &http.Response{StatusCode: w.code, Header: w.h, Body: io.NopCloser(&w.b)}
	}
	if r := do("POST", "/init/step", "evil:1", "http://localhost:1", "{}"); r.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("wrong host answered %d", r.StatusCode)
	}
	if r := do("POST", "/init/step", "localhost:1", "http://evil", "{}"); r.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong origin answered %d", r.StatusCode)
	}
	if r := do("POST", "/init/register", "localhost:1", "http://localhost:1", "{}"); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("an empty registration answered %d", r.StatusCode)
	}
	r := do("GET", "/init", "localhost:1", "", "")
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != 200 || strings.Contains(string(b), "<script>") || !strings.Contains(r.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("page %d %q", r.StatusCode, r.Header.Get("Content-Security-Policy"))
	}
	c.Close()
	if _, _, err := c.Register(context.Background()); !errors.Is(err, ErrCeremonyClosed) {
		t.Fatalf("register after close: %v", err)
	}
}

type g53Rec struct {
	h    http.Header
	code int
	b    bytes.Buffer
}

func (w *g53Rec) Header() http.Header { return w.h }
func (w *g53Rec) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = 200
	}
	return w.b.Write(p)
}
func (w *g53Rec) WriteHeader(c int) { w.code = c }
