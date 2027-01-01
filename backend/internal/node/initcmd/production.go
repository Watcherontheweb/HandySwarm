package initcmd

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/embedded"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/wauthn"
)

// OwnerID is the owner principal id a production init names in the genesis.
const OwnerID = "owner"

// Options are what a production init takes from its flags.
type Options struct {
	StateDir    string
	SigningHost string // the signing hostname, with a port only on a loopback development node
	Hostname    string // generic tailnet name to join as (optional)
	Scheme      string // "https" on a tailnet; "http" only for a loopback development node
	Out         io.Writer
}

// Production returns the adapters of a real init over driver: the driver joins the tailnet (Embedded), the owner
// passkey is registered on the signing hostname's setup page (Passkey), the genesis is built, signed by that passkey and
// the sheet key, verified and appended to the authority log (Genesis), and the first device (the one the passkey was
// registered from) is enrolled with its tailnet id (FirstDevice). Confirm is the terminal question.
func Production(o Options, driver embedded.Driver, in io.Reader) Adapters {
	if o.Scheme == "" {
		o.Scheme = "https"
	}
	host := o.SigningHost
	rpID := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		rpID = h
	}
	origin := o.Scheme + "://" + host
	cfg := wauthn.Config{RPID: rpID, Origins: []string{origin}}
	p := &prod{o: o, driver: driver, cer: &Ceremony{Config: cfg}, origin: origin}
	verifier, verr := api.NewPasskeyVerifier(cfg)
	p.cer.Whois = p.whois
	p.gen = &LogGenesis{StateDir: o.StateDir, OwnerID: OwnerID, Clock: func() int64 { return time.Now().UnixMilli() },
		CredentialID: func([]byte) string { return p.cer.CredentialID() },
		Assert: func(hash string) (entry.Signature, error) {
			if o.Out != nil {
				fmt.Fprintln(o.Out, "Press Continue on the setup page and sign the household with the passkey.")
			}
			return p.cer.Sign(context.Background(), "household genesis", hash)
		},
	}
	if verr == nil {
		p.gen.Verifier = verifier
	}
	return Adapters{Embedded: p, Passkey: p, Genesis: &prodGenesis{p: p}, Confirm: &TerminalConfirm{In: in, Out: o.Out}}
}

type prod struct {
	o      Options
	driver embedded.Driver
	cer    *Ceremony
	origin string
	gen    *LogGenesis
	alg    int

	mu      sync.Mutex
	srv     *http.Server
	started bool
}

func (p *prod) whois(remoteAddr string) (string, error) {
	id, _, err := p.driver.WhoIs(context.Background(), remoteAddr)
	return id, err
}

// Identity reports the tailnet identity the driver keeps in the state directory.
func (p *prod) Identity() ([]byte, bool) {
	id, ok := p.driver.Identity()
	if !ok {
		return nil, false
	}
	return []byte(id), true
}

// Up joins the tailnet (asking for an auth key only when the node has never joined) and returns its identity.
func (p *prod) Up(promptAuthKey func() (string, error)) ([]byte, error) {
	cfg := embedded.DriverConfig{StateDir: filepath.Join(p.o.StateDir, "tailnet"), Hostname: p.o.Hostname}
	if _, ok := p.driver.Identity(); !ok {
		key, err := promptAuthKey()
		if err != nil {
			return nil, err
		}
		cfg.AuthKey = key
	}
	if err := p.driver.Start(context.Background(), cfg); err != nil {
		return nil, err
	}
	id, ok := p.driver.Identity()
	if !ok {
		return nil, errors.New("skein-node init: the tailnet node reports no identity")
	}
	return []byte(id), nil
}

// serveLocked starts the setup page on the signing hostname once.
func (p *prod) serve() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started {
		return nil
	}
	addr := ":443"
	if _, port, err := net.SplitHostPort(p.o.SigningHost); err == nil {
		addr = ":" + port
	}
	ln, err := p.driver.ListenTLS("tcp", addr)
	if err != nil {
		return fmt.Errorf("skein-node init: could not serve the setup page: %w", err)
	}
	p.srv = &http.Server{Handler: hostOnly(p.o.SigningHost, p.cer), ReadHeaderTimeout: 10 * time.Second}
	srv := p.srv
	p.started = true
	return startServer(srv, ln)
}

// Register opens the setup page and waits for the owner passkey.
func (p *prod) Register() ([]byte, error) {
	if err := p.serve(); err != nil {
		return nil, err
	}
	if p.o.Out != nil {
		fmt.Fprintf(p.o.Out, "Open %s/init in a browser on the device you will use, and create the owner passkey there.\n", p.origin)
	}
	pub, alg, err := p.cer.Register(context.Background())
	if err != nil {
		return nil, err
	}
	p.alg = alg
	p.gen.CredAlg = alg
	p.cer.Waiting("Passkey created. Write down the recovery sheet the terminal shows, then press Continue to sign the household.")
	return pub, nil
}

// Close stops the setup page.
func (p *prod) Close() {
	p.cer.Close()
	p.mu.Lock()
	srv := p.srv
	p.srv = nil
	p.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

// hostOnly refuses any Host but the signing hostname.
func hostOnly(host string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Host, host) {
			http.Error(w, "wrong host", http.StatusMisdirectedRequest)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// prodGenesis is LogGenesis plus the first device's enrolment after the commit.
type prodGenesis struct{ p *prod }

func (g *prodGenesis) Build(credPub []byte, seed *sheet.Seed, household string) ([]byte, error) {
	return g.p.gen.Build(credPub, seed, household)
}
func (g *prodGenesis) SignPasskey(hash []byte) error { return g.p.gen.SignPasskey(hash) }
func (g *prodGenesis) SignSheet(hash []byte) error   { return g.p.gen.SignSheet(hash) }
func (g *prodGenesis) Commit() error                 { return g.p.gen.Commit() }

// Committed lets Run resolve an uncertain commit.
func (g *prodGenesis) Committed(hash string) (bool, error) { return g.p.gen.Committed(hash) }

// FirstDevice enrolls the device the owner passkey was registered from, bound to its tailnet id (G2-54), with a
// device.register signed by the owner passkey on the setup page, and then closes the page. A household whose genesis
// is committed but whose first device is missing is still usable: the device can be enrolled later.
func (g *prodGenesis) FirstDevice() error {
	defer g.p.Close()
	tailnetID := g.p.cer.Caller()
	if tailnetID == "" {
		return errors.New("skein-node init: the setup page's device is unknown, so it was not enrolled")
	}
	log, err := authlog.Open(g.p.o.StateDir)
	if err != nil {
		return err
	}
	defer log.Close()
	all, err := log.All()
	if err != nil || len(all) == 0 {
		return errors.New("skein-node init: no genesis in the authority log")
	}
	var head struct {
		Household string `json:"household"`
	}
	if err := json.Unmarshal(all[0].Body, &head); err != nil {
		return err
	}
	gh, err := entry.Hash(all[0])
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(tailnetID))
	body, err := json.Marshal(fold.DeviceRegisterBody{Node: "dev-" + hex.EncodeToString(sum[:8]), Tag: "personal",
		Principal: OwnerID, TailnetID: tailnetID})
	if err != nil {
		return err
	}
	e := entry.Entry{V: 1, Kind: fold.KindDeviceRegister, Household: head.Household,
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: g.p.cer.CredentialID()}, SignerSeq: 2,
		Parents: []string{gh}, Body: body}
	h, err := entry.Hash(e)
	if err != nil {
		return err
	}
	g.p.cer.Waiting("")
	sig, err := g.p.cer.Sign(context.Background(), "first device", h)
	if err != nil {
		return err
	}
	e.Signatures = append(e.Signatures, sig)
	if _, err := log.Append(e); err != nil {
		return err
	}
	return nil
}

// TerminalConfirm asks on the terminal whether the sheet is stored: the person types "stored".
type TerminalConfirm struct {
	In  io.Reader
	Out io.Writer
}

// SheetStored shows the confirmation text and reads the answer.
func (c *TerminalConfirm) SheetStored(text string) bool {
	if c.In == nil || c.Out == nil {
		return false
	}
	fmt.Fprintln(c.Out, text)
	fmt.Fprint(c.Out, "Type stored when the sheet is stored: ")
	// G2-59: Run wraps stdin in one *bufio.Reader shared by every prompt; bufio.NewReader of it returns it unchanged.
	line, err := bufio.NewReader(c.In).ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	return strings.TrimSpace(line) == "stored"
}
