package exittest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/projection"
	"skeinworks/shim/internal/node/readback"
	"skeinworks/shim/internal/node/recovery"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/wauthn"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/signing"
)

const (
	exHost = "signer.example"
	exAddr = "signer.example:5443"
	exPeer = "device-never-seen"
	exTab  = "tab-recover-1"
)

type exWhois struct{}

func (exWhois) Lookup(_ context.Context, addr string) (peer.Peer, error) {
	if addr != exAddr {
		return peer.Peer{}, peer.ErrUnknownPeer
	}
	return peer.Peer{NodeID: exPeer}, nil
}

type acceptPoP struct{}

func (acceptPoP) Verify(_, _, _ []byte) error { return nil }

// recoveredHousehold is a solo household whose owner lost the genesis passkey and recovered with the sheet on a
// device the log has never seen: genesis (sheet generation 1 from seed 0x11), then a sheet.recover signed for real by
// generation 1 that binds a new credential and moves the sheet to generation 2 (seed 0x22).
type recoveredHousehold struct {
	g, rec     entry.Entry
	gen1, gen2 ed25519.PrivateKey
	f          *fold.Folder
}

func recoverHousehold(t *testing.T) recoveredHousehold {
	t.Helper()
	_, k1 := sheetKeys(t, 0x11, 1)
	_, k2 := sheetKeys(t, 0x22, 2)
	g := genesisFor(t, "owner-ex", k1)
	body := fold.SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("ab", 16), PreviousRecoveryHash: hashOf(t, g),
		Credential: fold.RecoveryCredential{ID: "cred-recovered", PubCOSE: []byte{9, 9, 9}, Alg: -7},
		Device:     fold.RecoveryDevice{Node: exPeer},
		NewSheet:   &fold.SheetSpec{Generation: 2, SignPub: k2.SignPub, AgeRecipient: k2.Recipient, Wraps: json.RawMessage("{}")},
	}
	rec := bySheet(t, 1, fold.KindSheetRecover, body, k1.SignPriv, g)
	return recoveredHousehold{g: g, rec: rec, gen1: k1.SignPriv, gen2: k2.SignPriv, f: foldAll(t, g, rec)}
}

// Exit 3.9: single-node sheet recovery restores access with a lost passkey and a healthy node, on a never-seen
// device, and rotates the sheet.
func TestG2Exit_SheetRecoveryWithLostPasskeyRestoresAccessAndRotates(t *testing.T) {
	h := recoverHousehold(t)
	st := h.f.State()
	if _, seen := foldAll(t, h.g).State().Devices[exPeer]; seen {
		t.Fatal("fixture: the recovery device must be unknown before the recovery")
	}
	c := st.Credentials["cred-recovered"]
	if c == nil || c.Status != fold.CredActive || c.Principal != st.Owner {
		t.Fatalf("the recovered credential must be the owner's and active at once: %+v", c)
	}
	if !fold.CanSign(c, fold.KindPrincipalCreate) {
		t.Fatal("the recovered credential cannot sign authority entries")
	}
	if d := st.Devices[exPeer]; d == nil || d.Principal != st.Owner || !d.Recovery {
		t.Fatalf("the never-seen device was not registered by the recovery: %+v", d)
	}
	if st.Sheet.Generation != 2 || !bytes.Equal(st.Sheet.SignPub, h.gen2.Public().(ed25519.PublicKey)) {
		t.Fatalf("the sheet did not rotate: generation %d", st.Sheet.Generation)
	}
	if g1 := st.SheetHistory["1"]; g1 == nil || g1.Status == fold.SheetActive {
		t.Fatalf("generation 1 is still usable: %+v", g1)
	}
	// Access is restored: the new credential creates a principal, with the genesis passkey never used again.
	use := byOwner(t, 1, fold.KindPrincipalCreate, fold.PrincipalCreateBody{ID: "agent-after", AccountType: fold.AccountAgent, Rank: fold.RankAgent}, h.rec)
	use.Signer = entry.Signer{Kind: entry.SignerCredential, ID: "cred-recovered"}
	if _, err := h.f.Add(use); err != nil || h.f.State().Principals["agent-after"] == nil {
		t.Fatalf("the recovered credential could not act: %v", err)
	}
	// The retired generation cannot recover again.
	_, k3 := sheetKeys(t, 0x33, 3)
	again := bySheet(t, 2, fold.KindSheetRecover, fold.SheetRecoverBody{
		Generation: 1, RecoveryNonce: strings.Repeat("cd", 16), PreviousRecoveryHash: hashOf(t, h.rec),
		Credential: fold.RecoveryCredential{ID: "cred-thief", PubCOSE: []byte{7}, Alg: -7},
		Device:     fold.RecoveryDevice{Node: "device-thief"},
		NewSheet:   &fold.SheetSpec{Generation: 3, SignPub: k3.SignPub, AgeRecipient: k3.Recipient},
	}, h.gen1, h.rec)
	h.f.Add(again)
	if h.f.State().Credentials["cred-thief"] != nil || h.f.State().Sheet.Generation != 2 {
		t.Fatal("a retired sheet generation recovered the account")
	}
}

type pageEnv struct {
	handler http.Handler
	rs      *signing.RecoverSheet
}

func newPageEnv(t *testing.T, st func() *fold.State) pageEnv {
	t.Helper()
	now := int64(1000)
	clock := func() int64 { return now }
	rs, err := signing.NewRecoverSheet(signing.RecoverSheetConfig{
		Head:  signing.FoldSheetHead(st),
		Clock: clock,
		Rand:  newRand(0x70),
		TTLMs: genesis.DefaultPolicy().SigningRequestTTLMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	return pageEnv{rs: rs, handler: signing.NewHandler(signing.HandlerConfig{
		Whois:     exWhois{},
		Bucket:    peer.NewBucket(1000, 100, clock),
		Store:     signing.NewStore(clock, newRand(0x71), acceptPoP{}),
		Hostnames: []string{exHost},
		Origins:   []string{"https://" + exHost},
		RPID:      exHost,
		Recover:   rs,
	})}
}

func (p pageEnv) post(t *testing.T, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, signing.RecoverSheetPath, bytes.NewReader(raw))
	r.RemoteAddr = exAddr
	r.Host = exHost
	rw := httptest.NewRecorder()
	p.handler.ServeHTTP(rw, r)
	return rw
}

func (p pageEnv) nonce(t *testing.T) (uint32, string) {
	t.Helper()
	rw := p.post(t, map[string]any{"phase": "nonce", "tab_session_id": exTab})
	if rw.Code != http.StatusOK {
		t.Fatalf("nonce phase: %d %s", rw.Code, rw.Body.String())
	}
	var out struct {
		Generation uint32 `json:"generation"`
		NodeNonce  string `json:"node_nonce"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Generation, out.NodeNonce
}

func (p pageEnv) prove(t *testing.T, key ed25519.PrivateKey, gen uint32, nonce string) *httptest.ResponseRecorder {
	t.Helper()
	msg, err := signing.RecoverSheetProofBytes(exTab, gen, nonce)
	if err != nil {
		t.Fatal(err)
	}
	return p.post(t, map[string]any{
		"phase": "prove", "tab_session_id": exTab, "generation": gen, "node_nonce": nonce,
		"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg)),
	})
}

// Exit 3.9 and the version 11 additions: on the page path a wrong or revoked generation is refused against the
// folded sheet head with the domain-labelled nonce, and the current generation is accepted.
func TestG2Exit_PageRecoveryRefusesWrongAndRevokedGeneration(t *testing.T) {
	h := recoverHousehold(t)
	p := newPageEnv(t, h.f.State)

	gen, n := p.nonce(t)
	if gen != 2 {
		t.Fatalf("the page was told generation %d, want the folded 2", gen)
	}
	// The revoked generation's words: its key signs the proof for its own generation number.
	if rw := p.prove(t, h.gen1, 1, n); rw.Code == http.StatusOK {
		t.Fatal("the revoked generation 1 was accepted")
	}
	_, n = p.nonce(t)
	if rw := p.prove(t, h.gen1, 2, n); rw.Code == http.StatusOK {
		t.Fatal("the revoked generation's key was accepted for generation 2")
	}
	// A generation the head does not know.
	_, n = p.nonce(t)
	_, k9 := sheetKeys(t, 0x99, 3)
	if rw := p.prove(t, k9.SignPriv, 3, n); rw.Code == http.StatusOK {
		t.Fatal("an unknown generation was accepted")
	}
	// Another household's sheet, current generation number.
	_, n = p.nonce(t)
	_, other := sheetKeys(t, 0x23, 2)
	if rw := p.prove(t, other.SignPriv, 2, n); rw.Code == http.StatusOK {
		t.Fatal("a wrong sheet was accepted")
	}
	// The domain label is part of what is signed: a bare signature over the nonce fails.
	_, n = p.nonce(t)
	bare := p.post(t, map[string]any{
		"phase": "prove", "tab_session_id": exTab, "generation": 2, "node_nonce": n,
		"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(h.gen2, []byte(n))),
	})
	if bare.Code == http.StatusOK {
		t.Fatal("a signature without the domain label was accepted")
	}
	// The current generation works, once, on this device and tab.
	_, n = p.nonce(t)
	rw := p.prove(t, h.gen2, 2, n)
	if rw.Code != http.StatusOK {
		t.Fatalf("the current generation was refused: %d %s", rw.Code, rw.Body.String())
	}
	var out struct {
		Credential string `json:"credential"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil || out.Credential == "" {
		t.Fatalf("no recovery credential: %v", err)
	}
	if g, err := p.rs.RedeemCredential(out.Credential, exPeer, exTab); err != nil || g != 2 {
		t.Fatalf("redeem: %d %v", g, err)
	}
	if _, err := p.rs.RedeemCredential(out.Credential, exPeer, exTab); err == nil {
		t.Fatal("the recovery credential was redeemed twice")
	}
}

// Exit 3.9: sheet recovery from a never-seen device through the page path, end to end (credential redeemed into the
// sheet.recover ceremony, new passkey registered, entry committed).
func TestG2Exit_PageRecoveryCeremonyEndToEnd(t *testing.T) {
	seed1, k1 := sheetKeys(t, 0x11, 1)
	g := genesisFor(t, "owner-ex", k1)
	gh := hashOf(t, g)
	g.Signatures = append(g.Signatures, entry.Signature{Signer: entry.Signer{Kind: entry.SignerCredential, ID: exOwnerCred}, Alg: "webauthn", Sig: []byte("assert:" + gh)})
	if err := entry.SignEd25519(&g, entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(k1.SignPub)}, k1.SignPriv); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	clock := func() int64 { return 1_700_000_000_000 }
	log, err := authlog.OpenWithClock(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if _, err := log.Append(g); err != nil {
		t.Fatal(err)
	}
	proj, err := projection.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer proj.Close()
	nodeKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x4e}, ed25519.SeedSize))
	admitter := &authlog.Admitter{Log: log, NodeKey: nodeKey, Node: nodeKeyHex(0x4e)}
	committer, err := api.NewCommitter(api.CommitterConfig{Log: log, Verifier: api.NewSignatureVerifier(rigAssertions{}), Projection: proj, Admitter: admitter})
	if err != nil {
		t.Fatal(err)
	}
	// The serving node: one token store and one board, shared by the terminal's socket and the signing listener.
	tokens, err := recovery.NewTokenStore(genesis.DefaultPolicy(), clock, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	board, err := recovery.NewBoard(tokens, wauthn.Config{RPID: exHost, Origins: []string{"https://" + exHost}})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := recovery.NewNodeAdapter(recovery.NodeAdapterConfig{Log: log, Committer: committer, Admitter: admitter,
		Tokens: tokens, Board: board, CeremonyBase: "https://" + exHost + signing.RecoverRegisterPath})
	if err != nil {
		t.Fatal(err)
	}
	pc, err := recovery.NewPageCeremony(recovery.PageCeremonyConfig{Node: adapter, Board: board, Clock: clock, Rand: rand.Reader})
	if err != nil {
		t.Fatal(err)
	}
	rs, err := signing.NewRecoverSheet(signing.RecoverSheetConfig{Head: signing.FoldSheetHead(committer.State), Clock: clock, Rand: rand.Reader,
		TTLMs: genesis.DefaultPolicy().SigningRequestTTLMs})
	if err != nil {
		t.Fatal(err)
	}
	handler := signing.NewHandler(signing.HandlerConfig{Whois: exWhois{}, Store: signing.NewStore(clock, rand.Reader, acceptPoP{}),
		Hostnames: []string{exHost}, Origins: []string{"https://" + exHost}, RPID: exHost,
		Recover: rs, RecoverRegister: board, RecoverPage: pc})

	var sent [][]byte
	post := func(path string, body map[string]any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(body)
		sent = append(sent, append([]byte(path+" "), raw...))
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		r.RemoteAddr, r.Host = exAddr, exHost
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, r)
		if rw.Code != http.StatusOK {
			t.Fatalf("%s %v: %d %s", path, body["phase"], rw.Code, rw.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// What page_recover_sheet.js does, step by step, with Go's sheet package standing in for page_sheet.js (the two
	// are checked against each other by signing's TestG2RecoverSheetPage_JS).
	oldWords := sheet.Encode(seed1, 1, sheet.HouseholdFingerprint(exHousehold))
	head := post(signing.RecoverPagePath, map[string]any{"phase": "head", "tab_session_id": exTab})
	household, _ := head["household"].(string)
	gen := uint32(head["generation"].(float64))
	parsed, err := sheet.Decode(oldWords)
	if err != nil || household != exHousehold || gen != 1 || parsed.Generation != gen || parsed.Fingerprint != sheet.HouseholdFingerprint(household) {
		t.Fatalf("head %v: the words are not this household's current sheet (%v)", head, err)
	}
	oldKeys, err := sheet.Derive(parsed.Seed, household, gen)
	if err != nil {
		t.Fatal(err)
	}
	n := post(signing.RecoverSheetPath, map[string]any{"phase": "nonce", "tab_session_id": exTab})
	proof, _ := signing.RecoverSheetProofBytes(exTab, gen, n["node_nonce"].(string))
	cred := post(signing.RecoverSheetPath, map[string]any{"phase": "prove", "tab_session_id": exTab, "generation": gen,
		"node_nonce": n["node_nonce"], "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(oldKeys.SignPriv, proof))})
	newSeed, err := sheet.NewSeed(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newWords := sheet.Encode(newSeed, gen+1, parsed.Fingerprint)
	newKeys, err := sheet.Derive(newSeed, household, gen+1)
	if err != nil {
		t.Fatal(err)
	}
	open := post(signing.RecoverPagePath, map[string]any{"phase": "open", "tab_session_id": exTab, "credential": cred["credential"]})
	chal, err := base64.RawURLEncoding.DecodeString(open["challenge"].(string))
	if err != nil || open["challenge_type"] != "sheet-recover-register" {
		t.Fatalf("open: %v", open)
	}
	auth := newSynthReg(0x41, exHost, "https://"+exHost)
	cd, att := auth.make(chal)
	built := post(signing.RecoverPagePath, map[string]any{"phase": "register", "tab_session_id": exTab, "ceremony_id": open["ceremony_id"],
		"device_tag": "personal", "client_data_json": base64.RawURLEncoding.EncodeToString(cd), "attestation_object": base64.RawURLEncoding.EncodeToString(att),
		"new_sign_pub": base64.StdEncoding.EncodeToString(newKeys.SignPub), "new_age_recipient": base64.StdEncoding.EncodeToString(newKeys.Recipient)})
	// The page's check before signing: a sheet.recover binding this ceremony's credential and the new keys.
	var e entry.Entry
	if err := json.Unmarshal([]byte(built["entry"].(string)), &e); err != nil {
		t.Fatal(err)
	}
	var body fold.SheetRecoverBody
	if err := json.Unmarshal(e.Body, &body); err != nil {
		t.Fatal(err)
	}
	credID := base64.RawURLEncoding.EncodeToString(auth.credID)
	if e.Kind != fold.KindSheetRecover || e.Signer.ID != hex.EncodeToString(oldKeys.SignPub) || body.Credential.ID != credID ||
		body.NewSheet == nil || body.NewSheet.Generation != 2 || !bytes.Equal(body.NewSheet.SignPub, newKeys.SignPub) ||
		!bytes.Equal(body.NewSheet.AgeRecipient, newKeys.Recipient) {
		t.Fatalf("the node built %s", built["entry"])
	}
	h, _ := hex.DecodeString(hashOf(t, e))
	done := post(signing.RecoverPagePath, map[string]any{"phase": "sign", "tab_session_id": exTab, "ceremony_id": open["ceremony_id"],
		"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(oldKeys.SignPriv, h))})
	if done["fold_pos"] != float64(2) {
		t.Fatalf("sign: %v", done)
	}

	st := committer.State()
	if c := st.Credentials[credID]; c == nil || c.Status != fold.CredActive || c.Principal != "owner-ex" {
		t.Fatalf("recovered credential: %+v", c)
	}
	if st.Sheet.Generation != 2 || !bytes.Equal(st.Sheet.SignPub, newKeys.SignPub) || st.Nodes[exPeer] == nil {
		t.Fatalf("after recovery: generation %d, device node %v", st.Sheet.Generation, st.Nodes[exPeer])
	}
	// The words shown once are the new sheet: they derive the keys the fold now holds.
	shown, err := sheet.Decode(newWords)
	if err != nil {
		t.Fatal(err)
	}
	if k, _ := sheet.Derive(shown.Seed, household, shown.Generation); !bytes.Equal(k.SignPub, st.Sheet.SignPub) {
		t.Fatal("the new words do not derive the folded sheet")
	}
	all, err := log.All()
	if err != nil || len(all) != 2 || all[1].Kind != fold.KindSheetRecover || all[1].Admission == nil {
		t.Fatalf("log: %d entries, %v", len(all), err)
	}
	// No request carried either set of words, either seed or any private key.
	var s1, s2 []byte
	seed1.Use(func(b []byte) { s1 = append([]byte{}, b...) })
	newSeed.Use(func(b []byte) { s2 = append([]byte{}, b...) })
	secrets := [][]byte{s1, s2, oldKeys.SignPriv.Seed(), newKeys.SignPriv.Seed(), oldKeys.X25519.Bytes(), newKeys.X25519.Bytes()}
	for _, req := range sent {
		for _, sec := range secrets {
			for _, form := range []string{hex.EncodeToString(sec), base64.StdEncoding.EncodeToString(sec), base64.RawURLEncoding.EncodeToString(sec), base64.RawStdEncoding.EncodeToString(sec)} {
				if bytes.Contains(req, []byte(form)) {
					t.Fatal("a seed or private key reached a request")
				}
			}
		}
		for _, w := range append(append([]string{}, oldWords...), newWords...) {
			if bytes.Contains(req, []byte("\""+w+"\"")) {
				t.Fatal("a sheet word reached a request")
			}
		}
	}
	// The old sheet is spent: its words can no longer prove anything.
	n = post(signing.RecoverSheetPath, map[string]any{"phase": "nonce", "tab_session_id": exTab})
	proof, _ = signing.RecoverSheetProofBytes(exTab, 1, n["node_nonce"].(string))
	raw, _ := json.Marshal(map[string]any{"phase": "prove", "tab_session_id": exTab, "generation": 1, "node_nonce": n["node_nonce"],
		"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(oldKeys.SignPriv, proof))})
	r := httptest.NewRequest(http.MethodPost, signing.RecoverSheetPath, bytes.NewReader(raw))
	r.RemoteAddr, r.Host = exAddr, exHost
	rw := httptest.NewRecorder()
	handler.ServeHTTP(rw, r)
	if rw.Code == http.StatusOK {
		t.Fatal("the retired sheet still proves")
	}
}

// exOwner is the owner at the terminal: it types the sheet words, the code the page shows, and reads back the new
// sheet from the alternate screen, answering each prompt from what the terminal wrote.
type exOwner struct {
	out      bytes.Buffer
	seen     int
	words    []string
	code     string
	newWords []string
}

var (
	exShownWord    = regexp.MustCompile(`(?m)(\d+)\. (\S+)$`)
	exReadbackWord = regexp.MustCompile(`Word number (\d+): $`)
)

func (o *exOwner) Write(p []byte) (int, error) { return o.out.Write(p) }
func (o *exOwner) IsTerminal() bool            { return true }
func (o *exOwner) Type() string                { return "xterm-256color" }

func (o *exOwner) Read(p []byte) (int, error) {
	all := o.out.String()
	fresh := all[o.seen:]
	o.seen = len(all)
	var line string
	switch {
	case strings.Contains(fresh, "Type the 34 words"):
		line = strings.Join(o.words, " ")
	case strings.Contains(fresh, "Type the code your page shows"):
		line = o.code
	case strings.Contains(fresh, "\x1b[?1049h"):
		o.newWords = make([]string, 34)
		for _, m := range exShownWord.FindAllStringSubmatch(fresh[strings.Index(fresh, "\x1b[?1049h"):], -1) {
			if i, err := strconv.Atoi(m[1]); err == nil && i >= 1 && i <= 34 {
				o.newWords[i-1] = m[2]
			}
		}
	case exReadbackWord.MatchString(fresh):
		n, _ := strconv.Atoi(exReadbackWord.FindStringSubmatch(fresh)[1])
		line = o.newWords[n-1]
	default:
		return 0, io.EOF
	}
	return copy(p, line+"\n"), nil
}

// pageDrivingNode is the production node adapter with the owner's browser attached: when the terminal opens the
// ceremony, the "page" on the never-seen device opens the address, asks the signing route for the challenge and
// registers a passkey there, before the terminal waits. Everything else is the adapter itself.
type pageDrivingNode struct {
	recovery.NodeAPI
	t        *testing.T
	handler  http.Handler
	auth     *synthReg
	pageCode string
}

func (n *pageDrivingNode) OpenCeremony(req recovery.CeremonyRequest) (recovery.Ceremony, error) {
	cer, err := n.NodeAPI.OpenCeremony(req)
	if err != nil {
		return cer, err
	}
	tok, err := recovery.TokenFromURL(cer.URL)
	if err != nil {
		n.t.Fatalf("ceremony address: %v", err)
	}
	post := func(body map[string]any) map[string]string {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, signing.RecoverRegisterPath, bytes.NewReader(raw))
		r.RemoteAddr, r.Host = exAddr, exHost
		rw := httptest.NewRecorder()
		n.handler.ServeHTTP(rw, r)
		if rw.Code != http.StatusOK {
			n.t.Fatalf("page %v: %d %s", body["phase"], rw.Code, rw.Body.String())
		}
		var out map[string]string
		_ = json.Unmarshal(rw.Body.Bytes(), &out)
		return out
	}
	ch := post(map[string]any{"phase": "challenge", "token": tok, "tab_session_id": exTab})
	chal, err := base64.RawURLEncoding.DecodeString(ch["challenge"])
	if err != nil || ch["challenge_type"] != "sheet-recover-register" || ch["rp_id"] != exHost {
		n.t.Fatalf("challenge answer: %v", ch)
	}
	cd, att := n.auth.make(chal)
	n.pageCode = post(map[string]any{"phase": "register", "token": tok, "tab_session_id": exTab, "device_tag": "personal",
		"client_data_json": base64.RawURLEncoding.EncodeToString(cd), "attestation_object": base64.RawURLEncoding.EncodeToString(att)})["code"]
	return cer, nil
}

// Exit 3.9: sheet recovery from a never-seen device through the terminal path (skein recover --sheet), over the
// production adapter, board, signing route, committer, authority log, fold and projection.
func TestG2Exit_TerminalRecoveryFromNeverSeenDevice(t *testing.T) {
	seed1, k1 := sheetKeys(t, 0x11, 1)
	g := genesisFor(t, "owner-ex", k1)
	gh := hashOf(t, g)
	g.Signatures = append(g.Signatures, entry.Signature{Signer: entry.Signer{Kind: entry.SignerCredential, ID: exOwnerCred}, Alg: "webauthn", Sig: []byte("assert:" + gh)})
	if err := entry.SignEd25519(&g, entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(k1.SignPub)}, k1.SignPriv); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	clock := func() int64 { return 1_700_000_000_000 }
	log, err := authlog.OpenWithClock(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if _, err := log.Append(g); err != nil {
		t.Fatal(err)
	}
	proj, err := projection.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer proj.Close()
	nodeKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x4e}, ed25519.SeedSize))
	admitter := &authlog.Admitter{Log: log, NodeKey: nodeKey, Node: nodeKeyHex(0x4e)}
	committer, err := api.NewCommitter(api.CommitterConfig{Log: log, Verifier: api.NewSignatureVerifier(rigAssertions{}), Projection: proj, Admitter: admitter})
	if err != nil {
		t.Fatal(err)
	}
	if committer.State().Nodes[exPeer] != nil {
		t.Fatal("the device is not new to the log")
	}
	tokens, err := recovery.NewTokenStore(genesis.DefaultPolicy(), clock, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	board, err := recovery.NewBoard(tokens, wauthn.Config{RPID: exHost, Origins: []string{"https://" + exHost}})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := recovery.NewNodeAdapter(recovery.NodeAdapterConfig{Log: log, Committer: committer, Admitter: admitter,
		Tokens: tokens, Board: board, CeremonyBase: "https://" + exHost + signing.RecoverRegisterPath})
	if err != nil {
		t.Fatal(err)
	}
	handler := signing.NewHandler(signing.HandlerConfig{Whois: exWhois{}, Store: signing.NewStore(clock, rand.Reader, acceptPoP{}),
		Hostnames: []string{exHost}, Origins: []string{"https://" + exHost}, RPID: exHost, RecoverRegister: board})
	auth := newSynthReg(0x41, exHost, "https://"+exHost)
	// The terminal is a client of the serving node's socket; the adapter, its board and the signing listener live
	// in the node.
	sockDir, err := os.MkdirTemp("", "exr")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	ln, err := net.Listen("unix", filepath.Join(sockDir, "n.sock"))
	if err != nil {
		t.Fatal(err)
	}
	nodeSrv := httptest.NewUnstartedServer(api.NewRecoveryHandler(adapter))
	nodeSrv.Listener.Close()
	nodeSrv.Listener = ln
	nodeSrv.Start()
	defer nodeSrv.Close()
	client, err := recovery.DialNode(context.Background(), filepath.Join(sockDir, "n.sock"))
	if err != nil {
		t.Fatal(err)
	}
	node := &pageDrivingNode{NodeAPI: client, t: t, handler: handler, auth: auth}
	owner := &exOwner{words: sheet.Encode(seed1, 1, sheet.HouseholdFingerprint(exHousehold)), code: readback.Code8(auth.cose())}

	if err := recovery.RunTerminal(recovery.Deps{In: bufio.NewReader(owner), Out: owner, Node: node, Rand: rand.Reader, Clock: clock}); err != nil {
		t.Fatalf("terminal recovery: %v\n%s", err, owner.out.String())
	}
	if node.pageCode != owner.code {
		t.Fatalf("the page showed %q, the passkey's code is %q", node.pageCode, owner.code)
	}
	st := committer.State()
	credID := base64.RawURLEncoding.EncodeToString(auth.credID)
	if c := st.Credentials[credID]; c == nil || c.Status != fold.CredActive || c.Principal != "owner-ex" {
		t.Fatalf("recovered credential: %+v", c)
	}
	if st.Sheet.Generation != 2 || st.Nodes[exPeer] == nil {
		t.Fatalf("after recovery: generation %d, device node %v", st.Sheet.Generation, st.Nodes[exPeer])
	}
	all, err := log.All()
	if err != nil || len(all) != 2 || all[1].Kind != fold.KindSheetRecover || all[1].Admission == nil {
		t.Fatalf("log: %d entries, %v", len(all), err)
	}
	counter := 0
	for _, s := range all[1].Signatures {
		if s.Signer == (entry.Signer{Kind: entry.SignerNode, ID: nodeKeyHex(0x4e)}) {
			counter++
		}
	}
	if counter != 1 {
		t.Fatalf("node countersignatures: %d", counter)
	}
	var pos string
	if err := proj.Reader().QueryRow("SELECT value FROM meta WHERE key = 'fold_pos'").Scan(&pos); err != nil || pos != "2" {
		t.Fatalf("projection at %q: %v", pos, err)
	}
}
