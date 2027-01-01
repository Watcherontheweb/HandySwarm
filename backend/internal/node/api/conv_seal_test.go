package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"skeinworks/shim/internal/node/convlog"
	"skeinworks/shim/internal/node/convread"
)

// G3-49w: the browser signs the inner record with its session key and the
// envelope with its epoch key; the node seals and never signs for a human.

const (
	sealConv     = "conv-a"
	sealSession  = "session-a"
	sealNonce    = "nonce-a"
	sealAuthor   = "owner-1"
	sealOther    = "coowner-1"
	sealStranger = "stranger-1"
)

type sealPoPFake struct {
	err   error
	calls int
}

func (p *sealPoPFake) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	p.calls++
	if p.err != nil {
		return p.err
	}
	if sessionID == "" || nonce == "" || len(sig) == 0 {
		return errors.New("api: test proof of possession refused")
	}
	return nil
}

type sealSvcFake struct {
	sealErr   error
	postErr   error
	sealCalls int
	postCalls int
	envCalls  int
	entry     convlog.Entry
	lastInner convlog.Inner
	lastSig   convlog.Signature
}

func (s *sealSvcFake) LoadKeys(string, []convread.WrappedEpochKey) error { return nil }

func (s *sealSvcFake) Read(string, string, int64) ([]convread.Plain, error) { return nil, nil }

func (s *sealSvcFake) Post(string, convread.Inner, convread.Signature, convread.Sealed) (int64, error) {
	s.postCalls++
	if s.postErr != nil {
		return 0, s.postErr
	}
	return 1, nil
}

func (s *sealSvcFake) Seal(_ string, conversation string, epoch uint64, in convlog.Inner, sig convlog.Signature) (convlog.Entry, error) {
	s.sealCalls++
	s.lastInner = in
	s.lastSig = sig
	if s.sealErr != nil {
		return convlog.Entry{}, s.sealErr
	}
	e := convlog.Entry{
		V:            convlog.Version,
		Kind:         convlog.KindContent,
		Conversation: conversation,
		Epoch:        strconv.FormatUint(epoch, 10),
		Signer:       convlog.Signer{Kind: convlog.SignerEpoch, ID: "epoch-a"},
		Body:         json.RawMessage(`"sealed-ciphertext"`),
	}
	s.entry = e
	return e, nil
}

func (s *sealSvcFake) PostEnvelope(string, convlog.Entry, convlog.Signature) (int64, error) {
	s.envCalls++
	if s.postErr != nil {
		return 0, s.postErr
	}
	return 2, nil
}

type sealPrincipalsFake map[string]string

func (m sealPrincipalsFake) SessionPrincipal(id string) (string, bool) {
	p, ok := m[id]
	return p, ok
}

func sealCerts(certs map[string]convlog.InnerCert) convlog.InnerAuthority {
	return convlog.InnerAuthorityFunc(func(p string) (convlog.InnerCert, bool) {
		c, ok := certs[p]
		return c, ok
	})
}

// sealKeys returns one synthetic session key pair.
func sealKeys(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	return priv, pub
}

// sealSignedInner is what the browser does: it signs the inner record with the
// session key of the live session. The node never calls this for a human.
func sealSignedInner(t *testing.T, author string, priv ed25519.PrivateKey, pub ed25519.PublicKey) (convlog.Inner, convlog.Signature) {
	t.Helper()
	in := convlog.Inner{
		V:          convlog.InnerVersion,
		Author:     author,
		SessionPub: pub,
		ClaimedMs:  1700000000000,
		Body:       []byte("synthetic body"),
	}
	sig, err := convlog.SignInner(in, priv)
	if err != nil {
		t.Fatalf("sign inner: %v", err)
	}
	return in, sig
}

type sealReqBody struct {
	convPoPFields
	Conversation string            `json:"conversation"`
	Epoch        uint64            `json:"epoch"`
	Inner        convlog.Inner     `json:"inner"`
	InnerSig     convlog.Signature `json:"inner_sig"`
}

type sealPostBody struct {
	convPoPFields
	Envelope *convlog.Entry     `json:"envelope"`
	EpochSig *convlog.Signature `json:"epoch_sig"`
}

func sealDo(t *testing.T, h http.Handler, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func sealPopFields(target string) convPoPFields {
	return convPoPFields{
		SessionID: sealSession,
		Nonce:     sealNonce,
		Method:    http.MethodPost,
		Target:    target,
		Sig:       base64.RawURLEncoding.EncodeToString([]byte("synthetic-pop")),
	}
}

func sealHandler(t *testing.T, pop *sealPoPFake, svc *sealSvcFake, certs convlog.InnerAuthority, principals ConvSealPrincipals) http.Handler {
	t.Helper()
	return NewConvHandler(ConvConfig{PoP: pop, Svc: svc, Seal: svc, Certs: certs, Principals: principals})
}

func TestG3ConvSeal_PoPRequired(t *testing.T) {
	pop := &sealPoPFake{}
	svc := &sealSvcFake{}
	priv, pub := sealKeys(t)
	in, sig := sealSignedInner(t, sealAuthor, priv, pub)
	certs := sealCerts(map[string]convlog.InnerCert{sealAuthor: {Principal: sealAuthor, SessionPub: pub}})
	h := sealHandler(t, pop, svc, certs, nil)

	body := sealReqBody{convPoPFields: sealPopFields(convPrefix + "seal")}
	body.Conversation = sealConv
	body.Epoch = 3
	body.Inner = in
	body.InnerSig = sig
	body.Sig = ""
	w := sealDo(t, h, convPrefix+"seal", body)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("seal without a proof of possession: status %d, want %d", w.Code, http.StatusBadRequest)
	}
	if pop.calls != 0 || svc.sealCalls != 0 {
		t.Fatalf("seal touched a key without a proof of possession: pop %d, seal %d", pop.calls, svc.sealCalls)
	}

	body.Sig = sealPopFields(convPrefix + "seal").Sig
	pop.err = errors.New("api: test proof of possession refused")
	w = sealDo(t, h, convPrefix+"seal", body)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("seal with a refused proof of possession: status %d, want %d", w.Code, http.StatusUnauthorized)
	}
	if svc.sealCalls != 0 {
		t.Fatalf("seal ran with a refused proof of possession: %d calls", svc.sealCalls)
	}
}

func TestG3ConvSeal_RefusesBadInnerSignature(t *testing.T) {
	pop := &sealPoPFake{}
	svc := &sealSvcFake{}
	priv, pub := sealKeys(t)
	otherPriv, otherPub := sealKeys(t)
	in, _ := sealSignedInner(t, sealAuthor, priv, pub)
	_, wrongSig := sealSignedInner(t, sealAuthor, otherPriv, otherPub)
	certs := sealCerts(map[string]convlog.InnerCert{sealAuthor: {Principal: sealAuthor, SessionPub: pub}})
	h := sealHandler(t, pop, svc, certs, nil)

	body := sealReqBody{convPoPFields: sealPopFields(convPrefix + "seal")}
	body.Conversation = sealConv
	body.Epoch = 3
	body.Inner = in
	body.InnerSig = wrongSig
	w := sealDo(t, h, convPrefix+"seal", body)
	if w.Code != http.StatusForbidden {
		t.Fatalf("seal with a bad inner signature: status %d, want %d", w.Code, http.StatusForbidden)
	}
	if svc.sealCalls != 0 {
		t.Fatalf("node sealed an inner record it could not verify: %d calls", svc.sealCalls)
	}
}

func TestG3ConvSeal_RefusesInnerAuthorNotTheSession(t *testing.T) {
	pop := &sealPoPFake{}
	svc := &sealSvcFake{}
	priv, pub := sealKeys(t)
	certs := sealCerts(map[string]convlog.InnerCert{
		sealAuthor: {Principal: sealAuthor, SessionPub: pub},
		sealOther:  {Principal: sealOther, SessionPub: pub},
	})
	h := sealHandler(t, pop, svc, certs, sealPrincipalsFake{sealSession: sealAuthor})

	body := sealReqBody{convPoPFields: sealPopFields(convPrefix + "seal")}
	body.Conversation = sealConv
	body.Epoch = 3
	body.Inner = convlog.Inner{
		V:          convlog.InnerVersion,
		Author:     sealOther,
		SessionPub: pub,
		ClaimedMs:  1700000000000,
		Body:       []byte("synthetic body"),
	}
	body.InnerSig, _ = convlog.SignInner(body.Inner, priv)
	w := sealDo(t, h, convPrefix+"seal", body)
	if w.Code != http.StatusForbidden {
		t.Fatalf("seal for another principal's session: status %d, want %d", w.Code, http.StatusForbidden)
	}
	if svc.sealCalls != 0 {
		t.Fatalf("node sealed for an author that is not the session: %d calls", svc.sealCalls)
	}

	body.Inner.Author = sealStranger
	body.InnerSig, _ = convlog.SignInner(body.Inner, priv)
	w = sealDo(t, h, convPrefix+"seal", body)
	if w.Code != http.StatusForbidden {
		t.Fatalf("seal for an author with no session certificate: status %d, want %d", w.Code, http.StatusForbidden)
	}
	if svc.sealCalls != 0 {
		t.Fatalf("node sealed for an author it holds no certificate for: %d calls", svc.sealCalls)
	}
}

func TestG3ConvSeal_ReturnsEnvelopeUnsigned(t *testing.T) {
	pop := &sealPoPFake{}
	svc := &sealSvcFake{}
	priv, pub := sealKeys(t)
	in, sig := sealSignedInner(t, sealAuthor, priv, pub)
	certs := sealCerts(map[string]convlog.InnerCert{sealAuthor: {Principal: sealAuthor, SessionPub: pub}})
	h := sealHandler(t, pop, svc, certs, sealPrincipalsFake{sealSession: sealAuthor})

	body := sealReqBody{convPoPFields: sealPopFields(convPrefix + "seal")}
	body.Conversation = sealConv
	body.Epoch = 3
	body.Inner = in
	body.InnerSig = sig
	w := sealDo(t, h, convPrefix+"seal", body)
	if w.Code != http.StatusOK {
		t.Fatalf("seal: status %d, want %d", w.Code, http.StatusOK)
	}
	var out struct {
		Entry convlog.Entry `json:"entry"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode seal response: %v", err)
	}
	if len(out.Entry.Signatures) != 0 {
		t.Fatalf("seal returned an envelope carrying %d signatures, want none", len(out.Entry.Signatures))
	}
	if out.Entry.Conversation != sealConv || out.Entry.Epoch != "3" {
		t.Fatalf("seal returned the wrong envelope: conversation %q epoch %q", out.Entry.Conversation, out.Entry.Epoch)
	}
	if svc.lastInner.Author != sealAuthor || !bytes.Equal(svc.lastSig.Sig, sig.Sig) {
		t.Fatalf("seal did not carry the browser's inner record and signature")
	}
}

func TestG3ConvSeal_PostRefusesEnvelopeWithoutEpochSignature(t *testing.T) {
	pop := &sealPoPFake{}
	svc := &sealSvcFake{}
	h := sealHandler(t, pop, svc, nil, nil)

	body := sealPostBody{convPoPFields: sealPopFields(convPrefix + "post")}
	body.Envelope = &convlog.Entry{
		V:            convlog.Version,
		Kind:         convlog.KindContent,
		Conversation: sealConv,
		Epoch:        "3",
	}
	w := sealDo(t, h, convPrefix+"post", body)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("post of an unsigned envelope: status %d, want %d", w.Code, http.StatusBadRequest)
	}
	if svc.envCalls != 0 || svc.postCalls != 0 {
		t.Fatalf("node appended an envelope with no epoch signature: envelope %d, post %d", svc.envCalls, svc.postCalls)
	}
}

func TestG3ConvSeal_PostRefusesEpochKeyNotJoined(t *testing.T) {
	pop := &sealPoPFake{}
	svc := &sealSvcFake{postErr: convread.ErrNotLoaded}
	h := sealHandler(t, pop, svc, nil, nil)

	body := sealPostBody{convPoPFields: sealPopFields(convPrefix + "post")}
	body.Envelope = &convlog.Entry{
		V:            convlog.Version,
		Kind:         convlog.KindContent,
		Conversation: sealConv,
		Epoch:        "3",
	}
	body.EpochSig = &convlog.Signature{
		Signer: convlog.Signer{Kind: convlog.SignerEpoch, ID: "epoch-a"},
		Alg:    convlog.AlgEd25519,
		Sig:    []byte("synthetic-epoch-signature"),
	}
	w := sealDo(t, h, convPrefix+"post", body)
	if w.Code != http.StatusConflict {
		t.Fatalf("post into an epoch the node holds no key for: status %d, want %d", w.Code, http.StatusConflict)
	}
	var out map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode post response: %v", err)
	}
	if out["error"] != "keys_not_loaded" {
		t.Fatalf("post refusal code %q, want keys_not_loaded", out["error"])
	}
	if svc.envCalls != 1 {
		t.Fatalf("envelope post ran %d times, want 1", svc.envCalls)
	}
}

func TestG3ConvSeal_NodeNeverSigns(t *testing.T) {
	pop := &sealPoPFake{}
	svc := &sealSvcFake{}
	priv, pub := sealKeys(t)
	nodePriv, _ := sealKeys(t)
	in, _ := sealSignedInner(t, sealAuthor, priv, pub)
	certs := sealCerts(map[string]convlog.InnerCert{sealAuthor: {Principal: sealAuthor, SessionPub: pub}})
	h := sealHandler(t, pop, svc, certs, sealPrincipalsFake{sealSession: sealAuthor})

	hb, err := convlog.InnerHash(in)
	if err != nil {
		t.Fatalf("inner hash: %v", err)
	}
	raw, err := hex.DecodeString(hb)
	if err != nil {
		t.Fatalf("decode inner hash: %v", err)
	}
	nodeSig := convlog.Signature{
		Signer: convlog.Signer{Kind: convlog.SignerNode, ID: "node-a"},
		Alg:    convlog.AlgEd25519,
		Sig:    ed25519.Sign(nodePriv, raw),
	}
	body := sealReqBody{convPoPFields: sealPopFields(convPrefix + "seal")}
	body.Conversation = sealConv
	body.Epoch = 3
	body.Inner = in
	body.InnerSig = nodeSig
	w := sealDo(t, h, convPrefix+"seal", body)
	if w.Code != http.StatusForbidden {
		t.Fatalf("seal of a node-signed inner record: status %d, want %d", w.Code, http.StatusForbidden)
	}
	if svc.sealCalls != 0 {
		t.Fatalf("node sealed a record it signed itself: %d calls", svc.sealCalls)
	}

	body.InnerSig, _ = convlog.SignInner(in, priv)
	w = sealDo(t, h, convPrefix+"seal", body)
	if w.Code != http.StatusOK {
		t.Fatalf("seal: status %d, want %d", w.Code, http.StatusOK)
	}
	var out struct {
		Entry convlog.Entry `json:"entry"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode seal response: %v", err)
	}
	if len(out.Entry.Signatures) != 0 {
		t.Fatalf("node signed the envelope: %d signatures", len(out.Entry.Signatures))
	}
}
