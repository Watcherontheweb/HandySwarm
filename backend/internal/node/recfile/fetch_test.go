package recfile

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

// fakeFetcher serves canned bundles keyed by URL and records the URLs it was
// asked for. It is the in-process stand-in for the node's Tor transport.
type fakeFetcher struct {
	bundles map[string]fakeBundle
	tried   []string
	err     error
}

type fakeBundle struct {
	file []byte
	sig  []byte
}

func (f *fakeFetcher) Fetch(_ context.Context, rawURL string) ([]byte, []byte, error) {
	f.tried = append(f.tried, rawURL)
	if f.err != nil {
		return nil, nil, f.err
	}
	b, ok := f.bundles[rawURL]
	if !ok {
		return nil, nil, errors.New("recfile: mirror has no bundle")
	}
	return b.file, b.sig, nil
}

// newKeySet returns n ed25519 key pairs, their key ids and the public key map
// a FetchConfig carries. The prefix keeps the ids of different sets apart.
func newKeySet(t *testing.T, prefix string, n int) ([]ed25519.PrivateKey, []string, map[string]ed25519.PublicKey) {
	t.Helper()
	privs := make([]ed25519.PrivateKey, 0, n)
	ids := make([]string, 0, n)
	pubs := make(map[string]ed25519.PublicKey, n)
	for i := 0; i < n; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		id := fmt.Sprintf("%s-%d", prefix, i+1)
		privs = append(privs, priv)
		ids = append(ids, id)
		pubs[id] = pub
	}
	return privs, ids, pubs
}

// fileBytes returns the bytes of a valid recommendation file at the given
// issue. It is parsed back so a file the package would refuse fails here.
func fileBytes(t *testing.T, issue uint64) []byte {
	t.Helper()
	f := File{
		FormatVersion:       FormatVersion,
		SuiteVersion:        "suite-1",
		CategoryListVersion: "cats-1",
		Issue:               issue,
		Items: []Item{
			{Kind: KindModel, Category: "chat", Subtype: "fast", Title: "A small chat model", Body: "Fits on node-a.",
				Model: &ModelRef{Name: "example-model", Size: 1 << 20, Source: "https://models.example/example-model", Licence: "apache-2.0", SHA256: testSHA}},
			{Kind: KindSetting, Category: "chat", Title: "Lower the reply length", Body: "Keeps answers short."},
		},
	}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("marshal file: %v", err)
	}
	if _, err := Parse(raw); err != nil {
		t.Fatalf("the synthetic file does not parse: %v", err)
	}
	return raw
}

func signatureFor(keyID string, sig []byte) Signature {
	return Signature{KeyID: keyID, Sig: sig}
}

// signPayload returns the signature payload a mirror serves for raw: one
// ed25519 signature per key, over the domain-prefixed signing bytes.
func signPayload(t *testing.T, raw []byte, privs []ed25519.PrivateKey, ids []string) []byte {
	t.Helper()
	sigs := make([]Signature, 0, len(privs))
	for i, priv := range privs {
		sigs = append(sigs, signatureFor(ids[i], ed25519.Sign(priv, SigningBytes(raw))))
	}
	out, err := json.Marshal(sigs)
	if err != nil {
		t.Fatalf("marshal signatures: %v", err)
	}
	return out
}

const (
	onionMirror  = "http://recommendation.onion/recs.json"
	goneMirror   = "http://gone.onion/recs.json"
	httpsMirror  = "https://mirror.example/recs.json"
	httpsMirror2 = "https://mirror2.example/recs.json"
	badSchemeURL = "ftp://mirror.example/recs.json"
)

func TestG3RecFetch_TorDefault(t *testing.T) {
	privs, ids, pubs := newKeySet(t, "rec", MinThreshold)
	raw := fileBytes(t, 5)
	sig := signPayload(t, raw, privs, ids)
	f := &fakeFetcher{bundles: map[string]fakeBundle{
		onionMirror: {file: raw, sig: sig},
	}}
	cfg := FetchConfig{
		Mirrors:   []string{onionMirror},
		RecKeys:   pubs,
		Threshold: MinThreshold,
	}
	gotFile, gotSig, err := Fetch(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(gotFile) != string(raw) || string(gotSig) != string(sig) {
		t.Fatalf("Fetch returned the wrong bytes")
	}
	if len(f.tried) != 1 || f.tried[0] != onionMirror {
		t.Fatalf("expected the onion mirror to be tried, got %v", f.tried)
	}
}

func TestG3RecFetch_DirectOnlySigned(t *testing.T) {
	privs, ids, pubs := newKeySet(t, "rec", MinThreshold)
	raw := fileBytes(t, 5)
	sig := signPayload(t, raw, privs, ids)
	f := &fakeFetcher{bundles: map[string]fakeBundle{
		httpsMirror: {file: raw, sig: sig},
	}}
	cfg := FetchConfig{
		Mirrors:      []string{httpsMirror},
		RecKeys:      pubs,
		Threshold:    MinThreshold,
		DirectSigned: false,
	}
	_, _, err := Fetch(context.Background(), cfg, f)
	if !errors.Is(err, ErrDirectRefused) {
		t.Fatalf("expected ErrDirectRefused, got %v", err)
	}
	if len(f.tried) != 0 {
		t.Fatalf("an https mirror must not be fetched when direct is not signed on, tried %v", f.tried)
	}
}

func TestG3RecFetch_DirectSignedAllowsHTTPS(t *testing.T) {
	privs, ids, pubs := newKeySet(t, "rec", MinThreshold)
	raw := fileBytes(t, 5)
	sig := signPayload(t, raw, privs, ids)
	f := &fakeFetcher{bundles: map[string]fakeBundle{
		httpsMirror: {file: raw, sig: sig},
	}}
	cfg := FetchConfig{
		Mirrors:      []string{httpsMirror},
		RecKeys:      pubs,
		Threshold:    MinThreshold,
		DirectSigned: true,
	}
	gotFile, _, err := Fetch(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(gotFile) != string(raw) {
		t.Fatalf("Fetch returned the wrong file")
	}
}

func TestG3RecFetch_MirrorFallback(t *testing.T) {
	privs, ids, pubs := newKeySet(t, "rec", MinThreshold)
	raw := fileBytes(t, 5)
	sig := signPayload(t, raw, privs, ids)
	f := &fakeFetcher{bundles: map[string]fakeBundle{
		onionMirror: {file: raw, sig: sig},
	}}
	cfg := FetchConfig{
		Mirrors:   []string{goneMirror, onionMirror},
		RecKeys:   pubs,
		Threshold: MinThreshold,
	}
	gotFile, _, err := Fetch(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(gotFile) != string(raw) {
		t.Fatalf("Fetch returned the wrong file")
	}
	if len(f.tried) != 2 || f.tried[0] != goneMirror || f.tried[1] != onionMirror {
		t.Fatalf("expected both mirrors tried in order, got %v", f.tried)
	}
}

func TestG3RecFetch_OlderIssueRejected(t *testing.T) {
	privs, ids, pubs := newKeySet(t, "rec", MinThreshold)
	raw := fileBytes(t, 3)
	sig := signPayload(t, raw, privs, ids)
	f := &fakeFetcher{bundles: map[string]fakeBundle{
		onionMirror: {file: raw, sig: sig},
	}}
	cfg := FetchConfig{
		Mirrors:   []string{onionMirror},
		RecKeys:   pubs,
		Threshold: MinThreshold,
		LastIssue: 5,
	}
	_, _, err := Fetch(context.Background(), cfg, f)
	if !errors.Is(err, ErrOlderIssue) {
		t.Fatalf("expected ErrOlderIssue, got %v", err)
	}
}

func TestG3RecFetch_BadSignatureSkipped(t *testing.T) {
	privs, ids, pubs := newKeySet(t, "rec", MinThreshold)
	goodRaw := fileBytes(t, 5)
	goodSig := signPayload(t, goodRaw, privs, ids)

	otherPrivs, otherIDs, _ := newKeySet(t, "other", MinThreshold)
	badRaw := fileBytes(t, 5)
	badSig := signPayload(t, badRaw, otherPrivs, otherIDs)

	f := &fakeFetcher{bundles: map[string]fakeBundle{
		onionMirror:  {file: badRaw, sig: badSig},
		httpsMirror2: {file: goodRaw, sig: goodSig},
	}}
	cfg := FetchConfig{
		Mirrors:      []string{onionMirror, httpsMirror2},
		RecKeys:      pubs,
		Threshold:    MinThreshold,
		DirectSigned: true,
	}
	gotFile, _, err := Fetch(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(gotFile) != string(goodRaw) {
		t.Fatalf("expected the good mirror to be used after the bad signature")
	}
}

func TestG3RecFetch_MalformedSignatureSkipped(t *testing.T) {
	privs, ids, pubs := newKeySet(t, "rec", MinThreshold)
	goodRaw := fileBytes(t, 5)
	goodSig := signPayload(t, goodRaw, privs, ids)
	badRaw := fileBytes(t, 5)
	f := &fakeFetcher{bundles: map[string]fakeBundle{
		onionMirror:  {file: badRaw, sig: []byte("not a signature payload")},
		httpsMirror2: {file: goodRaw, sig: goodSig},
	}}
	cfg := FetchConfig{
		Mirrors:      []string{onionMirror, httpsMirror2},
		RecKeys:      pubs,
		Threshold:    MinThreshold,
		DirectSigned: true,
	}
	gotFile, _, err := Fetch(context.Background(), cfg, f)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(gotFile) != string(goodRaw) {
		t.Fatalf("expected the good mirror to be used after a malformed payload")
	}
}

func TestG3RecFetch_EmptyBodyRejected(t *testing.T) {
	privs, ids, pubs := newKeySet(t, "rec", MinThreshold)
	raw := fileBytes(t, 5)
	sig := signPayload(t, raw, privs, ids)
	f := &fakeFetcher{bundles: map[string]fakeBundle{
		onionMirror: {file: nil, sig: sig},
	}}
	cfg := FetchConfig{
		Mirrors:   []string{onionMirror},
		RecKeys:   pubs,
		Threshold: MinThreshold,
	}
	_, _, err := Fetch(context.Background(), cfg, f)
	if !errors.Is(err, ErrBadBody) {
		t.Fatalf("expected ErrBadBody, got %v", err)
	}
}

func TestG3RecFetch_OversizedBodyRejected(t *testing.T) {
	privs, ids, pubs := newKeySet(t, "rec", MinThreshold)
	raw := fileBytes(t, 5)
	sig := signPayload(t, raw, privs, ids)
	f := &fakeFetcher{bundles: map[string]fakeBundle{
		onionMirror: {file: make([]byte, MaxBytes+1), sig: sig},
	}}
	cfg := FetchConfig{
		Mirrors:   []string{onionMirror},
		RecKeys:   pubs,
		Threshold: MinThreshold,
	}
	_, _, err := Fetch(context.Background(), cfg, f)
	if !errors.Is(err, ErrBadBody) {
		t.Fatalf("expected ErrBadBody, got %v", err)
	}
}

func TestG3RecFetch_NoMirrors(t *testing.T) {
	_, _, err := Fetch(context.Background(), FetchConfig{}, &fakeFetcher{})
	if !errors.Is(err, ErrNoMirrors) {
		t.Fatalf("expected ErrNoMirrors, got %v", err)
	}
}

func TestG3RecFetch_NoFetcher(t *testing.T) {
	_, _, err := Fetch(context.Background(), FetchConfig{Mirrors: []string{onionMirror}}, nil)
	if !errors.Is(err, ErrNoFetcher) {
		t.Fatalf("expected ErrNoFetcher, got %v", err)
	}
}

func TestG3RecFetch_BadScheme(t *testing.T) {
	f := &fakeFetcher{}
	cfg := FetchConfig{Mirrors: []string{badSchemeURL}}
	_, _, err := Fetch(context.Background(), cfg, f)
	if !errors.Is(err, ErrBadScheme) {
		t.Fatalf("expected ErrBadScheme, got %v", err)
	}
	if len(f.tried) != 0 {
		t.Fatalf("a mirror that is not https or onion must not be fetched, tried %v", f.tried)
	}
}

func TestG3RecFetch_AllMirrorsFail(t *testing.T) {
	f := &fakeFetcher{err: errors.New("recfile: transport down")}
	cfg := FetchConfig{Mirrors: []string{onionMirror, goneMirror}}
	_, _, err := Fetch(context.Background(), cfg, f)
	if err == nil {
		t.Fatalf("expected an error when every mirror fails")
	}
	if len(f.tried) != 2 {
		t.Fatalf("expected both mirrors tried, got %v", f.tried)
	}
}

func TestG3RecFetch_ContextCancelled(t *testing.T) {
	privs, ids, pubs := newKeySet(t, "rec", MinThreshold)
	raw := fileBytes(t, 5)
	sig := signPayload(t, raw, privs, ids)
	f := &fakeFetcher{bundles: map[string]fakeBundle{
		onionMirror: {file: raw, sig: sig},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cfg := FetchConfig{
		Mirrors:   []string{onionMirror},
		RecKeys:   pubs,
		Threshold: MinThreshold,
	}
	_, _, err := Fetch(ctx, cfg, f)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if len(f.tried) != 0 {
		t.Fatalf("a cancelled fetch must not reach the transport, tried %v", f.tried)
	}
}
