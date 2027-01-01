package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/projection"
)

// G3-54: the node socket API for set B. Fakes stand in for the session
// manager, the log envelope, the committer and the signing store; reads go
// through a real projection database.

type sbSessions struct {
	popErr error
	live   map[string]SetBSessionInfo
}

func (s *sbSessions) VerifyPoP(sessionID, nonce, method, target string, sig []byte) error {
	if s.popErr != nil {
		return s.popErr
	}
	if string(sig) != "pop:"+method+" "+target {
		return errors.New("bad proof")
	}
	return nil
}

func (s *sbSessions) Live(sessionID string) (SetBSessionInfo, error) {
	info, ok := s.live[sessionID]
	if !ok {
		return SetBSessionInfo{}, errors.New("session ended")
	}
	return info, nil
}

type sbEnvelopes struct{}

func (sbEnvelopes) NextEnvelope(s entry.Signer) (authlog.Envelope, error) {
	return authlog.Envelope{Household: "household-1", SignerSeq: 7, Parents: []string{"tip"}}, nil
}

type sbCommitter struct {
	got []entry.Entry
	err error
}

func (c *sbCommitter) Commit(e entry.Entry) (string, uint64, error) {
	if c.err != nil {
		return "", 0, c.err
	}
	c.got = append(c.got, e)
	return "hash-1", 42, nil
}

type sbSigning struct {
	opened [][]byte
}

func (s *sbSigning) Open(sessionPub []byte, clientNode string, canonicalEntry []byte, sig []byte) (string, string, error) {
	s.opened = append(s.opened, canonicalEntry)
	return "req-1", "nonce-1", nil
}

func (s *sbSigning) Result(string) ([]byte, bool, error) { return nil, false, nil }

type sbFix struct {
	h       http.Handler
	sess    *sbSessions
	commit  *sbCommitter
	signing *sbSigning
	nodePub ed25519.PublicKey
}

func sbSetup(t *testing.T) *sbFix {
	t.Helper()
	dir := t.TempDir()
	db, err := projection.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	st := fold.NewState()
	st.SetB = &fold.SetBTables{
		Workspaces: map[string]map[string]string{"ws-1": {"id": "ws-1", "name": "Home", "status": "active"}},
		Channels:   map[string]map[string]string{"ch-1": {"id": "ch-1", "name": "General", "status": "active"}},
	}
	if err := db.Apply(st, 17); err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{9}, ed25519.SeedSize)
	key := ed25519.NewKeyFromSeed(seed)
	pub := key.Public().(ed25519.PublicKey)
	f := &sbFix{
		sess: &sbSessions{live: map[string]SetBSessionInfo{
			"sess-1": {Principal: "owner-1", CertPos: 3, Node: hex.EncodeToString(pub), SessionPub: []byte{1, 2}, ClientNode: "client-1"},
		}},
		commit: &sbCommitter{}, signing: &sbSigning{}, nodePub: pub,
	}
	h, err := NewSetBHandler(SetBConfig{
		Reader: ProjectionSetB(db.Reader()), Sessions: f.sess, Envelopes: sbEnvelopes{}, Committer: f.commit,
		Signing: f.signing, SigningHost: "sign.example", NodeKey: key,
		Credential: func(p string) (string, bool) { return "cred-" + p, p == "owner-1" },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.h = h
	return f
}

// sbDo sends a request with a valid proof of possession for sess-1 unless
// headers says otherwise.
func sbDo(t *testing.T, f *sbFix, method, path string, body any, headers map[string]string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, path, &buf)
	r.Header.Set(setBSessionHeader, "sess-1")
	r.Header.Set(setBNonceHeader, "n-1")
	r.Header.Set(setBSigHeader, b64encode([]byte("pop:"+method+" "+path)))
	for k, v := range headers {
		if v == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, v)
		}
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func TestG3SetBAPI_ReadsFromProjection(t *testing.T) {
	f := sbSetup(t)
	w, out := sbDo(t, f, http.MethodGet, "/v1/setb/channels", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("read: %d %s", w.Code, w.Body)
	}
	rows, _ := out["rows"].(map[string]any)
	ch, _ := rows["ch-1"].(map[string]any)
	if ch == nil || ch["name"] != "General" {
		t.Fatalf("rows: %v", out)
	}
	if w, _ := sbDo(t, f, http.MethodGet, "/v1/setb/role_permissions", nil, nil); w.Code != http.StatusNotFound {
		t.Fatalf("a table outside the API: %d", w.Code)
	}
	if w, _ := sbDo(t, f, http.MethodGet, "/v1/setb/messages", nil, nil); w.Code != http.StatusNotFound {
		t.Fatalf("no message archive endpoint: %d", w.Code)
	}
}

func TestG3SetBAPI_PoPRequired(t *testing.T) {
	f := sbSetup(t)
	for name, h := range map[string]map[string]string{
		"no session": {setBSessionHeader: ""},
		"no nonce":   {setBNonceHeader: ""},
		"no proof":   {setBSigHeader: ""},
		"bad proof":  {setBSigHeader: b64encode([]byte("pop:GET /elsewhere"))},
		"ended":      {setBSessionHeader: "sess-gone"},
	} {
		if w, _ := sbDo(t, f, http.MethodGet, "/v1/setb/channels", nil, h); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	f.sess.popErr = errors.New("refused")
	if w, _ := sbDo(t, f, http.MethodPost, "/v1/setb/write", map[string]any{"kind": fold.KindChannelRecipientRemove, "body": map[string]string{"channel": "ch-1", "principal": "adult-1"}}, nil); w.Code != http.StatusUnauthorized || len(f.commit.got) != 0 {
		t.Fatalf("write without a valid proof: %d, %d commits", w.Code, len(f.commit.got))
	}
}

func TestG3SetBAPI_ReductionCommits(t *testing.T) {
	f := sbSetup(t)
	w, out := sbDo(t, f, http.MethodPost, "/v1/setb/write", map[string]any{"kind": fold.KindChannelRecipientRemove, "body": map[string]string{"channel": "ch-1", "principal": "adult-1"}}, nil)
	if w.Code != http.StatusOK || len(f.commit.got) != 1 {
		t.Fatalf("reduction: %d %s", w.Code, w.Body)
	}
	e := f.commit.got[0]
	if e.Signer.Kind != entry.SignerNode || e.Signer.ID != hex.EncodeToString(f.nodePub) || e.SignerSeq != 7 {
		t.Fatalf("signer: %+v", e.Signer)
	}
	if len(e.Signatures) != 1 || entry.VerifyEd25519(e, e.Signatures[0], f.nodePub) != nil {
		t.Fatal("not signed by the node key")
	}
	var b fold.ChannelRecipientRemoveBody
	if err := json.Unmarshal(e.Body, &b); err != nil || b.Session == nil || b.Session.ID != "sess-1" || b.Session.Principal != "owner-1" || b.Session.CertPos != 3 || b.Session.Node != e.Signer.ID {
		t.Fatalf("session not recorded: %+v", b.Session)
	}
	if out["entry_hash"] != "hash-1" {
		t.Fatalf("response: %v", out)
	}
	// A session another node serves is not signed for.
	info := f.sess.live["sess-1"]
	info.Node = strings.Repeat("b", 64)
	f.sess.live["sess-1"] = info
	if w, _ := sbDo(t, f, http.MethodPost, "/v1/setb/write", map[string]any{"kind": fold.KindChannelCreate, "body": map[string]string{"id": "ch-3", "name": "x"}}, nil); w.Code != http.StatusForbidden || len(f.commit.got) != 1 {
		t.Fatalf("foreign session: %d", w.Code)
	}
	info.Node = hex.EncodeToString(f.nodePub)
	f.sess.live["sess-1"] = info
	// A refused commit is reported, not hidden.
	f.commit.err = errors.New("refused")
	if w, _ := sbDo(t, f, http.MethodPost, "/v1/setb/write", map[string]any{"kind": fold.KindChannelCreate, "body": map[string]string{"id": "ch-2", "name": "x"}}, nil); w.Code != http.StatusConflict {
		t.Fatalf("refused commit: %d", w.Code)
	}
}

func TestG3SetBAPI_RaisingEditNeedsSigningRequest(t *testing.T) {
	f := sbSetup(t)
	for _, c := range []struct {
		kind string
		body any
	}{
		{fold.KindChannelRecipientAdd, map[string]string{"channel": "ch-1", "principal": "adult-1", "role": "role-1"}},
		{fold.KindWorkspaceCreate, map[string]string{"id": "ws-2", "name": "Shop"}},
	} {
		w, out := sbDo(t, f, http.MethodPost, "/v1/setb/write", map[string]any{"kind": c.kind, "body": c.body}, nil)
		if w.Code != http.StatusAccepted || out["needs_passkey"] != true || len(f.commit.got) != 0 {
			t.Fatalf("%s: %d %s", c.kind, w.Code, w.Body)
		}
		raw, err := b64decode(out["entry"].(string))
		if err != nil {
			t.Fatal(err)
		}
		var e entry.Entry
		if err := json.Unmarshal(raw, &e); err != nil || e.Signer != (entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"}) || e.Kind != c.kind || len(e.Signatures) != 0 {
			t.Fatalf("draft: %+v", e)
		}
		w, out = sbDo(t, f, http.MethodPost, "/v1/setb/sign", map[string]string{"entry": out["entry"].(string), "sig": b64encode([]byte{5})}, nil)
		if w.Code != http.StatusOK || out["request_id"] != "req-1" || out["signing_host"] != "sign.example" {
			t.Fatalf("signing request: %d %s", w.Code, w.Body)
		}
	}
	// A draft for someone else's passkey, or a non set B kind, is not opened.
	other := entry.Entry{V: 1, Kind: fold.KindWorkspaceCreate, Household: "household-1", Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-adult-1"}, Parents: []string{}, Body: json.RawMessage(`{"id":"w","name":"n"}`)}
	notSetB := other
	notSetB.Signer.ID, notSetB.Kind = "cred-owner-1", fold.KindCredentialRevoke
	for name, e := range map[string]entry.Entry{"other person": other, "not set B": notSetB} {
		raw, _ := json.Marshal(e)
		if w, _ := sbDo(t, f, http.MethodPost, "/v1/setb/sign", map[string]string{"entry": b64encode(raw), "sig": b64encode([]byte{5})}, nil); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if len(f.signing.opened) != 2 {
		t.Fatalf("opened %d requests", len(f.signing.opened))
	}
}

func TestG3SetBAPI_ReturnsFoldPosition(t *testing.T) {
	f := sbSetup(t)
	_, out := sbDo(t, f, http.MethodGet, "/v1/setb/workspaces", nil, nil)
	if out["fold_pos"] != float64(17) {
		t.Fatalf("read fold_pos: %v", out["fold_pos"])
	}
	_, out = sbDo(t, f, http.MethodPost, "/v1/setb/write", map[string]any{"kind": fold.KindChannelCreate, "body": map[string]string{"id": "ch-2", "name": "x"}}, nil)
	if out["fold_pos"] != float64(42) {
		t.Fatalf("write fold_pos: %v", out)
	}
}

func TestG3SetBAPI_RefusesUnknownKindsAndMounts(t *testing.T) {
	f := sbSetup(t)
	if w, _ := sbDo(t, f, http.MethodPost, "/v1/setb/write", map[string]any{"kind": "credential.revoke", "body": map[string]string{}}, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("not a set B kind: %d", w.Code)
	}
	if w, _ := sbDo(t, f, http.MethodPost, "/v1/setb/write", map[string]any{"kind": fold.KindChannelCreate, "body": map[string]any{"id": "c", "name": "n", "session": map[string]string{"id": "forged"}}}, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("a client-supplied session: %d", w.Code)
	}
	s := &Server{}
	if err := RegisterSetB(s, SetBConfig{}); err == nil {
		t.Fatal("an incomplete config mounted")
	}
	if !strings.HasPrefix(setBPrefix, "/v1/") {
		t.Fatal("prefix")
	}
}
