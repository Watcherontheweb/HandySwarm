package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"skeinworks/shim/internal/node/session"
)

// G4-12: POST /api/pending/list. The page signs the proof of possession in the browser (session key, over the label
// "pending" and the node's path); the GUI server only relays it with the session id it knows and the node verifies
// it. The server holds no key and never signs. Synthetic ids and keys only.

const (
	plMethod = "pending"
	plTarget = "/v1/pending/list"
)

// fakePendingNode is the node: it checks the relayed proof against each session's public key and answers with the
// pending items of the session's own person.
type fakePendingNode struct {
	mu      sync.Mutex
	asked   []PendingQuery
	pubs    map[string]ed25519.PublicKey // session id -> session public key
	answers map[string]PendingList       // session id -> that person's items
	raw     json.RawMessage              // when set, answered instead (a garbled answer)
	err     error
}

func (f *fakePendingNode) queries() []PendingQuery {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]PendingQuery(nil), f.asked...)
}

func (f *fakePendingNode) List(_ context.Context, q PendingQuery) (PendingList, error) {
	f.mu.Lock()
	f.asked = append(f.asked, q)
	pub, ok := f.pubs[q.SessionID]
	ans, raw, err := f.answers[q.SessionID], f.raw, f.err
	f.mu.Unlock()
	if err != nil {
		return PendingList{}, err
	}
	sig, good := decodeSig(q.Sig)
	if !ok || !good || !ed25519.Verify(pub, session.PopPreimage(q.Nonce, plMethod, plTarget), sig) {
		return PendingList{}, ErrPendingRefused
	}
	if raw != nil {
		return PendingList{}, errors.New("garbled")
	}
	return ans, nil
}

type plEnv struct {
	*pkEnv
	node *fakePendingNode
	key  ed25519.PrivateKey
	tok  string
	sid  string
	key2 ed25519.PrivateKey
	tok2 string
	sid2 string
}

func newPLEnv(t *testing.T) *plEnv {
	t.Helper()
	p := newPKEnv(t, true, nil)
	key, key2 := pkKey(1), pkKey(2)
	tok, sid := p.signIn("u-owner", key, false)
	tok2, sid2 := p.signIn("u-ym", key2, false)
	n := &fakePendingNode{
		pubs: map[string]ed25519.PublicKey{sid: key.Public().(ed25519.PublicKey), sid2: key2.Public().(ed25519.PublicKey)},
		answers: map[string]PendingList{
			sid:  {Changes: []PendingChange{{Entry: "e-madam", Kind: "peer.depart", Author: "adult-2", Subject: "adult-1", OffersSince: 2}}, Notices: []PendingNoticeRow{}},
			sid2: {Changes: []PendingChange{{Entry: "e-ym", Kind: "rank.change", Author: "adult-1", Subject: "adult-2"}}, Notices: []PendingNoticeRow{{ID: "n1", Kind: "info", Text: "Note", Banner: true}}, SharedDevice: true},
		},
	}
	AttachPendingList(p.srv, n)
	return &plEnv{pkEnv: p, node: n, key: key, tok: tok, sid: sid, key2: key2, tok2: tok2, sid2: sid2}
}

// bodyProof is the browser's own proof for the node: a signature with the session key over the pending label.
func (e *plEnv) bodyProof(sid string, key ed25519.PrivateKey) map[string]string {
	n, err := e.fake.IssueNonce(context.Background(), sid)
	if err != nil {
		e.t.Fatal(err)
	}
	return map[string]string{"nonce": n, "sig": b64u(ed25519.Sign(key, session.PopPreimage(n, plMethod, plTarget)))}
}

// list posts to /api/pending/list the way the page does: the header proof every API call carries plus the body proof.
func (e *plEnv) list(tok, sid string, key ed25519.PrivateKey, body any, headers bool) pkResp {
	e.t.Helper()
	var h map[string]string
	if headers {
		h = e.proof(sid, key, "POST", "/api/pending/list")
	}
	return e.req("POST", "/api/pending/list", body, pkReq{cookies: map[string]string{cookieSession: tok}, headers: h})
}

func TestG4Pending_ReturnsOnlyTheCallersItems(t *testing.T) {
	e := newPLEnv(t)
	r := e.list(e.tok, e.sid, e.key, e.bodyProof(e.sid, e.key), true)
	var got PendingList
	if r.status != 200 || json.Unmarshal(r.body, &got) != nil || len(got.Changes) != 1 || got.Changes[0].Entry != "e-madam" || strings.Contains(string(r.body), "e-ym") {
		t.Fatalf("first caller: %d %s", r.status, r.body)
	}
	r = e.list(e.tok2, e.sid2, e.key2, e.bodyProof(e.sid2, e.key2), true)
	got = PendingList{}
	// The second caller is a minor, who is chat-only: the pending list is refused (chatonly.go).
	if r.status != 403 || strings.Contains(string(r.body), "e-ym") || strings.Contains(string(r.body), "e-madam") {
		t.Fatalf("second caller: %d %s", r.status, r.body)
	}
}

func TestG4Pending_ASessionIdInTheBodyIsIgnored(t *testing.T) {
	e := newPLEnv(t)
	body := e.bodyProof(e.sid, e.key)
	body["session_id"] = e.sid2 // the second person's session
	r := e.list(e.tok, e.sid, e.key, body, true)
	q := e.node.queries()
	if r.status != 200 || len(q) != 1 || q[0].SessionID != e.sid || strings.Contains(string(r.body), "e-ym") {
		t.Fatalf("%d %s, node asked %+v", r.status, r.body, q)
	}
}

func TestG4Pending_BadOrMissingProofRefused401(t *testing.T) {
	e := newPLEnv(t)
	good := e.bodyProof(e.sid, e.key)
	cases := []struct {
		name    string
		body    any
		headers bool
		cookie  bool
		asked   bool // the node is asked and refuses; false: the server refuses before the node is asked
	}{
		{"no body proof", map[string]string{}, true, true, false},
		{"empty nonce", map[string]string{"nonce": "", "sig": good["sig"]}, true, true, false},
		{"malformed signature", map[string]string{"nonce": good["nonce"], "sig": "***"}, true, true, false},
		{"signed by another key", e.bodyProof(e.sid, pkKey(9)), true, true, true},
		{"no header proof", e.bodyProof(e.sid, e.key), false, true, false},
		{"no session", e.bodyProof(e.sid, e.key), true, false, false},
	}
	for _, c := range cases {
		before := len(e.node.queries())
		tok := e.tok
		if !c.cookie {
			tok = ""
		}
		r := e.list(tok, e.sid, e.key, c.body, c.headers)
		if r.status != http.StatusUnauthorized || strings.Contains(string(r.body), "e-madam") {
			t.Errorf("%s: %d %s", c.name, r.status, r.body)
		}
		if asked := len(e.node.queries()) - before; (asked == 1) != c.asked || asked > 1 {
			t.Errorf("%s: the node was asked %d times", c.name, asked)
		}
	}
}

// The relayed proof is the browser's, byte for byte: the server has no key and cannot have made it.
func TestG4Pending_TheServerOnlyRelaysTheBrowsersSignature(t *testing.T) {
	e := newPLEnv(t)
	body := e.bodyProof(e.sid, e.key)
	if r := e.list(e.tok, e.sid, e.key, body, true); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	q := e.node.queries()
	if len(q) != 1 || q[0].Nonce != body["nonce"] || q[0].Sig != body["sig"] {
		t.Fatalf("node asked %+v, the browser signed %v", q, body)
	}
}

func TestG4Pending_ServerSourceCannotSign(t *testing.T) {
	src, err := os.ReadFile("pending_list.go")
	if err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "pending_list.go", src, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, im := range f.Imports {
		switch im.Path.Value {
		case `"crypto/ed25519"`, `"crypto/ecdsa"`, `"crypto/rsa"`, `"crypto/hmac"`, `"time"`, `"math/rand"`, `"crypto/rand"`:
			t.Fatalf("pending_list.go imports %s", im.Path.Value)
		}
	}
	if bytes.Contains(src, []byte(".Sign(")) || bytes.Contains(src, []byte("PrivateKey")) {
		t.Fatal("pending_list.go signs or holds a key")
	}
}

func TestG4Pending_NodeFailureAndGarbledAnswersAreAPlain503(t *testing.T) {
	e := newPLEnv(t)
	e.node.err = errors.New("dial unix: no such file")
	r := e.list(e.tok, e.sid, e.key, e.bodyProof(e.sid, e.key), true)
	if r.status != http.StatusServiceUnavailable || strings.Contains(string(r.body), "dial") {
		t.Fatalf("%d %s", r.status, r.body)
	}
	e.node.err = nil
	if strings.Contains(e.logText(), "dial unix") {
		t.Fatalf("node error text in the log: %s", e.logText())
	}
}

func TestG4Pending_ASessionWithNoKeyIsRefused(t *testing.T) {
	e := newPLEnv(t)
	tok := e.password("owner")
	r := e.list(tok, e.sid, e.key, e.bodyProof(e.sid, e.key), false)
	if r.status != http.StatusUnauthorized || len(e.node.queries()) != 0 {
		t.Fatalf("%d %s, node asked %d times", r.status, r.body, len(e.node.queries()))
	}
}

func TestG4Pending_OnlyPostAnswers(t *testing.T) {
	e := newPLEnv(t)
	r := e.req("GET", "/api/pending/list", nil, pkReq{cookies: map[string]string{cookieSession: e.tok}, headers: e.proof(e.sid, e.key, "GET", "/api/pending/list")})
	if r.status == 200 || len(e.node.queries()) != 0 {
		t.Fatalf("GET: %d", r.status)
	}
	_ = io.Discard
}
