package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/peerrecover"
)

// G3-36: the recoverer side of peer recovery on the node socket API.

type prBoard struct {
	opened map[string]PeerRecoverRecord // recovery id -> record
}

func (b *prBoard) Open(rec PeerRecoverRecord) error {
	if b.opened == nil {
		b.opened = map[string]PeerRecoverRecord{}
	}
	b.opened[rec.RecoveryID] = rec
	return nil
}

func (b *prBoard) Status(id string) (PeerRecoverRecord, error) {
	r, ok := b.opened[id]
	if !ok {
		return PeerRecoverRecord{}, http.ErrNoLocation
	}
	return r, nil
}

func prSetup(t *testing.T) (http.Handler, *prBoard, *[]string) {
	t.Helper()
	board := &prBoard{}
	logs := &[]string{}
	h, err := NewPeerRecoverHandler(PeerRecoverConfig{
		Sessions: &sbSessions{live: map[string]SetBSessionInfo{
			"sess-a": {Principal: "adult-a", ClientNode: "client-a"},
			"sess-b": {Principal: "adult-a", ClientNode: "client-b"},
		}},
		Envelopes:  sbEnvelopes{},
		Board:      board,
		Credential: func(p string) (string, bool) { return "cred-" + p, true },
		Logger:     func(s string) { *logs = append(*logs, s) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return h, board, logs
}

func prDo(t *testing.T, h http.Handler, method, path, session string, body any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, path, rd)
	if session != "" {
		r.Header.Set(setBSessionHeader, session)
		r.Header.Set(setBNonceHeader, "nonce-1")
		r.Header.Set(setBSigHeader, b64encode([]byte("pop:"+method+" "+path)))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func TestG3PeerRecoverCeremony_OpenMintsCodeAndOffer(t *testing.T) {
	h, board, logs := prSetup(t)
	w, out := prDo(t, h, http.MethodPost, "/v1/peer-recover/open", "sess-a", map[string]string{"target": "adult-x1"})
	if w.Code != http.StatusOK {
		t.Fatalf("open: %d %s", w.Code, w.Body)
	}
	id, _ := out["recovery_id"].(string)
	codeS, _ := out["code"].(string)
	code, err := base64.RawURLEncoding.DecodeString(codeS)
	if err != nil || len(code) != peerrecover.CodeBytes || id == "" {
		t.Fatalf("code %q id %q: %v", codeS, id, err)
	}
	rec := board.opened[id]
	if rec.CodeHash != peerrecover.CodeHash(code) || rec.Recoverer != "adult-a" || rec.SessionID != "sess-a" || rec.Target != "adult-x1" {
		t.Fatalf("board record: %+v", rec)
	}
	// The board holds the hash only.
	raw, _ := json.Marshal(rec)
	if bytes.Contains(raw, []byte(codeS)) || bytes.Contains(raw, code) {
		t.Fatal("the board record carries the code")
	}
	var draft entry.Entry
	if err := json.Unmarshal([]byte(out["draft"].(string)), &draft); err != nil {
		t.Fatal(err)
	}
	var body fold.RecoveryOfferBody
	if err := json.Unmarshal(draft.Body, &body); err != nil {
		t.Fatal(err)
	}
	if draft.Kind != fold.KindRecoveryOffer || draft.Signer.ID != "cred-adult-a" || body.Target != "adult-x1" || body.RecoveryID != id ||
		body.CodeHash != rec.CodeHash || !bytes.Equal(body.CodePub, peerrecover.CodePub(code, draft.Household, id)) {
		t.Fatalf("offer draft: %+v %+v", draft, body)
	}
	for _, l := range *logs {
		if strings.Contains(l, codeS) || strings.Contains(l, rec.CodeHash) {
			t.Fatalf("log line carries the code: %q", l)
		}
	}
	// A second open mints a different code.
	_, out2 := prDo(t, h, http.MethodPost, "/v1/peer-recover/open", "sess-a", map[string]string{"target": "adult-x1"})
	if out2["code"] == codeS || out2["recovery_id"] == id {
		t.Fatal("codes or recovery ids repeat")
	}
}

func TestG3PeerRecoverCeremony_OpenNeedsPoP(t *testing.T) {
	h, board, _ := prSetup(t)
	w, _ := prDo(t, h, http.MethodPost, "/v1/peer-recover/open", "", map[string]string{"target": "adult-x1"})
	if w.Code != http.StatusUnauthorized || len(board.opened) != 0 {
		t.Fatalf("open without PoP: %d", w.Code)
	}
	w, _ = prDo(t, h, http.MethodPost, "/v1/peer-recover/open", "sess-a", map[string]string{"target": ""})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("open without target: %d", w.Code)
	}
}

func TestG3PeerRecoverCeremony_StatusOnlyToRecovererSession(t *testing.T) {
	h, board, _ := prSetup(t)
	_, out := prDo(t, h, http.MethodPost, "/v1/peer-recover/open", "sess-a", map[string]string{"target": "adult-x1"})
	id := out["recovery_id"].(string)
	rec := board.opened[id]
	rec.State = PeerRecoverRegistered
	board.opened[id] = rec
	w, st := prDo(t, h, http.MethodGet, "/v1/peer-recover/status/"+id, "sess-a", nil)
	if w.Code != http.StatusOK || st["state"] != PeerRecoverRegistered {
		t.Fatalf("status: %d %v", w.Code, st)
	}
	if _, leak := st["read_back"]; leak {
		t.Fatal("status reveals the read-back code: the recoverer must type what the target shows")
	}
	// Same person, another session: nothing.
	if w, _ := prDo(t, h, http.MethodGet, "/v1/peer-recover/status/"+id, "sess-b", nil); w.Code != http.StatusNotFound {
		t.Fatalf("status from another session: %d", w.Code)
	}
	if w, _ := prDo(t, h, http.MethodGet, "/v1/peer-recover/status/unknown", "sess-a", nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown recovery: %d", w.Code)
	}
}
