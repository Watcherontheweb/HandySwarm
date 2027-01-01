package signing_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/wauthn"
)

func TestG2SigningHTTP_RequestCarriesTheEntrySignChallenge(t *testing.T) {
	env := newTestEnv(t)
	e := entry.Entry{V: 1, Kind: "principal.add", Household: "00112233445566778899aabbccddeeff",
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-1"}, SignerSeq: 2, Parents: []string{}, Body: json.RawMessage(`{"id":"p-2"}`)}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := entry.Hash(e)
	_, nonce, err := env.store.Open([]byte("session-pub"), testPeerNode, raw, []byte("sig"))
	if err != nil {
		t.Fatal(err)
	}
	ex := env.do(t, http.MethodPost, "/sign/exchange", `{"nonce":"`+nonce+`","tab":"tab-1"}`, testHost)
	var exOut map[string]string
	_ = json.Unmarshal(ex.Body.Bytes(), &exOut)
	req := env.do(t, http.MethodPost, "/sign/request", `{"credential":"`+exOut["credential"]+`","tab":"tab-1"}`, testHost)
	if req.Code != http.StatusOK {
		t.Fatalf("request code = %d", req.Code)
	}
	var out map[string]any
	_ = json.Unmarshal(req.Body.Bytes(), &out)
	if out["challenge_type"] != "entry-sign" || out["entry_hash"] != hash {
		t.Fatalf("answer: %v", out)
	}
	chal, err := base64.StdEncoding.DecodeString(out["challenge"].(string))
	if err != nil || string(chal) != string(wauthn.Challenge(wauthn.EntrySign, []byte(hash))) {
		t.Fatalf("challenge: %v", err)
	}
}

func TestG2SigningHTTP_RequestForUndecodableBytesHasNoChallenge(t *testing.T) {
	env := newTestEnv(t)
	_, nonce := openRequest(t, env)
	ex := env.do(t, http.MethodPost, "/sign/exchange", `{"nonce":"`+nonce+`","tab":"tab-1"}`, testHost)
	var exOut map[string]string
	_ = json.Unmarshal(ex.Body.Bytes(), &exOut)
	req := env.do(t, http.MethodPost, "/sign/request", `{"credential":"`+exOut["credential"]+`","tab":"tab-1"}`, testHost)
	var out map[string]any
	_ = json.Unmarshal(req.Body.Bytes(), &out)
	if out["challenge_type"] != "entry-sign" || out["challenge"] != nil || out["entry_hash"] != nil {
		t.Fatalf("answer: %v", out)
	}
}
