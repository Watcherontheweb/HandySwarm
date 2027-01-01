package exittest

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/peer"
	"skeinworks/shim/internal/node/signing"
)

// Exit 3.9: a signing-route GET returns only the shell. With a live signing request and the recovery route
// configured, every GET of a page path, whatever its query, gets the same bytes, and none of them carries the
// request id, the nonce, the entry or anything the query asked for. A GET also spends nothing: the nonce still
// exchanges afterwards.
func TestG2Exit_SigningRouteGETReturnsOnlyTheShell(t *testing.T) {
	h := recoverHousehold(t)
	clock := func() int64 { return 1000 }
	store := signing.NewStore(clock, newRand(0x72), acceptPoP{})
	rs, err := signing.NewRecoverSheet(signing.RecoverSheetConfig{Head: signing.FoldSheetHead(h.f.State), Clock: clock, Rand: newRand(0x73), TTLMs: genesis.DefaultPolicy().SigningRequestTTLMs})
	if err != nil {
		t.Fatal(err)
	}
	handler := signing.NewHandler(signing.HandlerConfig{
		Whois: exWhois{}, Bucket: peer.NewBucket(1000, 100, clock), Store: store,
		Hostnames: []string{exHost}, Origins: []string{"https://" + exHost}, RPID: exHost, Recover: rs,
	})
	entryBytes := []byte("{\"kind\":\"principal.create\",\"marker\":\"entry-marker-7f\"}")
	reqID, nonce, err := store.Open([]byte("session-pub"), exPeer, entryBytes, []byte("sig"))
	if err != nil {
		t.Fatal(err)
	}
	get := func(target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.RemoteAddr = exAddr
		r.Host = exHost
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, r)
		return rw
	}
	targets := []string{
		"/sign/",
		"/sign/page?request=" + reqID,
		"/sign/request?nonce=" + nonce,
		"/sign/exchange?credential=" + nonce,
		"/sign/submit",
		signing.RecoverSheetPath,
		signing.RecoverSheetPath + "?phase=nonce&tab_session_id=" + exTab,
		"/recover/page?generation=1",
	}
	var shell string
	for i, target := range targets {
		rw := get(target)
		if rw.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", target, rw.Code)
		}
		if ct := rw.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("GET %s: content type %q", target, ct)
		}
		if rw.Header().Get("Cache-Control") != "no-store" || len(rw.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf("GET %s: caching or cookie headers", target)
		}
		body := rw.Body.String()
		if i == 0 {
			shell = body
		} else if body != shell {
			t.Fatalf("GET %s returned something other than the shell", target)
		}
		for _, secret := range []string{reqID, nonce, "entry-marker-7f", exTab, "generation"} {
			if strings.Contains(body, secret) {
				t.Fatalf("GET %s: the shell carries request data", target)
			}
		}
	}
	if !strings.Contains(shell, "<script") {
		t.Fatal("the shell does not load the page script")
	}
	if _, err := store.Exchange(nonce, exPeer, "tab-1"); err != nil {
		t.Fatalf("a GET spent the nonce: %v", err)
	}
}
