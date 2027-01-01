package peer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// G2-54: a route that serves callers who are not enrolled yet marks its request context; nothing else does.
func TestG2PeerUnbound_ContextFlag(t *testing.T) {
	if UnboundAllowed(context.Background()) || UnboundAllowed(nil) {
		t.Fatal("a plain context must not allow unbound callers")
	}
	if !UnboundAllowed(AllowUnbound(context.Background())) {
		t.Fatal("AllowUnbound must mark the context")
	}
}

func TestG2PeerUnbound_TailnetFieldReachesTheHandler(t *testing.T) {
	w := &recordingWhois{peer: Peer{NodeID: "device-1", Tailnet: "nTESTA1CNTRL"}}
	var got Peer
	h := Require(w, nil, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { got = PeerFrom(r.Context()) }))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "100.64.0.9:5555"
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got.NodeID != "device-1" || got.Tailnet != "nTESTA1CNTRL" {
		t.Fatalf("peer %+v", got)
	}
}
