package chatwire

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/engines"
)

const peerReply = `{"choices":[{"message":{"role":"assistant","content":"from the paired computer"}}]}`

func peerAnswering(t *testing.T, calls *int) PeerChat {
	return func(ctx context.Context, preferred string, body []byte) (*http.Response, string, string, error) {
		*calls++
		if !strings.Contains(string(body), "hello") {
			t.Errorf("peer got a different request: %s", body)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(peerReply))}, "m", "peer", nil
	}
}

func helloReq() engines.ChatToolRequest {
	return engines.ChatToolRequest{Model: "auto", Messages: []engines.ChatToolMessage{{Role: "user", Content: "hello"}}}
}

// No local engine at all: the turn goes to the paired computer, never to a fixed address.
func TestRoutedModelUsesPeerWhenNoLocalEngine(t *testing.T) {
	calls := 0
	m := RoutedModel{Local: EngineModel{}, Peer: peerAnswering(t, &calls)}
	reply, _, err := m.Complete(context.Background(), helloReq())
	if err != nil || calls != 1 || !strings.Contains(reply.Text, "paired computer") {
		t.Fatalf("reply=%q err=%v calls=%d", reply.Text, err, calls)
	}
}

// A local engine address that answers nothing (the Windows desktop case): the paired computer answers.
func TestRoutedModelUsesPeerWhenLocalEngineIsDown(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	calls := 0
	m := RoutedModel{Local: EngineModel{Endpoint: url}, Peer: peerAnswering(t, &calls)}
	reply, _, err := m.Complete(context.Background(), helloReq())
	if err != nil || calls != 1 || !strings.Contains(reply.Text, "paired computer") {
		t.Fatalf("reply=%q err=%v calls=%d", reply.Text, err, calls)
	}
}

// A local engine with a model answers itself; the paired computer is not asked.
func TestRoutedModelPrefersLocalModel(t *testing.T) {
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/models") {
			_, _ = io.WriteString(w, `{"data":[{"id":"local-model"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"from this computer"}}]}`)
	}))
	defer local.Close()
	calls := 0
	m := RoutedModel{Local: EngineModel{Endpoint: local.URL + "/v1"}, Peer: peerAnswering(t, &calls)}
	reply, _, err := m.Complete(context.Background(), helloReq())
	if err != nil || calls != 0 || !strings.Contains(reply.Text, "this computer") {
		t.Fatalf("reply=%q err=%v calls=%d", reply.Text, err, calls)
	}
}

// Nothing reachable: the plain sentence ordinary chat uses, with or without a peer.
func TestRoutedModelNothingReachableSaysSo(t *testing.T) {
	refusing := func(ctx context.Context, preferred string, body []byte) (*http.Response, string, string, error) {
		return nil, "", "", io.EOF
	}
	declining := func(ctx context.Context, preferred string, body []byte) (*http.Response, string, string, error) {
		return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader("{}"))}, "", "", nil
	}
	for name, m := range map[string]RoutedModel{
		"no peer":      {Local: EngineModel{}},
		"peer fails":   {Local: EngineModel{}, Peer: refusing},
		"peer says no": {Local: EngineModel{}, Peer: declining},
	} {
		_, _, err := m.Complete(context.Background(), helloReq())
		if err == nil || err.Error() != NoModelReachableMessage {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

// A paired computer that has not shared its models reports no loaded model.
// The user should be told to turn on model sharing, not that no model exists.
func TestRoutedModelPeerNotSharingSaysSo(t *testing.T) {
	notShared := func(ctx context.Context, preferred string, body []byte) (*http.Response, string, string, error) {
		return nil, "", "", errors.New("no paired peer has a loaded model")
	}
	m := RoutedModel{Local: EngineModel{}, Peer: notShared}
	_, _, err := m.Complete(context.Background(), helloReq())
	if err == nil || err.Error() != PeerModelsNotSharedMessage {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(PeerModelsNotSharedMessage, "See my models") || !strings.Contains(PeerModelsNotSharedMessage, "Swarm page") {
		t.Fatalf("sharing message does not say where to turn sharing on: %s", PeerModelsNotSharedMessage)
	}
}

// No paired computer at all keeps the generic sentence.
func TestRoutedModelNoPairedPeerKeepsGenericMessage(t *testing.T) {
	none := func(ctx context.Context, preferred string, body []byte) (*http.Response, string, string, error) {
		return nil, "", "", errors.New("no paired LAN peers")
	}
	m := RoutedModel{Local: EngineModel{}, Peer: none}
	_, _, err := m.Complete(context.Background(), helloReq())
	if err == nil || err.Error() != NoModelReachableMessage {
		t.Fatalf("err = %v", err)
	}
}
