package community

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type recordingPoster struct {
	calls  int
	urls   []string
	bodies [][]byte
	err    error
}

func (p *recordingPoster) Post(_ context.Context, rawURL string, body []byte) error {
	p.calls++
	p.urls = append(p.urls, rawURL)
	p.bodies = append(p.bodies, append([]byte(nil), body...))
	return p.err
}

func onionHost(repeat string, n int) string {
	return strings.Repeat(repeat, n) + ".onion"
}

var (
	v3Onion = "http://" + onionHost("a", 56) + "/v1/batch"
	v2Onion = "http://" + onionHost("b", 16) + "/v1/batch"
	collect = "https://contrib.example.test/v1/batch"
)

func TestG3Community_SendNilTorRefused(t *testing.T) {
	s := Sender{}
	err := s.Send(context.Background(), Batch{}, collect)
	if !errors.Is(err, ErrNoTor) {
		t.Fatalf("nil tor poster: got %v, want %v", err, ErrNoTor)
	}
	if err := Send(context.Background(), Batch{}, collect, nil); !errors.Is(err, ErrNoTor) {
		t.Fatalf("package Send with nil poster: got %v, want %v", err, ErrNoTor)
	}
}

func TestG3Community_SendNilTorRefusedForOnionToo(t *testing.T) {
	err := (Sender{}).Send(context.Background(), Batch{}, v3Onion)
	if !errors.Is(err, ErrNoTor) {
		t.Fatalf("onion endpoint with nil poster: got %v, want %v", err, ErrNoTor)
	}
}

func TestG3Community_SendPlainHTTPIsRefused(t *testing.T) {
	bad := []string{
		"http://contrib.example.test/v1/batch",
		"http://contrib.example.test",
		"http://node-a.example/v1/batch",
		"http://192.0.2.10/v1/batch",
		"http://user" + string(rune(64)) + "contrib.example.test/v1/batch",
		"http://",
		"https://",
		"ftp://contrib.example.test/v1/batch",
		"contrib.example.test/v1/batch",
		"http://onion/",
		"http://evil.onion.example.test/",
		"http://" + onionHost("c", 15) + "/v1/batch",
		"http://" + onionHost("d", 55) + "/v1/batch",
		"http://" + strings.Repeat("e", 15) + "1.onion/v1/batch",
		"http://" + strings.Repeat("f", 57) + ".onion/v1/batch",
	}
	for _, endpoint := range bad {
		p := &recordingPoster{}
		err := (Sender{Tor: p}).Send(context.Background(), Batch{}, endpoint)
		if !errors.Is(err, ErrBadEndpoint) {
			t.Errorf("endpoint %q: got %v, want %v", endpoint, err, ErrBadEndpoint)
		}
		if p.calls != 0 {
			t.Errorf("endpoint %q: poster was called %d times, want 0", endpoint, p.calls)
		}
	}
}

func TestG3Community_SendOnionHTTPAccepted(t *testing.T) {
	for _, endpoint := range []string{v3Onion, v2Onion, "http://" + onionHost("a", 56) + ":80/"} {
		p := &recordingPoster{}
		if err := (Sender{Tor: p}).Send(context.Background(), Batch{}, endpoint); err != nil {
			t.Fatalf("endpoint %q: %v", endpoint, err)
		}
		if p.calls != 1 {
			t.Fatalf("endpoint %q: poster called %d times, want 1", endpoint, p.calls)
		}
		if p.urls[0] != endpoint {
			t.Errorf("endpoint %q: posted to %q", endpoint, p.urls[0])
		}
	}
}

func TestG3Community_SendHTTPSAccepted(t *testing.T) {
	p := &recordingPoster{}
	if err := (Sender{Tor: p}).Send(context.Background(), Batch{}, collect); err != nil {
		t.Fatalf("https endpoint: %v", err)
	}
	if p.calls != 1 || p.urls[0] != collect {
		t.Fatalf("https endpoint: calls %d, url %q", p.calls, p.urls[0])
	}
}

func TestG3Community_SendBodyIsBatchOnly(t *testing.T) {
	batch := Batch{}
	want, err := json.Marshal(batch)
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}
	p := &recordingPoster{}
	if err := (Sender{Tor: p}).Send(context.Background(), batch, v3Onion); err != nil {
		t.Fatalf("send: %v", err)
	}
	got := string(p.bodies[0])
	if got != string(want) {
		t.Errorf("body is %q, want the batch json %q", got, string(want))
	}
	var fields, wantFields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(got), &fields); err != nil {
		t.Fatalf("body is not json: %v", err)
	}
	if err := json.Unmarshal(want, &wantFields); err != nil {
		t.Fatalf("batch json is not an object: %v", err)
	}
	if len(fields) != len(wantFields) {
		t.Errorf("body carries %d fields, the batch has %d", len(fields), len(wantFields))
	}
	for k := range wantFields {
		if _, ok := fields[k]; !ok {
			t.Errorf("body is missing batch field %q", k)
		}
	}
	for _, leak := range []string{v3Onion, "contrib.example.test", "node-a", "skein-node"} {
		if strings.Contains(got, leak) {
			t.Errorf("body carries %q", leak)
		}
	}
}

func TestG3Community_SendDoesNotRetry(t *testing.T) {
	p := &recordingPoster{err: errors.New("collector unreachable")}
	err := (Sender{Tor: p}).Send(context.Background(), Batch{}, collect)
	if err == nil || !strings.Contains(err.Error(), "collector unreachable") {
		t.Fatalf("send: got %v, want the poster error", err)
	}
	if p.calls != 1 {
		t.Fatalf("poster called %d times, want exactly 1", p.calls)
	}
}

func TestG3Community_SendReturnsContextError(t *testing.T) {
	p := &recordingPoster{err: context.Canceled}
	err := (Sender{Tor: p}).Send(context.Background(), Batch{}, collect)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("send: got %v, want context.Canceled", err)
	}
	if p.calls != 1 {
		t.Fatalf("poster called %d times, want exactly 1", p.calls)
	}
}

func TestG3Community_SendWithoutContextStillPosts(t *testing.T) {
	p := &recordingPoster{}
	if err := (Sender{Tor: p}).Send(nil, Batch{}, collect); err != nil {
		t.Fatalf("send with nil context: %v", err)
	}
	if p.calls != 1 {
		t.Fatalf("poster called %d times, want 1", p.calls)
	}
}
