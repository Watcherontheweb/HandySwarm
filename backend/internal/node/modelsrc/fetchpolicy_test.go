package modelsrc

import (
	"context"
	"errors"
	"testing"
)

type fakeFetcher struct {
	name  string
	calls int
}

func (f *fakeFetcher) Fetch(_ context.Context, _ string) ([]byte, error) {
	f.calls++
	return []byte("body"), nil
}

func TestG3Modelsrc_DefaultPolicyIsTor(t *testing.T) {
	p := DefaultFetchPolicy()
	if !p.Tor {
		t.Fatal("default policy must fetch over Tor")
	}
	if p.DirectSigned {
		t.Fatal("default policy must not carry a signed direct setting")
	}
}

func TestG3Modelsrc_RouteDefaultIsTor(t *testing.T) {
	if got := Route(DefaultFetchPolicy()); got != RouteTor {
		t.Fatalf("Route(default) = %q, want %q", got, RouteTor)
	}
}

func TestG3Modelsrc_RouteDirectOnlyWhenSigned(t *testing.T) {
	unsigned := FetchPolicy{Tor: true}
	if got := Route(unsigned); got != RouteTor {
		t.Fatalf("Route(unsigned) = %q, want %q", got, RouteTor)
	}
	signed := FetchPolicy{Tor: true, DirectSigned: true}
	if got := Route(signed); got != RouteDirect {
		t.Fatalf("Route(signed) = %q, want %q", got, RouteDirect)
	}
}

func TestG3Modelsrc_SetDirectUnsignedRefused(t *testing.T) {
	p := DefaultFetchPolicy()
	next, err := SetDirect(p, false)
	if !errors.Is(err, ErrUnsignedDirect) {
		t.Fatalf("SetDirect(unsigned) error = %v, want ErrUnsignedDirect", err)
	}
	if next != p {
		t.Fatal("SetDirect(unsigned) changed the policy")
	}
	if Route(next) != RouteTor {
		t.Fatal("policy after unsigned SetDirect must still route tor")
	}
}

func TestG3Modelsrc_SetDirectSignedAllowed(t *testing.T) {
	next, err := SetDirect(DefaultFetchPolicy(), true)
	if err != nil {
		t.Fatalf("SetDirect(signed) error = %v", err)
	}
	if !next.DirectSigned {
		t.Fatal("SetDirect(signed) must set DirectSigned")
	}
	if Route(next) != RouteDirect {
		t.Fatalf("Route after signed SetDirect = %q, want %q", Route(next), RouteDirect)
	}
}

func TestG3Modelsrc_WrapFetcherUsesChosenEgress(t *testing.T) {
	tor := &fakeFetcher{name: "tor"}
	direct := &fakeFetcher{name: "direct"}
	f, err := WrapFetcher(DefaultFetchPolicy(), tor, direct)
	if err != nil {
		t.Fatalf("WrapFetcher error = %v", err)
	}
	if _, err := f.Fetch(context.Background(), "https://node-a.example/model"); err != nil {
		t.Fatalf("Fetch error = %v", err)
	}
	if tor.calls != 1 {
		t.Fatalf("tor fetcher calls = %d, want 1", tor.calls)
	}
	if direct.calls != 0 {
		t.Fatalf("direct fetcher calls = %d, want 0", direct.calls)
	}
}

func TestG3Modelsrc_WrapFetcherUsesDirectWhenSigned(t *testing.T) {
	signed, err := SetDirect(DefaultFetchPolicy(), true)
	if err != nil {
		t.Fatalf("SetDirect error = %v", err)
	}
	tor := &fakeFetcher{name: "tor"}
	direct := &fakeFetcher{name: "direct"}
	f, err := WrapFetcher(signed, tor, direct)
	if err != nil {
		t.Fatalf("WrapFetcher error = %v", err)
	}
	if _, err := f.Fetch(context.Background(), "https://node-a.example/model"); err != nil {
		t.Fatalf("Fetch error = %v", err)
	}
	if direct.calls != 1 {
		t.Fatalf("direct fetcher calls = %d, want 1", direct.calls)
	}
	if tor.calls != 0 {
		t.Fatalf("tor fetcher calls = %d, want 0", tor.calls)
	}
}

func TestG3Modelsrc_WrapFetcherNoFallbackWhenTorNil(t *testing.T) {
	direct := &fakeFetcher{name: "direct"}
	f, err := WrapFetcher(DefaultFetchPolicy(), nil, direct)
	if !errors.Is(err, ErrNoTorFetcher) {
		t.Fatalf("WrapFetcher error = %v, want ErrNoTorFetcher", err)
	}
	if f != nil {
		t.Fatal("WrapFetcher must refuse when the tor fetcher is nil")
	}
	if direct.calls != 0 {
		t.Fatalf("direct fetcher calls = %d, want 0: no fallback to direct", direct.calls)
	}
}

func TestG3Modelsrc_WrapFetcherRefusesNilDirectWhenSigned(t *testing.T) {
	signed, err := SetDirect(DefaultFetchPolicy(), true)
	if err != nil {
		t.Fatalf("SetDirect error = %v", err)
	}
	tor := &fakeFetcher{name: "tor"}
	f, err := WrapFetcher(signed, tor, nil)
	if !errors.Is(err, ErrNoDirectFetcher) {
		t.Fatalf("WrapFetcher error = %v, want ErrNoDirectFetcher", err)
	}
	if f != nil {
		t.Fatal("WrapFetcher must refuse when the direct fetcher is nil")
	}
	if tor.calls != 0 {
		t.Fatalf("tor fetcher calls = %d, want 0: no fallback to tor", tor.calls)
	}
}

func TestG3Modelsrc_WrappedRouteMatchesPolicy(t *testing.T) {
	tor := &fakeFetcher{name: "tor"}
	direct := &fakeFetcher{name: "direct"}
	f, err := WrapFetcher(DefaultFetchPolicy(), tor, direct)
	if err != nil {
		t.Fatalf("WrapFetcher error = %v", err)
	}
	rf, ok := f.(interface{ Route() string })
	if !ok {
		t.Fatal("wrapped fetcher must report its pinned route")
	}
	if rf.Route() != RouteTor {
		t.Fatalf("wrapped route = %q, want %q", rf.Route(), RouteTor)
	}
}

func TestG3Modelsrc_TorrentNoticeIsStable(t *testing.T) {
	if TorrentNotice() == "" {
		t.Fatal("TorrentNotice must not be empty")
	}
	if TorrentNotice() != TorrentNotice() {
		t.Fatal("TorrentNotice must be stable")
	}
}
