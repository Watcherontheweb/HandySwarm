package modelsrc

import (
	"context"
	"errors"
)

// EgressFetcher fetches one URL through one egress path.
//
// It is deliberately separate from the Fetcher used by the model sources: a
// fetch policy must be able to pin a fetch to a single egress and refuse when
// that egress is not configured, without ever falling back to another one.
// The node wires this policy in the next slice; this file is the pure policy
// and routing layer it will call.
type EgressFetcher interface {
	Fetch(ctx context.Context, url string) ([]byte, error)
}

// FetchPolicy records how model files may be fetched. Tor is the default
// egress (proposed default O8); a direct fetch is allowed only when the
// setting that permits it carries a signature. Nothing here is approved by a
// timer, an agent or the server.
type FetchPolicy struct {
	Tor          bool
	DirectSigned bool
}

// DefaultFetchPolicy returns the proposed default: Tor by default, direct
// fetch only by signed setting.
func DefaultFetchPolicy() FetchPolicy {
	return FetchPolicy{Tor: true}
}

// Egress route names returned by Route.
const (
	RouteTor    = "tor"
	RouteDirect = "direct"
)

// Route returns the egress a fetch must use. It is "direct" only when the
// policy carries a signed direct setting; otherwise it is "tor".
func Route(policy FetchPolicy) string {
	if policy.DirectSigned {
		return RouteDirect
	}
	return RouteTor
}

var (
	ErrUnsignedDirect  = errors.New("modelsrc: direct fetch needs a signed setting")
	ErrNoTorFetcher    = errors.New("modelsrc: no tor fetcher is configured")
	ErrNoDirectFetcher = errors.New("modelsrc: no direct fetcher is configured")
)

// SetDirect turns on the direct setting only when signed is true. An unsigned
// change is refused and the policy is returned unchanged.
func SetDirect(policy FetchPolicy, signed bool) (FetchPolicy, error) {
	if !signed {
		return policy, ErrUnsignedDirect
	}
	policy.DirectSigned = true
	return policy, nil
}

const torrentNoticeText = "Fetching over Tor hides your network address from the model source. A direct fetch reveals your IP address to the source. Torrent fetching also reveals your address to other peers in the swarm."

// TorrentNotice returns the address-exposure notice shown before a fetch
// leaves through a non-default egress.
func TorrentNotice() string { return torrentNoticeText }

// routedFetcher pins a fetch to the egress chosen when it was wrapped. It
// never falls back to another egress.
type routedFetcher struct {
	inner EgressFetcher
	route string
}

// Fetch goes through the pinned egress only.
func (f routedFetcher) Fetch(ctx context.Context, url string) ([]byte, error) {
	return f.inner.Fetch(ctx, url)
}

// Route reports the egress this fetcher is pinned to.
func (f routedFetcher) Route() string { return f.route }

// WrapFetcher returns a fetcher that always goes through the egress chosen by
// policy. It refuses when the needed fetcher is nil; it never falls back to
// the other egress.
func WrapFetcher(policy FetchPolicy, torFetcher, directFetcher EgressFetcher) (EgressFetcher, error) {
	if Route(policy) == RouteDirect {
		if directFetcher == nil {
			return nil, ErrNoDirectFetcher
		}
		return routedFetcher{inner: directFetcher, route: RouteDirect}, nil
	}
	if torFetcher == nil {
		return nil, ErrNoTorFetcher
	}
	return routedFetcher{inner: torFetcher, route: RouteTor}, nil
}
