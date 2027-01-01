package engines

import (
	"context"
	"net/url"
	"strings"
	"sync"
)

// ProbeTarget is one engine to probe.
type ProbeTarget struct {
	ID       string
	Endpoint string
	Prefix   string
	APIKey   string
}

func targetKey(t ProbeTarget) string {
	ep := strings.TrimRight(strings.TrimSpace(t.Endpoint), "/")
	if u, err := url.Parse(ep); err == nil && u.Host != "" {
		h := strings.ToLower(u.Hostname())
		if h == "localhost" {
			h = "127.0.0.1"
		}
		ep = h + ":" + u.Port() + strings.TrimRight(u.Path, "/")
	}
	return ep + "|" + normPrefix(t.Prefix)
}

// ProbeAll probes every target concurrently, each bounded by ProbeTimeout, so
// the whole discovery pass takes about as long as the slowest single probe
// even when several engines are not running. Engines that share an address
// and prefix are probed once and each result names the others in SharedWith.
func ProbeAll(ctx context.Context, targets []ProbeTarget) []ProbeResult {
	groups := map[string][]int{}
	order := []string{}
	for i, t := range targets {
		k := targetKey(t)
		if strings.TrimSpace(t.Endpoint) == "" {
			k = "unset|" + t.ID
		}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], i)
	}
	results := make([]ProbeResult, len(targets))
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, k := range order {
		idx := groups[k]
		wg.Add(1)
		go func(idx []int) {
			defer wg.Done()
			first := targets[idx[0]]
			pr := ProbePrefixWithKey(ctx, first.ID, first.Endpoint, first.Prefix, first.APIKey)
			mu.Lock()
			defer mu.Unlock()
			for _, i := range idx {
				r := pr
				r.Engine = NormalizeID(targets[i].ID)
				r.Models = append([]string{}, pr.Models...)
				for _, j := range idx {
					if j != i {
						r.SharedWith = append(r.SharedWith, NormalizeID(targets[j].ID))
					}
				}
				results[i] = r
			}
		}(idx)
	}
	wg.Wait()
	return results
}
