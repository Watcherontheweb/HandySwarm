package engines

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const (
	IDOpenRouter       = "openrouter"
	OpenRouterEndpoint = "https://openrouter.ai/api/v1"
)

// OpenRouterRouting is the optional provider object sent to OpenRouter.
// Unset fields are omitted from JSON.
type OpenRouterRouting struct {
	Only           []string `json:"only,omitempty"`
	Order          []string `json:"order,omitempty"`
	ZDR            *bool    `json:"zdr,omitempty"`
	DataCollection string   `json:"data_collection,omitempty"`
	AllowFallbacks *bool    `json:"allow_fallbacks,omitempty"`
}

type openRouterCtxKey struct{}

var providerSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,63}$`)

func IsOpenRouterEndpoint(raw string) bool {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil {
		return false
	}
	if u.Scheme != "https" || !strings.EqualFold(u.Hostname(), "openrouter.ai") {
		return false
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	p := strings.TrimRight(u.Path, "/")
	return p == "" || p == "/api/v1" || p == "/api"
}

func cleanProviderSlugs(in []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if !providerSlugRe.MatchString(s) {
			return nil, errors.New("engines: provider name must be a short lowercase slug")
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func ValidateOpenRouterRouting(in OpenRouterRouting) (OpenRouterRouting, error) {
	var out OpenRouterRouting
	var err error
	if out.Only, err = cleanProviderSlugs(in.Only); err != nil {
		return OpenRouterRouting{}, err
	}
	if out.Order, err = cleanProviderSlugs(in.Order); err != nil {
		return OpenRouterRouting{}, err
	}
	out.DataCollection = strings.ToLower(strings.TrimSpace(in.DataCollection))
	if out.DataCollection != "" && out.DataCollection != "deny" && out.DataCollection != "allow" {
		return OpenRouterRouting{}, fmt.Errorf("engines: data_collection must be deny or allow")
	}
	if in.ZDR != nil {
		v := *in.ZDR
		out.ZDR = &v
	}
	if in.AllowFallbacks != nil {
		v := *in.AllowFallbacks
		out.AllowFallbacks = &v
	}
	return out, nil
}

func (r OpenRouterRouting) Empty() bool {
	return len(r.Only) == 0 && len(r.Order) == 0 && r.ZDR == nil && r.DataCollection == "" && r.AllowFallbacks == nil
}

func StrictUSZDRPreset(only []string) OpenRouterRouting {
	zdr := true
	fallbacks := false
	slugs, _ := cleanProviderSlugs(only)
	return OpenRouterRouting{Only: slugs, ZDR: &zdr, DataCollection: "deny", AllowFallbacks: &fallbacks}
}

func WithOpenRouterRouting(ctx context.Context, routing OpenRouterRouting) context.Context {
	return context.WithValue(ctx, openRouterCtxKey{}, routing)
}

func openRouterRoutingFrom(ctx context.Context) OpenRouterRouting {
	if ctx == nil {
		return OpenRouterRouting{}
	}
	if r, ok := ctx.Value(openRouterCtxKey{}).(OpenRouterRouting); ok {
		return r
	}
	return OpenRouterRouting{}
}

// ApplyOpenRouterProvider injects the provider object when routing is set.
func ApplyOpenRouterProvider(body []byte, routing OpenRouterRouting) ([]byte, error) {
	if routing.Empty() {
		return body, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, errors.New("engines: chat body is not JSON")
	}
	prov := map[string]any{}
	if len(routing.Only) > 0 {
		prov["only"] = routing.Only
	}
	if len(routing.Order) > 0 {
		prov["order"] = routing.Order
	}
	if routing.ZDR != nil {
		prov["zdr"] = *routing.ZDR
	}
	if routing.DataCollection != "" {
		prov["data_collection"] = routing.DataCollection
	}
	if routing.AllowFallbacks != nil {
		prov["allow_fallbacks"] = *routing.AllowFallbacks
	}
	obj["provider"] = prov
	return json.Marshal(obj)
}

func applyOpenRouterHeaders(set func(string, string)) {
	set("HTTP-Referer", "https://handyswarm.invalid")
	set("X-Title", "HandySwarm")
}
