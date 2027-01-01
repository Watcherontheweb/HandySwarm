package engines

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOpenRouterProviderSerialization(t *testing.T) {
	zdr := true
	no := false
	body, err := ApplyOpenRouterProvider([]byte(`{"model":"deepseek/deepseek-chat","messages":[]}`), OpenRouterRouting{
		Only: []string{"fireworks"}, Order: []string{"together"}, ZDR: &zdr, DataCollection: "deny", AllowFallbacks: &no,
	})
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		t.Fatal(err)
	}
	prov, _ := obj["provider"].(map[string]any)
	if prov == nil {
		t.Fatalf("missing provider: %s", body)
	}
	if prov["zdr"] != true || prov["data_collection"] != "deny" || prov["allow_fallbacks"] != false {
		t.Fatalf("provider = %#v", prov)
	}
	plain, err := ApplyOpenRouterProvider([]byte(`{"model":"x"}`), OpenRouterRouting{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), "provider") {
		t.Fatalf("empty routing added provider: %s", plain)
	}
}

func TestOpenRouterStrictPinningAndValidation(t *testing.T) {
	preset := StrictUSZDRPreset([]string{" Fireworks ", "TOGETHER", "deepinfra", "fireworks"})
	if preset.ZDR == nil || !*preset.ZDR || preset.DataCollection != "deny" || preset.AllowFallbacks == nil || *preset.AllowFallbacks {
		t.Fatalf("preset = %#v", preset)
	}
	if strings.Join(preset.Only, ",") != "fireworks,together,deepinfra" {
		t.Fatalf("only = %v", preset.Only)
	}
	if _, err := ValidateOpenRouterRouting(OpenRouterRouting{DataCollection: "sometimes"}); err == nil {
		t.Fatal("expected data_collection rejection")
	}
	got, err := ValidateOpenRouterRouting(OpenRouterRouting{Only: []string{" DeepInfra "}, DataCollection: " DENY "})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Only) != 1 || got.Only[0] != "deepinfra" || got.DataCollection != "deny" {
		t.Fatalf("normalized = %#v", got)
	}
	if _, err := ValidateOpenRouterRouting(OpenRouterRouting{Only: []string{"bad slug!"}}); err == nil {
		t.Fatal("expected slug rejection")
	}
}

func TestOpenRouterKeyRedaction(t *testing.T) {
	const secret = "sk-or-test-secret-do-not-leak"
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	sel := IDOpenRouter
	route := StrictUSZDRPreset([]string{"fireworks"})
	if _, err := st.Update(Patch{Selected: &sel, APIKeys: map[string]string{IDOpenRouter: secret}, OpenRouter: &route}); err != nil {
		t.Fatal(err)
	}
	red := st.Get().Redacted()
	raw, _ := json.Marshal(red)
	if strings.Contains(string(raw), secret) || len(red.APIKeys) != 0 {
		t.Fatalf("redacted config leaked key: %s", raw)
	}
	if st.APIKeyFor(IDOpenRouter) != secret {
		t.Fatal("stored key missing")
	}
	if st.Get().OpenRouter.DataCollection != "deny" || st.Get().OpenRouter.AllowFallbacks == nil || *st.Get().OpenRouter.AllowFallbacks {
		t.Fatalf("saved routing = %#v", st.Get().OpenRouter)
	}
}
