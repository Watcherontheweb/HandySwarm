package workers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func propsServer(t *testing.T, slots, nctx int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/props" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"total_slots":                 slots,
			"default_generation_settings": map[string]any{"n_ctx": nctx},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSplitterBudgetFormula(t *testing.T) {
	cases := []struct{ reported, window, out int }{
		{0, 16384, 2048},
		{1024, 16384, 2048},
		{4096, 4096, 1024},
		{8192, 8192, 1024},
		{16384, 16384, 2048},
		{65536, 65536, 8192},
		{262144, 262144, 16384},
	}
	for _, c := range cases {
		b := BudgetForReported(c.reported)
		if b.Window != c.window || b.OutputReservation != c.out {
			t.Errorf("reported %d: got %d/%d want %d/%d", c.reported, b.Window, b.OutputReservation, c.window, c.out)
		}
	}
}

func TestChatBudgetUsesReportedPerLineContext(t *testing.T) {
	srv := propsServer(t, 4, 8192)
	ep := EngineEndpoint{Endpoint: srv.URL, Prefix: "/v1"}
	b := ChatContextBudget(context.Background(), ep)
	if !b.Known || b.Window != 8192 || b.OutputReservation != 1024 {
		t.Fatalf("budget = %+v, want known 8192/1024", b)
	}
	// The splitter's budget for the same report is identical.
	if sb := BudgetForReported(ProbeContextTokens(context.Background(), ep)); sb.Window != b.Window || sb.OutputReservation != b.OutputReservation {
		t.Fatalf("chat %+v differs from splitter %+v", b, sb)
	}
}

func TestChatBudgetFallsBackWhenUnknown(t *testing.T) {
	b := ChatContextBudget(context.Background(), EngineEndpoint{})
	if b.Known || b.Window != FallbackChatContextWindow || b.OutputReservation != 4096 {
		t.Fatalf("fallback budget = %+v", b)
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	b = ChatContextBudget(context.Background(), EngineEndpoint{Endpoint: srv.URL})
	if b.Known || b.Window != FallbackChatContextWindow {
		t.Fatalf("fallback budget = %+v", b)
	}
}

func TestLLMChatBudgetFollowsPinnedModel(t *testing.T) {
	def := propsServer(t, 1, 4096)
	pinned := propsServer(t, 1, 65536)
	l := NewLLM(func() EngineEndpoint { return EngineEndpoint{Endpoint: def.URL, Prefix: "/v1"} })
	l.SetPinnedResolver(func(m string) (EngineEndpoint, bool) {
		if m == "local-big" {
			return EngineEndpoint{Endpoint: pinned.URL, Prefix: "/v1"}, true
		}
		return EngineEndpoint{}, false
	})
	if b := l.ChatBudgetForModel(context.Background(), "auto"); b.Window != 4096 {
		t.Fatalf("auto budget = %+v", b)
	}
	if b := l.ChatBudgetForModel(context.Background(), "local-big"); b.Window != 65536 || b.OutputReservation != 8192 {
		t.Fatalf("pinned budget = %+v", b)
	}
}

func TestBudgetFromReported(t *testing.T) {
	b := BudgetFromReported(65536, 4096)
	if !b.Known || b.Window != 65536 || b.OutputReservation != 4096 {
		t.Fatalf("custom output reservation not honored: %+v", b)
	}
	b = BudgetFromReported(65536, 0)
	if !b.Known || b.Window != 65536 || b.OutputReservation != 8192 {
		t.Fatalf("derived output reservation wrong: %+v", b)
	}
	b = BudgetFromReported(0, 4096)
	if b.Known || b.Window != 16384 || b.OutputReservation != 2048 {
		t.Fatalf("unknown context fallback wrong: %+v", b)
	}
}

func TestSplitterBudgetForWorkerFallbackAndKnown(t *testing.T) {
	known := SplitterBudgetForWorker("worker-new", 131072, 16384)
	if !known.Known || known.Window != 131072 || known.OutputReservation != 16384 {
		t.Fatalf("known worker budget = %+v", known)
	}
	old := SplitterBudgetForWorker("worker-legacy-test", 0, 0)
	if old.Known || old.Window != 16384 || old.OutputReservation != 2048 {
		t.Fatalf("legacy worker fallback = %+v", old)
	}
}

func TestLLMChatBudgetFallsBackToRemotePeer(t *testing.T) {
	l := NewLLM(func() EngineEndpoint { return EngineEndpoint{} })
	l.SetPeerBudgetResolver(func(_ context.Context, preferred string) (ContextBudget, bool) {
		if preferred == "peer-big" || preferred == "auto" {
			return BudgetFromReported(131072, 16384), true
		}
		return ContextBudget{}, false
	})
	if b := l.ChatBudgetForModel(context.Background(), "auto"); !b.Known || b.Window != 131072 || b.OutputReservation != 16384 {
		t.Fatalf("remote peer auto budget = %+v", b)
	}
	// When local server reports its own context, local wins over remote peer.
	localSrv := propsServer(t, 1, 16384)
	l2 := NewLLM(func() EngineEndpoint { return EngineEndpoint{Endpoint: localSrv.URL, Prefix: "/v1"} })
	l2.SetPeerBudgetResolver(func(_ context.Context, _ string) (ContextBudget, bool) {
		return BudgetFromReported(131072, 16384), true
	})
	if b := l2.ChatBudgetForModel(context.Background(), "auto"); !b.Known || b.Window != 16384 || b.OutputReservation != 2048 {
		t.Fatalf("local server should win over remote peer: %+v", b)
	}
}
