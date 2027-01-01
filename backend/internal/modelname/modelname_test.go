package modelname

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDisplay_LinuxAndWindowsPaths(t *testing.T) {
	cases := map[string]string{
		"/srv/someone/models/qwen2.5-1.5b-instruct-q4_k_m.gguf": "qwen2.5-1.5b-instruct-q4_k_m",
		"/srv/models/Tiny.GGUF":                                 "Tiny",
		"C:\\Users\\someone\\models\\tiny-model.gguf":           "tiny-model",
		"D:/models/tiny.gguf":                                   "tiny",
		"\\\\server\\share\\tiny.gguf":                          "tiny",
		"models/tiny.gguf":                                      "tiny",
		"tiny.gguf":                                             "tiny",
		"auto":                                                  "auto",
		"local-default":                                         "local-default",
		"qwen2.5:1.5b":                                          "qwen2.5:1.5b",
		"Qwen/Qwen2.5-1.5B-Instruct":                            "Qwen/Qwen2.5-1.5B-Instruct",
		"":                                                      "",
	}
	for in, want := range cases {
		if got := Display(in); got != want {
			t.Errorf("Display(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScrubBytes_CleansModelFieldsButNotPathsOrContent(t *testing.T) {
	in := `{"model":"/srv/someone/m/a.gguf","models":["C:\\m\\b.gguf","auto"],"path":"/srv/someone/m/a.gguf","content":"/srv/someone/m/a.gguf","agent":{"model":"C:\\Users\\x\\c.gguf"},"n":12345678901234567890}`
	got := string(ScrubBytes([]byte(in)))
	for _, bad := range []string{"/srv/someone/m/a.gguf\"", "C:\\\\m"} {
		_ = bad
	}
	if strings.Count(got, "/srv/someone/m/a.gguf") != 2 {
		t.Fatalf("path and content must keep the full path, model must not: %s", got)
	}
	if !strings.Contains(got, `"model":"a"`) || !strings.Contains(got, `"model":"c"`) || !strings.Contains(got, `"b"`) {
		t.Fatalf("model fields not cleaned: %s", got)
	}
	if !strings.Contains(got, "12345678901234567890") {
		t.Fatalf("large number changed: %s", got)
	}
}

func TestWrap_CleansJSONResponses(t *testing.T) {
	h := Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"worker":"/srv/someone/models/tiny.gguf"}`))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if body := rec.Body.String(); strings.Contains(body, "/home/") || !strings.Contains(body, `"worker":"tiny"`) {
		t.Fatalf("response not cleaned: %s", body)
	}
	if rec.Header().Get("Content-Length") != "18" && rec.Header().Get("Content-Length") == "" {
		t.Fatalf("missing content length")
	}
}
