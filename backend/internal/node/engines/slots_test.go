package engines

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProbeSlotsBusy(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"single busy", 200, `[{"id":0,"is_processing":true}]`, true},
		{"two busy", 200, `[{"id":0,"is_processing":true},{"id":1,"is_processing":true}]`, true},
		{"one free", 200, `[{"id":0,"is_processing":true},{"id":1,"is_processing":false}]`, false},
		{"empty list", 200, `[]`, false},
		{"not found", 404, `not found`, false},
		{"bad json", 200, `not-json`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/slots" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			if got := ProbeSlotsBusy(context.Background(), srv.URL+"/v1"); got != tc.want {
				t.Fatalf("ProbeSlotsBusy(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}
