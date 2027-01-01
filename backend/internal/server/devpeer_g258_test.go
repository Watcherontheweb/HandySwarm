//go:build devnode

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDevLoopbackPeer(t *testing.T) {
	srv := New(Options{})
	defer srv.Close()

	peer := Peer{NodeID: "dev-node-1"}
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := peerFrom(r)
		if !ok {
			writeErr(w, http.StatusInternalServerError, "no peer")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"node_id": p.NodeID})
	})
	h := srv.DevLoopbackPeer(echo, peer)

	tests := []struct {
		name       string
		remoteAddr string
		xff        string
		wantStatus int
		wantNodeID string
	}{
		{"IPv4 loopback", "127.0.0.1:5000", "", http.StatusOK, "dev-node-1"},
		{"IPv6 loopback", "[::1]:5000", "", http.StatusOK, "dev-node-1"},
		{"non-loopback", "192.0.2.7:5000", "", http.StatusForbidden, ""},
		{"loopback with XFF", "127.0.0.1:5000", "1.2.3.4", http.StatusForbidden, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			req.RemoteAddr = tt.remoteAddr
			if tt.xff != "" {
				req.Header.Set("X-Forwarded-For", tt.xff)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", w.Code, tt.wantStatus)
			}
			if tt.wantNodeID != "" {
				var out map[string]string
				if err := json.NewDecoder(w.Body).Decode(&out); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if out["node_id"] != tt.wantNodeID {
					t.Errorf("node_id = %q, want %q", out["node_id"], tt.wantNodeID)
				}
			}
		})
	}
}
