package api

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// G2-54c: two projection rows on one node (a device and the device a sheet recovery added) are fed as one row, the
// active one first, so the mirror keyed by node id sees the same answer on every poll.
func TestG2API_FeedOneRowPerNodeActiveFirst(t *testing.T) {
	dir := t.TempDir()
	wr := seedProjection(t, dir)
	defer wr.Close()
	mustExec(t, wr, `INSERT INTO devices(node_id, principal, tier, tag, status, tailnet_id) VALUES
		('node-2','agent-1','core','','revoked','nTESTB2CNTRL'),
		('node-2','agent-2','core','','active','nTESTC3CNTRL'),
		('node-3','agent-1','core','','active','')`)
	srv, _ := New(Config{StateDir: dir, Socket: filepath.Join(dir, "n.sock")})
	defer srv.Close()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/feed?after=0", nil))
	var resp struct {
		Devices []map[string]string `json:"devices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range resp.Devices {
		got = append(got, d["node_id"]+"/"+d["status"]+"/"+d["tailnet_id"])
	}
	want := []string{"node-1/active/nTESTA1CNTRL", "node-2/active/nTESTC3CNTRL", "node-3/active/"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
