package exittest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/projection"
)

// Exit 3.9: the creation goes through POST /v1/entries, commits without waiting for the GUI, and the response carries
// the fold position the set B writer compares with. The node socket runs the production commit path (G2-47 serve
// wiring): api.NewCommitter with admission, fold, authority log append and projection apply.
func TestG2Exit_AgentCreationOverTheSocketReturnsItsFoldPos(t *testing.T) {
	if !api.Supported() {
		t.Skip("peer credentials are unsupported on this platform")
	}
	const owner = "owner-exit-1"
	_, k1 := sheetKeys(t, 0x11, 1)
	g := genesisFor(t, owner, k1)
	create := byOwner(t, 2, fold.KindPrincipalCreate, fold.PrincipalCreateBody{
		ID: "agent-exit-1", AccountType: fold.AccountAgent, Rank: fold.RankAgent, DisplayNameOpaque: "Helper Agent",
	}, g)
	want, ok := foldAll(t, g, create).PosOf(hashOf(t, create))
	if !ok || want == 0 {
		t.Fatalf("no reference fold position: %d %v", want, ok)
	}

	stateDir, err := os.MkdirTemp("", "exit")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(stateDir) })
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	log, err := authlog.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	if _, err := log.Append(g); err != nil {
		t.Fatal(err)
	}
	proj, err := projection.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proj.Close() })
	nodeKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x4e}, ed25519.SeedSize))
	committer, err := api.NewCommitter(api.CommitterConfig{Log: log, Verifier: sheetVerifier{}, Projection: proj,
		Admitter: &authlog.Admitter{Log: log, NodeKey: nodeKey, Node: hex.EncodeToString(nodeKey.Public().(ed25519.PublicKey))}})
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(stateDir, "run", "n.sock")
	node, err := api.New(api.Config{StateDir: stateDir, Socket: socket, AllowUIDs: []uint32{uint32(os.Getuid())}, OwnerID: owner,
		Committer: committer})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { node.Close() })
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal(create)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
	res, err := client.Post("http://node/v1/entries", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var got struct {
		EntryHash string `json:"entry_hash"`
		FoldPos   uint64 `json:"fold_pos"`
	}
	if err := json.NewDecoder(res.Body).Decode(&got); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/entries: %d %v", res.StatusCode, err)
	}
	if got.EntryHash != hashOf(t, create) || got.FoldPos != want {
		t.Fatalf("commit answered %+v, want hash %s at fold position %d", got, hashOf(t, create), want)
	}
	if committer.State().Principals["agent-exit-1"] == nil {
		t.Fatal("the committed creation is not in the node's fold")
	}
	if p := committer.Pos(); p < want {
		t.Fatalf("the node's fold is at %d, before the creation at %d", p, want)
	}
}
