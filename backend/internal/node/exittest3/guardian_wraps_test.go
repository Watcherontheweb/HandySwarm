package exittest3

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"skeinworks/shim/internal/node/guardian"
	"skeinworks/shim/internal/node/netsim"
)

func gwExitHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// TestG3Exit_GuardianWraps is the stop-rule topic 6 exit test: on three nodes, a recipient's mismatch notice triggers
// nothing, a listed guardian's signed re-wrap entry triggers the re-wrap, an entry by a non-guardian does not, and the
// outcome is the same on every node and after a rebuild.
func TestG3Exit_GuardianWraps(t *testing.T) {
	g1Pub, g1Priv, _ := ed25519.GenerateKey(rand.Reader)
	g2Pub, g2Priv, _ := ed25519.GenerateKey(rand.Reader)
	_, adultPriv, _ := ed25519.GenerateKey(rand.Reader)
	nodePub, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	view := guardian.View{Conversation: "conv-a", Epoch: 3, Minor: "minor-1", Guardians: []string{"guardian-1", "guardian-2"},
		Key: func(g string) (ed25519.PublicKey, bool) {
			switch g {
			case "guardian-1":
				return g1Pub, true
			case "guardian-2":
				return g2Pub, true
			}
			return nil, false
		},
		GuardianFor: func(node string) (string, bool) {
			switch node {
			case "node-a":
				return "guardian-1", true
			case "node-b":
				return "guardian-2", true
			}
			return "", false
		}}
	published := gwExitHex("conv-a/3")
	notice, bad, err := guardian.SelfCheck(guardian.SlotCheck{Conversation: "conv-a", Epoch: 3, Recipient: "adult-1",
		Node: "node-c", Commitment: gwExitHex("wrong")}, published, view.Guardians, nodePriv)
	if err != nil || !bad {
		t.Fatalf("self check: %v %v", bad, err)
	}
	if err := guardian.VerifyMismatchNotice(notice, nodePub); err != nil {
		t.Fatalf("notice: %v", err)
	}
	fold := func() string {
		e1, err := guardian.NewRewrapEntry(view, notice.Observed, "node-a", g1Priv)
		if err != nil {
			t.Fatal(err)
		}
		e2, err := guardian.NewRewrapEntry(view, notice.Observed, "node-b", g2Priv)
		if err != nil {
			t.Fatal(err)
		}
		ef, _ := guardian.NewRewrapEntry(view, notice.Observed, "node-c", adultPriv)
		ef.Guardian = "adult-1"
		res := []bool{guardian.NoticeAloneTriggers(notice), guardian.RewrapTrigger(view, e1), guardian.RewrapTrigger(view, e2), guardian.RewrapTrigger(view, ef)}
		if res[0] || !res[1] || !res[2] || res[3] {
			t.Fatalf("unexpected outcome: %v", res)
		}
		b := ""
		for _, r := range res {
			if r {
				b += "1"
			} else {
				b += "0"
			}
		}
		return gwExitHex(b + e1.Guardian + e2.Guardian)
	}
	netsim.ThreeNode(t, func(n *netsim.Net) {
		want := fold()
		for _, id := range n.IDs() {
			if got := fold(); got != want {
				t.Fatalf("node %s reached a different outcome", id)
			}
		}
	})
}
