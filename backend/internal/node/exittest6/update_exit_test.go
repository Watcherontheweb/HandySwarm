package exittest6

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"skeinworks/shim/internal/node/update"
)

func releaseKeys() (update.KeySet, []ed25519.PrivateKey) {
	var ks update.KeySet
	var privs []ed25519.PrivateKey
	for i := 0; i < update.KeyCount; i++ {
		p := key("release-" + string(rune('a'+i)))
		privs = append(privs, p)
		ks.Keys[i] = p.Public().(ed25519.PublicKey)
	}
	return ks, privs
}

func TestG6Exit_ReleasePolicyTwoOfThree(t *testing.T) {
	ks, privs := releaseKeys()
	artifact := []byte("release artifact bytes")
	sum := sha256.Sum256(artifact)
	p := update.Payload{AppID: "app-a", Version: "1.2.0", OS: "linux", Arch: "amd64", SHA256: hex.EncodeToString(sum[:])}
	sign := func(idx ...int) []update.Signature {
		// The release signature preimage is reproduced by asking the package to
		// verify: signatures are made over the canonical payload with its domain.
		var out []update.Signature
		for _, i := range idx {
			out = append(out, update.Signature{KeyIndex: i, Sig: ed25519.Sign(privs[i], releaseBytes(t, p))})
		}
		return out
	}
	want := update.Platform{OS: "linux", Arch: "amd64"}
	if err := update.Verify(ks, p, sign(0, 1), bytes.NewReader(artifact), want, "1.0.0"); err != nil {
		t.Fatalf("2-of-3 refused: %v", err)
	}
	if err := update.Verify(ks, p, sign(2), bytes.NewReader(artifact), want, "1.0.0"); err == nil {
		t.Fatal("1-of-3 accepted")
	}
	if err := update.Verify(ks, p, sign(0, 0), bytes.NewReader(artifact), want, "1.0.0"); err == nil {
		t.Fatal("one key counted twice")
	}
	if err := update.Verify(ks, p, sign(0, 1), bytes.NewReader(artifact), update.Platform{OS: "linux", Arch: "arm64"}, "1.0.0"); err == nil {
		t.Fatal("cross-platform artifact accepted")
	}
	if err := update.Verify(ks, p, sign(0, 1), bytes.NewReader(artifact), want, "1.3.0"); err == nil {
		t.Fatal("downgrade below the floor accepted")
	}
	if err := update.Verify(ks, p, sign(0, 1), bytes.NewReader([]byte("other artifact")), want, "1.0.0"); err == nil {
		t.Fatal("artifact with another hash accepted")
	}
}

func TestG6Exit_VersionFloorRules(t *testing.T) {
	kinds := []string{update.ProbeKindSignIn, update.ProbeKindCheckpoint, update.ProbeKindTurn}
	five := []update.ProbeEvent{
		{Kind: update.ProbeKindSignIn, OK: true, Distinct: "a"},
		{Kind: update.ProbeKindCheckpoint, OK: true, Distinct: "b"},
		{Kind: update.ProbeKindTurn, OK: true, Distinct: "c"},
		{Kind: update.ProbeKindSignIn, OK: true, Distinct: "d"},
		{Kind: update.ProbeKindTurn, OK: true, Distinct: "e"},
	}
	solo := update.Roles{Kinds: kinds, Solo: true, QuorumSize: 1}
	if ok, why := update.FloorReady(five, solo); !ok {
		t.Fatalf("five distinct probes refused: %v", why)
	}
	if ok, _ := update.FloorReady(five[:4], solo); ok {
		t.Fatal("four probes passed")
	}
	dup := append([]update.ProbeEvent(nil), five...)
	dup[4].Distinct = "a"
	if ok, _ := update.FloorReady(dup, solo); ok {
		t.Fatal("a repeated event counted twice")
	}
	noSignIn := append([]update.ProbeEvent(nil), five...)
	noSignIn[0].Kind = update.ProbeKindTurn
	noSignIn[3].Kind = update.ProbeKindCheckpoint
	if ok, _ := update.FloorReady(noSignIn, solo); ok {
		t.Fatal("solo floor passed without a completed sign-in")
	}
	multi := update.Roles{Kinds: kinds, QuorumSize: 3, QuorumMajorityRound: true, ReachablePeers: 0}
	if ok, _ := update.FloorReady(five, multi); ok {
		t.Fatal("multi-member quorum passed with zero reachable peers")
	}
}
