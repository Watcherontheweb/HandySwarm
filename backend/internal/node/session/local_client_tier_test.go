package session

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

type missingTier struct{}

func (missingTier) DeviceTier(string) (string, bool) { return "", false }

func TestLocalClientSkipsUnregisteredTier(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := NewSignIns(SignInsConfig{TierReg: missingTier{}, SigningHost: "node.example.test"})
	for _, tier := range []string{TierPersonal, TierShared} {
		if _, _, err := s.OpenSignIn(context.Background(), pub, "local-client", "browser-1", tier, "https://localhost:19961"); err != nil {
			t.Fatalf("local-client tier %s: %v", tier, err)
		}
	}
	if _, _, err := s.OpenSignIn(context.Background(), pub, "other-client", "browser-1", TierPersonal, "https://localhost:19961"); err == nil {
		t.Fatal("unregistered non-local client should still be refused")
	}
}
