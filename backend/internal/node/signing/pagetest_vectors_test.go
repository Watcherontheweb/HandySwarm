package signing

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/session"
)

// G3-FX13b: pagetest/vectors.json holds the vectors the Go tests pass to the
// signin and unlock page tests, so a plain node --test run in pagetest really
// tests. Synthetic values only. Regenerate with:
//
//	SKEIN_REGEN_PAGETEST_VECTORS=1 go test ./internal/node/signing -run TestG3FX13b_PagetestVectorsInSync

const fx13bVectorFile = "pagetest/vectors.json"

// fx13bCertVector is the certificate preimage signin.test.mjs decodes.
func fx13bCertVector() []byte {
	return session.CertPreimage(session.Certificate{SessionID: "sess-1", Principal: "owner-1", SessionPub: []byte("session-public-key-32-bytes-long"),
		Node: "node-a", ClientNode: "client-node-1", DeviceTier: "personal", PersonalTo: "owner-1", IssuedAtMs: 1700000000000, FoldPos: 42,
		Scope: []string{"content.read", "chat.turn"}})
}

// fx13bUnlockPreimage is the unlock preimage unlock.test.mjs decodes.
func fx13bUnlockPreimage() []byte {
	return session.UnlockPreimage("req_1", "nonce_1", "owner-1", "client-node-1", []byte("session-public-key-32-bytes-long"))
}

func fx13bVectors(t *testing.T) map[string]string {
	enc := base64.RawURLEncoding.EncodeToString
	pre := fx13bUnlockPreimage()
	return map[string]string{
		"SKEIN_CERT_VECTOR":      enc(fx13bCertVector()),
		"SKEIN_UNLOCK_VECTOR":    enc(pre),
		"SKEIN_UNLOCK_CHALLENGE": enc(session.UnlockChallenge(pre)),
		"SKEIN_LIMIT_VECTOR":     ulLimitVector(t),
	}
}

func TestG3FX13b_PagetestVectorsInSync(t *testing.T) {
	want, err := json.MarshalIndent(fx13bVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if os.Getenv("SKEIN_REGEN_PAGETEST_VECTORS") == "1" {
		if err := os.WriteFile(filepath.FromSlash(fx13bVectorFile), want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(filepath.FromSlash(fx13bVectorFile))
	if err != nil {
		t.Fatalf("read %s: %v (regenerate: SKEIN_REGEN_PAGETEST_VECTORS=1)", fx13bVectorFile, err)
	}
	if string(got) != string(want) {
		t.Fatalf("%s drifted from the Go vectors (regenerate: SKEIN_REGEN_PAGETEST_VECTORS=1)", fx13bVectorFile)
	}
}
