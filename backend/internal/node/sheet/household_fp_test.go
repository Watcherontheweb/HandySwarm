package sheet

import (
	"crypto/sha256"
	"testing"
)

func TestG2FX3_HouseholdFingerprintIsTheFirst8BytesOfTheDomainHash(t *testing.T) {
	for _, id := range []string{"00112233445566778899aabbccddeeff", "ffeeddccbbaa99887766554433221100", ""} {
		sum := sha256.Sum256(append([]byte("skein-household-fp-v1"), []byte(id)...))
		var want [8]byte
		copy(want[:], sum[:8])
		if got := HouseholdFingerprint(id); got != want {
			t.Errorf("HouseholdFingerprint(%q) = %x, want %x", id, got, want)
		}
	}
	if HouseholdFingerprint("00112233445566778899aabbccddeeff") == HouseholdFingerprint("ffeeddccbbaa99887766554433221100") {
		t.Error("two household ids gave the same fingerprint")
	}
	// the domain label separates it from the old genesis-hash fingerprint
	var h [32]byte
	copy(h[:], "00112233445566778899aabbccddeeff")
	if HouseholdFingerprint(string(h[:])) == GenesisFingerprint(h) {
		t.Error("the household fingerprint equals the genesis-hash fingerprint of the same bytes")
	}
}
