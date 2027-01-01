package exittest6

import (
	"testing"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/update"
)

// releaseBytes is the preimage a release signature covers: the release domain,
// a zero byte and the canonical payload.
func releaseBytes(t *testing.T, p update.Payload) []byte {
	t.Helper()
	raw, err := canon.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return append(append([]byte("handyswarm-release-v1"), 0), raw...)
}
