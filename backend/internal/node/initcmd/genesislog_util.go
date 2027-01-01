package initcmd

import (
	"crypto/sha256"
	"encoding/json"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }

// bodyOf decodes the genesis body of e into b (built by genesis.Build, so it decodes).
func bodyOf(e entry.Entry, b *genesis.Body) genesis.Body {
	_ = json.Unmarshal(e.Body, b)
	return *b
}
