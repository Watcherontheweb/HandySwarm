// Package inventory holds the hardware inventory record of one enrolled node.
//
// A Record is signed by the node key over the canonical JSON of every field
// except the signature itself. This slice takes values the caller supplies;
// hardware probes and live state are later slices. There is no network or file
// I/O here.
package inventory

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"

	"skeinworks/shim/internal/node/canon"
)

// Version is the only record version this slice accepts.
const Version = 1

// labelPrefix is the only allowed label shape: "model-host-" followed by
// digits. A real host name or address can never be stored as a label.
const labelPrefix = "model-host-"

// Record is the hardware inventory of one enrolled node.
type Record struct {
	V         int    `json:"v"`
	Node      string `json:"node"`
	Label     string `json:"label"`
	GPUClass  string `json:"gpu_class"`
	VRAMBytes int64  `json:"vram_bytes"`
	RAMBytes  int64  `json:"ram_bytes"`
	CPUCores  int    `json:"cpu_cores"`
	OSClass   string `json:"os_class"`
	Runtime   string `json:"runtime"`
	Sig       string `json:"sig"`
}

// signPayload mirrors Record without the signature field, so the canonical
// JSON that is signed covers every other field and nothing else.
type signPayload struct {
	V         int    `json:"v"`
	Node      string `json:"node"`
	Label     string `json:"label"`
	GPUClass  string `json:"gpu_class"`
	VRAMBytes int64  `json:"vram_bytes"`
	RAMBytes  int64  `json:"ram_bytes"`
	CPUCores  int    `json:"cpu_cores"`
	OSClass   string `json:"os_class"`
	Runtime   string `json:"runtime"`
}

func (r Record) payload() signPayload {
	return signPayload{
		V:         r.V,
		Node:      r.Node,
		Label:     r.Label,
		GPUClass:  r.GPUClass,
		VRAMBytes: r.VRAMBytes,
		RAMBytes:  r.RAMBytes,
		CPUCores:  r.CPUCores,
		OSClass:   r.OSClass,
		Runtime:   r.Runtime,
	}
}

// Sign validates r and returns a copy with Sig set to a base64url Ed25519
// signature by priv over the canonical JSON of every other field.
func Sign(r Record, priv ed25519.PrivateKey) (Record, error) {
	if err := validate(r); err != nil {
		return Record{}, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return Record{}, errors.New("inventory: bad private key size")
	}
	b, err := canon.Marshal(r.payload())
	if err != nil {
		return Record{}, err
	}
	r.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, b))
	return r, nil
}

// Verify checks that r is well formed, that its Node field is the hex of
// nodeKey, and that Sig is a valid Ed25519 signature by nodeKey over the
// canonical JSON of every other field.
func Verify(r Record, nodeKey ed25519.PublicKey) error {
	if err := validate(r); err != nil {
		return err
	}
	if r.Sig == "" {
		return errors.New("inventory: empty signature")
	}
	if len(nodeKey) != ed25519.PublicKeySize || hex.EncodeToString(nodeKey) != r.Node {
		return errors.New("inventory: node field does not match the verifying key")
	}
	b, err := canon.Marshal(r.payload())
	if err != nil {
		return err
	}
	sig, err := base64.RawURLEncoding.DecodeString(r.Sig)
	if err != nil {
		return errors.New("inventory: signature is not base64url")
	}
	if !ed25519.Verify(nodeKey, b, sig) {
		return errors.New("inventory: bad signature")
	}
	return nil
}

func validate(r Record) error {
	if r.V != Version {
		return errors.New("inventory: unsupported record version")
	}
	if r.Node == "" {
		return errors.New("inventory: empty node")
	}
	if r.Label == "" {
		return errors.New("inventory: empty label")
	}
	if !validLabel(r.Label) {
		return errors.New("inventory: label is not a generic model-host label")
	}
	if r.VRAMBytes < 0 {
		return errors.New("inventory: negative VRAM size")
	}
	if r.RAMBytes < 0 {
		return errors.New("inventory: negative RAM size")
	}
	if r.CPUCores < 0 {
		return errors.New("inventory: negative CPU core count")
	}
	return nil
}

func validLabel(s string) bool {
	if !strings.HasPrefix(s, labelPrefix) {
		return false
	}
	rest := s[len(labelPrefix):]
	if rest == "" {
		return false
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
