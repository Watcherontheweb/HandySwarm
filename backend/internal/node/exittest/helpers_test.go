package exittest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/sheet"
)

// Synthetic fixtures only.
const (
	exHousehold = "0123456789abcdef0123456789abcdef"
	exOwnerCred = "cred-owner-genesis"
)

// detRand is a deterministic byte source: SHA-256 of a tag and a counter.
type detRand struct {
	tag byte
	ctr uint64
	buf []byte
}

func newRand(tag byte) *detRand { return &detRand{tag: tag} }

func (r *detRand) Read(p []byte) (int, error) {
	for i := range p {
		if len(r.buf) == 0 {
			var b [9]byte
			b[0] = r.tag
			binary.BigEndian.PutUint64(b[1:], r.ctr)
			r.ctr++
			s := sha256.Sum256(b[:])
			r.buf = s[:]
		}
		p[i] = r.buf[0]
		r.buf = r.buf[1:]
	}
	return len(p), nil
}

// sheetKeys makes a real sheet seed from tag and derives generation gen.
func sheetKeys(t *testing.T, tag byte, gen uint32) (*sheet.Seed, sheet.Keys) {
	t.Helper()
	seed, err := sheet.NewSeed(newRand(tag))
	if err != nil {
		t.Fatal(err)
	}
	k, err := sheet.Derive(seed, exHousehold, gen)
	if err != nil {
		t.Fatal(err)
	}
	return seed, k
}

func nodeKeyHex(tag byte) string {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize))
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

// genesisFor builds the genesis entry of a solo household whose owner is owner and whose sheet is k.
func genesisFor(t *testing.T, owner string, k sheet.Keys) entry.Entry {
	t.Helper()
	e, err := genesis.Build(genesis.Body{
		Household:       exHousehold,
		Owner:           genesis.Principal{ID: owner},
		OwnerCredential: genesis.Credential{ID: exOwnerCred, PubCOSE: bytes.Repeat([]byte{1}, 77), Alg: -7},
		FirstNode:       genesis.NodeRef{Key: nodeKeyHex(0x4e), Tier: genesis.TierTrusted},
		Quorum:          []string{nodeKeyHex(0x4e)},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: k.SignPub, AgeRecipient: k.Recipient},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func hashOf(t *testing.T, e entry.Entry) string {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// byOwner is an entry signed by the owner's genesis passkey (the assertion itself is not checked here; see
// sheetVerifier).
func byOwner(t *testing.T, seq uint64, kind string, body any, parents ...entry.Entry) entry.Entry {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var ps []string
	for _, p := range parents {
		ps = append(ps, hashOf(t, p))
	}
	return entry.Entry{
		V: 1, Kind: kind, Household: exHousehold,
		Signer:    entry.Signer{Kind: entry.SignerCredential, ID: exOwnerCred},
		SignerSeq: seq, Parents: ps, Body: raw,
	}
}

// bySheet is an entry signed for real by the sheet key priv.
func bySheet(t *testing.T, seq uint64, kind string, body any, priv ed25519.PrivateKey, parents ...entry.Entry) entry.Entry {
	t.Helper()
	e := byOwner(t, seq, kind, body, parents...)
	e.Signer = entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(priv.Public().(ed25519.PublicKey))}
	if err := entry.SignEd25519(&e, e.Signer, priv); err != nil {
		t.Fatal(err)
	}
	return e
}

// sheetVerifier checks every sheet signature for real. The production fold verifier (passkey assertions through
// wauthn) is not landed, so entries signed by a credential pass structurally; no test here depends on a passkey
// signature being checked.
type sheetVerifier struct{}

func (sheetVerifier) Authorize(_ *fold.State, e entry.Entry) error {
	if e.Signer.Kind != entry.SignerSheet {
		return nil
	}
	pub, err := hex.DecodeString(e.Signer.ID)
	if err != nil {
		return entry.ErrBadSignature
	}
	for _, s := range e.Signatures {
		if s.Signer == e.Signer && entry.VerifyEd25519(e, s, ed25519.PublicKey(pub)) == nil {
			return nil
		}
	}
	return entry.ErrBadSignature
}

func foldAll(t *testing.T, es ...entry.Entry) *fold.Folder {
	t.Helper()
	f := fold.NewFolder(sheetVerifier{})
	for _, e := range es {
		if _, err := f.Add(e); err != nil {
			t.Fatalf("fold %s: %v", e.Kind, err)
		}
	}
	if n := len(f.State().Rejected); n != 0 {
		t.Fatalf("fold rejected %d entries: %v", n, f.State().Rejected)
	}
	return f
}
