package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"

	"skeinworks/shim/internal/node/api"
	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/embedded"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/keystore"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/wauthn"
)

// ensureLocalStateInitialized auto-initializes a completely fresh/uninitialized
// state directory so `skein-node serve` works out of the box with zero terminal
// `init` step. If the directory already has any partial state (a node key,
// committed log entries, or a tailnet identity), it does nothing so partial or
// broken state directories continue to fail closed.
func ensureLocalStateInitialized(ctx context.Context, o serveOpts, driver embedded.Driver, clock func() int64, rnd io.Reader) (bool, error) {
	if _, ok := driver.Identity(); ok {
		return false, nil
	}
	if ks, err := keystore.Open(o.state); err == nil {
		if _, err := ks.LoadNodeKey(); err == nil {
			return false, nil
		}
	}
	if log, err := authlog.OpenWithClock(o.state, clock); err == nil {
		all, err := log.All()
		_ = log.Close()
		if err == nil && len(all) > 0 {
			return false, nil
		}
	}

	if err := os.MkdirAll(o.state, 0o700); err != nil {
		return false, fmt.Errorf("auto-init state dir: %w", err)
	}
	ks, err := keystore.Open(o.state)
	if err != nil {
		return false, fmt.Errorf("auto-init keystore: %w", err)
	}
	pub, err := ks.CreateNodeKey()
	if err != nil {
		return false, fmt.Errorf("auto-init node key: %w", err)
	}

	var householdBytes [16]byte
	if _, err := io.ReadFull(rnd, householdBytes[:]); err != nil {
		return false, fmt.Errorf("auto-init household id: %w", err)
	}
	householdID := hex.EncodeToString(householdBytes[:])

	ownerPub, ownerPriv, err := ed25519.GenerateKey(rnd)
	if err != nil {
		return false, fmt.Errorf("auto-init owner key: %w", err)
	}
	var credRaw [16]byte
	if _, err := io.ReadFull(rnd, credRaw[:]); err != nil {
		return false, fmt.Errorf("auto-init credential id: %w", err)
	}
	credID := fold.AutoInitCredentialPrefix + base64.RawURLEncoding.EncodeToString(credRaw[:])
	credCOSE := wauthn.MarshalKey(wauthn.Key{Alg: wauthn.AlgEdDSA, Pub: ownerPub})

	seedBytes, err := sheet.NewSeed(rnd)
	if err != nil {
		return false, fmt.Errorf("auto-init sheet seed: %w", err)
	}
	sheetKey, err := sheet.Derive(seedBytes, householdID, 1)
	if err != nil {
		return false, fmt.Errorf("auto-init sheet derive: %w", err)
	}

	nodeHex := hex.EncodeToString(pub)
	g, err := genesis.Build(genesis.Body{
		Household:       householdID,
		Owner:           genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: credID, PubCOSE: credCOSE, Alg: wauthn.AlgEdDSA},
		FirstNode:       genesis.NodeRef{Key: nodeHex, Tier: genesis.TierTrusted},
		Quorum:          []string{nodeHex},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: sheetKey.SignPub, AgeRecipient: sheetKey.Recipient},
	})
	if err != nil {
		return false, fmt.Errorf("auto-init genesis build: %w", err)
	}
	h, err := entry.Hash(g)
	if err != nil {
		return false, fmt.Errorf("auto-init genesis hash: %w", err)
	}

	origin := signingSchemeFor(o.signingHost) + "://" + o.signingHost
	rpID := o.signingHost
	if host, _, err := net.SplitHostPort(o.signingHost); err == nil {
		rpID = host
	}
	challenge := wauthn.Challenge(wauthn.EntrySign, []byte(h))
	cd := []byte(fmt.Sprintf(`{"type":"webauthn.get","challenge":%q,"origin":%q,"crossOrigin":false}`,
		base64.RawURLEncoding.EncodeToString(challenge), origin))
	rpHash := sha256.Sum256([]byte(rpID))
	ad := append(append([]byte{}, rpHash[:]...), wauthn.FlagUserPresent|wauthn.FlagUserVerified, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(ad[33:], 1)
	cdHash := sha256.Sum256(cd)
	sig := ed25519.Sign(ownerPriv, append(append([]byte{}, ad...), cdHash[:]...))
	ps, err := api.PasskeySignature(credID, cd, ad, sig)
	if err != nil {
		return false, fmt.Errorf("auto-init passkey sig: %w", err)
	}
	g.Signatures = append(g.Signatures, ps)
	if err := entry.SignEd25519(&g, entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(sheetKey.SignPub)}, sheetKey.SignPriv); err != nil {
		return false, fmt.Errorf("auto-init sheet sig: %w", err)
	}

	log, err := authlog.OpenWithClock(o.state, clock)
	if err != nil {
		return false, fmt.Errorf("auto-init authlog: %w", err)
	}
	if _, err := log.Append(g); err != nil {
		_ = log.Close()
		return false, fmt.Errorf("auto-init append genesis: %w", err)
	}
	_ = log.Close()

	if err := driver.Start(ctx, embedded.DriverConfig{Hostname: o.hostname, AuthKey: "local-auto-init"}); err != nil {
		return false, fmt.Errorf("auto-init driver join: %w", err)
	}
	return true, nil
}
