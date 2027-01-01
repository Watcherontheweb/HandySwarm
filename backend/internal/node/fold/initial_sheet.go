package fold

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

// AutoInitCredentialPrefix marks households whose first start created a
// disposable backup key that was never shown to anyone.
const AutoInitCredentialPrefix = "auto-init-"

// LegacyBackupWords marks an initial enrollment of a backup key created by an
// earlier version, whose words carry generation 1 and a random fingerprint.
const LegacyBackupWords = "legacy-first-run-backup-words"

// InitialSheetEnrollmentAllowed reports whether the first node may register
// the owner's first confirmed backup key. It is allowed only once, and only
// while the automatically created household is still a single local node with
// no owner passkey or device in its security log. Manually initialized
// households and every later rotation keep the existing authorization rules.
func (st *State) InitialSheetEnrollmentAllowed(node string) bool {
	if st == nil || st.Genesis == "" || st.Mode != genesis.ModeSolo || st.Owner != "owner-1" {
		return false
	}
	if st.Sheet.Generation != 1 || len(st.SheetHistory) != 0 || len(st.CoSheets) != 0 || st.RecoveryHead != "" {
		return false
	}
	if len(st.Nodes) != 1 || len(st.Devices) > 1 || len(st.Credentials) == 0 || len(st.Credentials) > 2 {
		return false
	}
	n := st.Nodes[node]
	if n == nil || n.EnrolledIn != st.Genesis || n.Status != "" || n.Tier != TierTrusted {
		return false
	}
	if len(st.Quorum) != 1 || st.Quorum[0] != node {
		return false
	}
	autoGenesis := false
	for _, c := range st.Credentials {
		if isAutoInitCredential(c, st.Owner, st.Genesis) {
			autoGenesis = true
			break
		}
	}
	return autoGenesis
}

func applyInitialSheet(st *State, e entry.Entry, hash string) ([]Event, error) {
	if e.Signer.Kind != entry.SignerNode || !st.InitialSheetEnrollmentAllowed(e.Signer.ID) {
		return nil, fmt.Errorf("%w: initial backup key enrollment is not available", ErrNotAuthorized)
	}
	var b SheetSpec
	if err := decodeStrict(e.Body, &b); err != nil {
		return nil, err
	}
	if err := st.validNextSheet(&b); err != nil {
		return nil, err
	}
	if len(b.Wraps) != 0 {
		var marker string
		if json.Unmarshal(b.Wraps, &marker) != nil || marker != LegacyBackupWords {
			return nil, fmt.Errorf("%w: initial backup key data", ErrInvalidBody)
		}
	}
	node := e.Signer
	sheetSigner := entry.Signer{Kind: entry.SignerSheet, ID: hex.EncodeToString(b.SignPub)}
	nodePub, err := hex.DecodeString(node.ID)
	if err != nil || len(nodePub) != ed25519.PublicKeySize {
		return nil, entry.ErrBadSignature
	}
	var nodeOK, sheetOK bool
	for _, sig := range e.Signatures {
		switch sig.Signer {
		case node:
			if entry.VerifyEd25519(e, sig, ed25519.PublicKey(nodePub)) == nil {
				nodeOK = true
			}
		case sheetSigner:
			if entry.VerifyEd25519(e, sig, ed25519.PublicKey(b.SignPub)) == nil {
				sheetOK = true
			}
		}
	}
	if !nodeOK || !sheetOK || bytes.Equal(b.SignPub, st.Sheet.SignPub) {
		return nil, entry.ErrBadSignature
	}
	st.advanceSheet(&b, SheetRevoked, hash)
	return []Event{{Kind: EventSheetRotated, Principal: st.Owner, Subject: genKey(b.Generation)}}, nil
}
