package fold

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/keystore"
)

func isAutoInitCredential(c *Credential, owner, genesisHash string) bool {
	if c == nil || c.Principal != owner || c.AddedBy != genesisHash || c.Device != "" || c.Alg != -8 {
		return false
	}
	if strings.HasPrefix(c.ID, AutoInitCredentialPrefix) {
		return true
	}
	// Earlier automatic starts used a random 16-byte credential id. Manual
	// production initialization uses the owner principal "owner".
	raw, err := base64.RawURLEncoding.DecodeString(c.ID)
	return err == nil && len(raw) == 16
}

// InitialOwnerCredentialAllowed reports whether the first node may co-sign the
// one-time enrollment of the local owner's first real passkey and personal
// device. It is allowed only once, and only while an automatically initialized
// solo household still has only its disposable auto-init credential and no
// registered devices. Manually initialized households and every later passkey
// keep the existing authorization rules.
func (st *State) InitialOwnerCredentialAllowed(node string) bool {
	if st == nil || st.Genesis == "" || st.Mode != genesis.ModeSolo || st.Owner != "owner-1" {
		return false
	}
	if len(st.Nodes) != 1 || len(st.Devices) != 0 || len(st.Credentials) != 1 || len(st.Principals) != 1 {
		return false
	}
	n := st.Nodes[node]
	if n == nil || n.EnrolledIn != st.Genesis || n.Status != "" || n.Tier != TierTrusted {
		return false
	}
	if len(st.Quorum) != 1 || st.Quorum[0] != node {
		return false
	}
	for _, c := range st.Credentials {
		if c == nil || c.Status != CredActive {
			return false
		}
		return isAutoInitCredential(c, st.Owner, st.Genesis)
	}
	return false
}

func hasNodeSignature(e entry.Entry) bool {
	for _, s := range e.Signatures {
		if s.Signer.Kind == entry.SignerNode {
			return true
		}
	}
	return false
}

// applyInitialOwnerCredential applies the one-time co-signed credential.add
// that replaces the disposable auto-init credential with the local owner's real
// passkey and registers the genesis node as their personal device.
func applyInitialOwnerCredential(st *State, e entry.Entry, hash string, b CredentialAddBody) ([]Event, error) {
	self := entry.Signer{Kind: entry.SignerCredential, ID: b.CredentialID}
	if b.CredentialID == "" || e.Signer != self {
		return nil, fmt.Errorf("%w: credential.add is signed by the new credential itself", ErrNotAuthorized)
	}
	if b.Principal == "" || b.Device == "" {
		return nil, fmt.Errorf("%w: initial owner credential needs principal and device", ErrInvalidBody)
	}
	if len(b.PubCOSE) == 0 || !validAlg(b.Alg) {
		return nil, fmt.Errorf("%w: credential key or algorithm", ErrInvalidBody)
	}
	if _, exists := st.Credentials[b.CredentialID]; exists {
		return nil, fmt.Errorf("%w: credential id already exists", ErrConflict)
	}
	var nodeKeyHex string
	var selfOK, nodeOK bool
	for _, s := range e.Signatures {
		switch {
		case s.Signer == self:
			selfOK = true
		case s.Signer.Kind == entry.SignerNode && nodeKeyHex == "":
			nodeKeyHex = s.Signer.ID
			if !st.InitialOwnerCredentialAllowed(nodeKeyHex) {
				return nil, fmt.Errorf("%w: initial owner passkey enrollment is not available", ErrNotAuthorized)
			}
			nodePub, err := hex.DecodeString(nodeKeyHex)
			if err != nil || len(nodePub) != ed25519.PublicKeySize {
				return nil, entry.ErrBadSignature
			}
			if b.Device != nodeKeyHex && b.Device != keystore.NodeID(ed25519.PublicKey(nodePub)) {
				return nil, fmt.Errorf("%w: initial owner device does not match genesis node", ErrNotAuthorized)
			}
			if entry.VerifyEd25519(e, s, ed25519.PublicKey(nodePub)) == nil {
				nodeOK = true
			}
		default:
			return nil, fmt.Errorf("%w: credential.add carries a signature by another key", ErrNotAuthorized)
		}
	}
	if !selfOK || !nodeOK {
		return nil, entry.ErrBadSignature
	}

	events := []Event{}
	if st.Principals[b.Principal] == nil {
		st.Principals[b.Principal] = &Principal{
			ID:          b.Principal,
			AccountType: AccountHuman,
			Rank:        RankAdmin,
			CreatedBy:   st.Owner,
			CreatedIn:   hash,
		}
		st.CreatedBy[b.Principal] = st.Owner
		events = append(events, Event{Kind: EventPrincipalCreated, Principal: st.Owner, Subject: b.Principal})
	}
	// Revoke the disposable auto-init credential so this one-time path can never run again.
	for _, c := range st.Credentials {
		if isAutoInitCredential(c, st.Owner, st.Genesis) && c.Status == CredActive {
			c.Status = CredRevoked
		}
	}
	if st.Devices == nil {
		st.Devices = map[string]*Device{}
	}
	st.setNodeTier(st.nodeFor(b.Device), devTierPersonal)
	st.Devices[b.Device] = &Device{
		ID:           b.Device,
		Node:         b.Device,
		Principal:    b.Principal,
		Tier:         devTierPersonal,
		RegisteredIn: hash,
	}
	st.Credentials[b.CredentialID] = &Credential{
		ID:          b.CredentialID,
		Principal:   b.Principal,
		PubCOSE:     append([]byte(nil), b.PubCOSE...),
		Alg:         b.Alg,
		Device:      b.Device,
		Status:      CredActive,
		AddedBy:     hash,
		ActivatedBy: hash,
	}
	events = append(events,
		Event{Kind: EventDeviceRegistered, Principal: b.Principal, Subject: b.Device, Device: b.Device},
		Event{Kind: EventCredentialAdded, Principal: b.Principal, Subject: b.CredentialID, Device: b.Device},
		Event{Kind: EventChangeApproved, Principal: b.Principal, Subject: b.CredentialID, Device: b.Device},
	)
	return events, nil
}
