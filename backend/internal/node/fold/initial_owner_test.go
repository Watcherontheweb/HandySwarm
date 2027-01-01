package fold

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/grant"
)

func autoInitGenesis(t *testing.T, credID string) (entry.Entry, string, ed25519.PrivateKey, string) {
	t.Helper()
	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeHex := hex.EncodeToString(nodePub)
	sheetPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g, err := genesis.Build(genesis.Body{
		Household:       "0123456789abcdef0123456789abcdef",
		Owner:           genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: credID, PubCOSE: []byte{0xa1, 0x01, 0x01}, Alg: -8},
		FirstNode:       genesis.NodeRef{Key: nodeHex, Tier: genesis.TierTrusted},
		Quorum:          []string{nodeHex},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: sheetPub, AgeRecipient: []byte("age1example")},
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := entry.Hash(g)
	if err != nil {
		t.Fatal(err)
	}
	return g, h, nodePriv, nodeHex
}

func makeInitialOwnerAdd(t *testing.T, hh, genHash, principal, credID, nodeHex string, nodePriv ed25519.PrivateKey) entry.Entry {
	t.Helper()
	body, err := json.Marshal(CredentialAddBody{
		CredentialID: credID,
		Principal:    principal,
		PubCOSE:      []byte{0xa1, 0x01, 0x02},
		Alg:          -7,
		Device:       nodeHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	self := entry.Signer{Kind: entry.SignerCredential, ID: credID}
	e := entry.Entry{
		V: 1, Kind: KindCredentialAdd, Household: hh,
		Signer: self, SignerSeq: 1, Parents: []string{genHash}, Body: body,
		Signatures: []entry.Signature{{Signer: self, Alg: "webauthn", Sig: []byte{1}}},
	}
	if nodePriv != nil {
		if err := entry.SignEd25519(&e, entry.Signer{Kind: entry.SignerNode, ID: nodeHex}, nodePriv); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func TestInitialOwnerCredentialBootstrapAndGrantIssue(t *testing.T) {
	for _, tc := range []struct {
		name   string
		credID string
	}{
		{name: "auto_init_prefix", credID: AutoInitCredentialPrefix + "abc123"},
		{name: "legacy_16_byte_id", credID: base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, gh, nodePriv, nodeHex := autoInitGenesis(t, tc.credID)
			RegisterNodeKey(nodeHex, nodePriv.Public().(ed25519.PublicKey))
			f := NewFolder(allowAllVerifier{})
			if _, err := f.Add(g); err != nil {
				t.Fatal(err)
			}
			st := f.State()
			if !st.InitialOwnerCredentialAllowed(nodeHex) {
				t.Fatal("expected InitialOwnerCredentialAllowed to be true on fresh auto-init")
			}
			if !st.InitialSheetEnrollmentAllowed(nodeHex) {
				t.Fatal("expected InitialSheetEnrollmentAllowed to be true on fresh auto-init")
			}

			add := makeInitialOwnerAdd(t, g.Household, gh, "u-owner", "pk-real-1", nodeHex, nodePriv)
			addHash, err := entry.Hash(add)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Add(add); err != nil {
				t.Fatalf("initial owner credential.add failed: %v", err)
			}
			st = f.State()
			if st.InitialOwnerCredentialAllowed(nodeHex) {
				t.Fatal("expected InitialOwnerCredentialAllowed to be false after one-time bootstrap")
			}
			if !st.InitialSheetEnrollmentAllowed(nodeHex) {
				t.Fatal("expected InitialSheetEnrollmentAllowed to remain true before backup key rotation")
			}
			if c := st.Credentials[tc.credID]; c == nil || c.Status != CredRevoked {
				t.Fatalf("expected auto-init credential revoked, got %+v", c)
			}
			if c := st.Credentials["pk-real-1"]; c == nil || c.Status != CredActive || c.Principal != "u-owner" {
				t.Fatalf("expected active credential for u-owner, got %+v", c)
			}
			if d := st.Devices[nodeHex]; d == nil || d.Tier != devTierPersonal || d.Principal != "u-owner" {
				t.Fatalf("expected personal device for u-owner, got %+v", d)
			}

			// Second attempt must be refused.
			add2 := makeInitialOwnerAdd(t, g.Household, addHash, "u-attacker", "pk-evil", nodeHex, nodePriv)
			h2, _ := entry.Hash(add2)
			if _, err := f.Add(add2); err != nil {
				t.Fatal(err)
			}
			if _, rejected := f.State().Rejected[h2]; !rejected {
				t.Fatal("second initial owner credential.add must be rejected")
			}

			// grant.issue signed by u-owner's real credential with node ClientRecord must fold cleanly.
			sc, err := (grant.Scope{
				ExpiresAtMs: 2000, MaxCalls: 1,
				ToolCall: &grant.ToolScope{Tool: "write_file", Argv: []string{"a.txt"}, Root: "/ws", Option: "once"},
			}).Canonical()
			if err != nil {
				t.Fatal(err)
			}
			gb, _ := json.Marshal(GrantIssueBody{
				ID: "g-1", ActingFor: "u-owner", Scope: sc, ExpiresAtMs: 2000, ClaimedMs: 1000,
			})
			signer := entry.Signer{Kind: entry.SignerCredential, ID: "pk-real-1"}
			ge := entry.Entry{
				V: 1, Kind: KindGrantIssue, Household: g.Household,
				Signer: signer, SignerSeq: 2, PrevSignerHash: addHash, Parents: []string{addHash}, Body: gb,
				Signatures: []entry.Signature{{Signer: signer, Alg: "webauthn", Sig: []byte{1}}},
			}
			if err := SignClientRecord(&ge, ClientRecord{ClientNode: nodeHex, Tier: "personal", Principal: "u-owner"}, nodePriv); err != nil {
				t.Fatal(err)
			}
			gh2, _ := entry.Hash(ge)
			if _, err := f.Add(ge); err != nil {
				t.Fatal(err)
			}
			if reason, bad := f.State().Rejected[gh2]; bad {
				t.Fatalf("grant.issue rejected after bootstrap: %s", reason)
			}
			if f.State().Grants["g-1"] == nil {
				t.Fatal("expected grant g-1 in fold state")
			}
		})
	}
}

func TestInitialOwnerCredentialAttacksRefused(t *testing.T) {
	g, gh, nodePriv, nodeHex := autoInitGenesis(t, AutoInitCredentialPrefix+"atk")
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)

	// Attack 1: wrong node key signature.
	t.Run("wrong_node_key", func(t *testing.T) {
		f := NewFolder(allowAllVerifier{})
		_, _ = f.Add(g)
		add := makeInitialOwnerAdd(t, g.Household, gh, "u-owner", "pk-1", nodeHex, wrongPriv)
		h, _ := entry.Hash(add)
		_, _ = f.Add(add)
		if _, bad := f.State().Rejected[h]; !bad {
			t.Fatal("wrong node key must be rejected")
		}
	})

	// Attack 2: missing node signature falls through to normal credential.add and fails unknown principal.
	t.Run("missing_node_sig", func(t *testing.T) {
		f := NewFolder(allowAllVerifier{})
		_, _ = f.Add(g)
		add := makeInitialOwnerAdd(t, g.Household, gh, "u-owner", "pk-1", nodeHex, nil)
		h, _ := entry.Hash(add)
		_, _ = f.Add(add)
		if _, bad := f.State().Rejected[h]; !bad {
			t.Fatal("missing node signature must be rejected")
		}
	})

	// Attack 3: manual genesis (owner != "owner-1") refuses initial owner bootstrap.
	t.Run("manual_genesis_refused", func(t *testing.T) {
		nodePub, nPriv, _ := ed25519.GenerateKey(rand.Reader)
		nHex := hex.EncodeToString(nodePub)
		sheetPub, _, _ := ed25519.GenerateKey(rand.Reader)
		mg, err := genesis.Build(genesis.Body{
			Household:       "fedcba9876543210fedcba9876543210",
			Owner:           genesis.Principal{ID: "owner"},
			OwnerCredential: genesis.Credential{ID: "cred-real", PubCOSE: []byte{0xa1, 0x01, 0x01}, Alg: -7},
			FirstNode:       genesis.NodeRef{Key: nHex, Tier: genesis.TierTrusted},
			Quorum:          []string{nHex},
			Policy:          genesis.DefaultPolicy(),
			Mode:            genesis.ModeSolo,
			Sheet:           genesis.SheetRef{Generation: 1, SignPub: sheetPub, AgeRecipient: []byte("age1example")},
		})
		if err != nil {
			t.Fatal(err)
		}
		mgh, _ := entry.Hash(mg)
		f := NewFolder(allowAllVerifier{})
		_, _ = f.Add(mg)
		if f.State().InitialOwnerCredentialAllowed(nHex) {
			t.Fatal("manual genesis must not allow initial owner credential bootstrap")
		}
		add := makeInitialOwnerAdd(t, mg.Household, mgh, "u-evil", "pk-evil", nHex, nPriv)
		h, _ := entry.Hash(add)
		_, _ = f.Add(add)
		if _, bad := f.State().Rejected[h]; !bad {
			t.Fatal("manual genesis must reject co-signed credential.add")
		}
	})

	// Attack 4: extra signature by a third key must be rejected.
	t.Run("extra_signature_refused", func(t *testing.T) {
		f := NewFolder(allowAllVerifier{})
		_, _ = f.Add(g)
		add := makeInitialOwnerAdd(t, g.Household, gh, "u-owner", "pk-1", nodeHex, nodePriv)
		add.Signatures = append(add.Signatures, entry.Signature{Signer: entry.Signer{Kind: entry.SignerCredential, ID: "other"}, Sig: []byte{2}})
		h, _ := entry.Hash(add)
		_, _ = f.Add(add)
		if _, bad := f.State().Rejected[h]; !bad {
			t.Fatal("extra signature must be rejected")
		}
	})
	_ = errors.New
}

func TestInitialOwnerCredential_RefusedWhenPairedWithSecondNode(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	nodeKeyHex := hex.EncodeToString(pub)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	node2Hex := hex.EncodeToString(pub2)

	st := &State{
		Genesis:    "gen-1",
		Mode:       genesis.ModeSolo,
		Owner:      "owner-1",
		Quorum:     []string{nodeKeyHex},
		Nodes:      map[string]*Node{
			nodeKeyHex: {EnrolledIn: "gen-1", Tier: TierTrusted},
			node2Hex:   {EnrolledIn: "entry-2", Tier: TierTrusted},
		},
		Devices:    map[string]*Device{},
		Principals: map[string]*Principal{"owner-1": {ID: "owner-1", Rank: RankAdmin}},
		Credentials: map[string]*Credential{
			"auto-init-01020304": {ID: "auto-init-01020304", Principal: "owner-1", AddedBy: "gen-1", Alg: -8, Status: CredActive},
		},
	}
	if st.InitialOwnerCredentialAllowed(nodeKeyHex) {
		t.Fatal("InitialOwnerCredentialAllowed must be false once paired with a second node")
	}

	// Single node in ModeSolo IS allowed...
	delete(st.Nodes, node2Hex)
	if !st.InitialOwnerCredentialAllowed(nodeKeyHex) {
		t.Fatal("sanity check: single-node auto-init solo household should be allowed")
	}

	// ...but refused outside ModeSolo (e.g. family/team household).
	st.Mode = "family"
	if st.InitialOwnerCredentialAllowed(nodeKeyHex) {
		t.Fatal("InitialOwnerCredentialAllowed must be false outside ModeSolo")
	}
}
