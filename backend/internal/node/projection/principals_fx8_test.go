package projection

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
)

type fx8AllowAll struct{}

func (fx8AllowAll) Authorize(*fold.State, entry.Entry) error { return nil }

const fx8Household = "00112233445566778899aabbccddeeff"

func fx8Key(tag byte) string {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize))
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

// fx8Folder folds a genesis owned by owner-fx8, an adult created by the owner and an agent created by that adult.
func fx8Folder(t *testing.T) (*fold.Folder, map[string]string) {
	t.Helper()
	sheet := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	g, err := genesis.Build(genesis.Body{
		Household:       fx8Household,
		Owner:           genesis.Principal{ID: "owner-fx8"},
		OwnerCredential: genesis.Credential{ID: "cred-owner", PubCOSE: bytes.Repeat([]byte{1}, 77), Alg: -7},
		FirstNode:       genesis.NodeRef{Key: fx8Key(0x4e), Tier: genesis.TierTrusted},
		Quorum:          []string{fx8Key(0x4e)},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: sheet, AgeRecipient: bytes.Repeat([]byte{7}, 32)},
	})
	if err != nil {
		t.Fatal(err)
	}
	hash := func(e entry.Entry) string {
		h, err := entry.Hash(e)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	signed := func(cred string, seq uint64, body fold.PrincipalCreateBody, parent entry.Entry) entry.Entry {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return entry.Entry{V: 1, Kind: fold.KindPrincipalCreate, Household: fx8Household,
			Signer: entry.Signer{Kind: entry.SignerCredential, ID: cred}, SignerSeq: seq,
			Parents: []string{hash(parent)}, Body: raw}
	}
	adult := signed("cred-owner", 2, fold.PrincipalCreateBody{ID: "adult-fx8", AccountType: fold.AccountHuman, Rank: fold.RankAdult, DisplayNameOpaque: "opaque-adult"}, g)
	f := fold.NewFolder(fx8AllowAll{})
	for _, e := range []entry.Entry{g, adult} {
		if _, err := f.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	agent := signed("cred-owner", 3, fold.PrincipalCreateBody{ID: "agent-fx8", AccountType: fold.AccountAgent, Rank: fold.RankAgent, DisplayNameOpaque: "opaque-agent"}, adult)
	if _, err := f.Add(agent); err != nil {
		t.Fatal(err)
	}
	if len(f.State().Rejected) != 0 {
		t.Fatalf("rejected: %v", f.State().Rejected)
	}
	return f, map[string]string{"owner-fx8": hash(g), "adult-fx8": hash(adult), "agent-fx8": hash(agent)}
}

// G2-FX8 (a): the principals table carries what the fold knows about each principal: its opaque display name, its
// creator and the fold position of its creation entry, not fixed placeholders.
func TestG2FX8_PrincipalRowsCarryTheFoldedFields(t *testing.T) {
	f, created := fx8Folder(t)
	st := f.State()
	db := openTestDB(t)
	if err := db.Apply(st, f.Pos()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for id, p := range st.Principals {
		var typ, rank, status, name, creator string
		var pos uint64
		if err := db.Reader().QueryRow("SELECT account_type, rank, status, display_name_opaque, creator, created_pos FROM principals WHERE id = ?", id).
			Scan(&typ, &rank, &status, &name, &creator, &pos); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		want, ok := st.PosOf(created[id])
		if !ok {
			t.Fatalf("%s: fixture has no position", id)
		}
		if typ != p.AccountType || rank != p.Rank || name != p.DisplayNameOpaque || creator != p.CreatedBy || pos != want {
			t.Errorf("%s: row (%s %s %q %q %d), want (%s %s %q %q %d)", id, typ, rank, name, creator, pos,
				p.AccountType, p.Rank, p.DisplayNameOpaque, p.CreatedBy, want)
		}
		if status != PrincipalActive {
			t.Errorf("%s: status %q", id, status)
		}
	}
	var name, creator string
	db.Reader().QueryRow("SELECT display_name_opaque, creator FROM principals WHERE id = 'agent-fx8'").Scan(&name, &creator)
	if name != "opaque-agent" || creator != "owner-fx8" {
		t.Fatalf("agent row: %q %q", name, creator)
	}
	var agentPos, adultPos uint64
	db.Reader().QueryRow("SELECT created_pos FROM principals WHERE id = 'agent-fx8'").Scan(&agentPos)
	db.Reader().QueryRow("SELECT created_pos FROM principals WHERE id = 'adult-fx8'").Scan(&adultPos)
	if adultPos == 0 || agentPos <= adultPos {
		t.Fatalf("creation positions adult %d agent %d", adultPos, agentPos)
	}
}

// G2-FX8 (a): the rows follow a refold, so a rebuild from the log gives the same hash as the live apply.
func TestG2FX8_PrincipalRowsAreDeterministic(t *testing.T) {
	f, _ := fx8Folder(t)
	a, b := openTestDB(t), openTestDB(t)
	if err := a.Apply(f.State(), f.Pos()); err != nil {
		t.Fatal(err)
	}
	if err := b.Apply(f.Rebuild(), f.Pos()); err != nil {
		t.Fatal(err)
	}
	var ha, hb string
	a.Reader().QueryRow("SELECT value FROM meta WHERE key='projection_hash'").Scan(&ha)
	b.Reader().QueryRow("SELECT value FROM meta WHERE key='projection_hash'").Scan(&hb)
	if ha == "" || ha != hb {
		t.Fatalf("hashes differ: %q %q", ha, hb)
	}
}
