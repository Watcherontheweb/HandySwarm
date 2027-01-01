package fold_test

import (
	"encoding/json"
	"testing"

	. "skeinworks/shim/internal/node/fold"
)

// Hashes taken from the fold at G2-21 (before G2-FX4). The new fields are
// omitted while they hold their zero value, so these must not change.
const (
	goldenSampleLogHash = "3c1fc5e76c1e1a624a0c3c9b3fe860b1c74c4f7f4798f0e9b33f20239fb72ab7"
	goldenEmptyHash     = "6ef35e78b378727e08e8b073467a724cf40197f9a9d5fe70c1b7b9b630a0052d"
)

func TestG2FoldFX4_GoldenHashesUnchanged(t *testing.T) {
	st, err := Fold(sampleLog(t), allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Hash(); got != goldenSampleLogHash {
		t.Fatalf("sample log hash changed: %s", got)
	}
	if got, _ := NewState().Hash(); got != goldenEmptyHash {
		t.Fatalf("empty state hash changed: %s", got)
	}
}

func TestG2FoldFX4_NewStateInitialisesMaps(t *testing.T) {
	st := NewState()
	if st.Devices == nil || st.Offers == nil || st.RevokedSessions == nil || st.SessionsRevokedAt == nil ||
		st.SheetHistory == nil || st.RecoveryKeys == nil || st.DuplicatePairs == nil ||
		st.CheckpointFaults == nil || st.Frozen == nil {
		t.Fatal("a new map field is nil in NewState")
	}
}

// folded returns a state with an owner, a node and a credential to mutate.
func folded(t *testing.T) *State {
	t.Helper()
	st, err := Fold(sampleLog(t), allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestG2FoldFX4_EveryNewFieldIsHashed(t *testing.T) {
	node := keyHex(0x4e)
	muts := map[string]func(st *State){
		// G2-22 devices
		"devices":              func(st *State) { st.Devices["d"] = &Device{} },
		"device.id":            func(st *State) { st.Devices["d"] = &Device{ID: "d"} },
		"device.node":          func(st *State) { st.Devices["d"] = &Device{Node: "n"} },
		"device.principal":     func(st *State) { st.Devices["d"] = &Device{Principal: "p"} },
		"device.tier":          func(st *State) { st.Devices["d"] = &Device{Tier: "shared"} },
		"device.tag":           func(st *State) { st.Devices["d"] = &Device{Tag: "t"} },
		"device.status":        func(st *State) { st.Devices["d"] = &Device{Status: "revoked"} },
		"device.registered_in": func(st *State) { st.Devices["d"] = &Device{RegisteredIn: "h"} },
		"device.promoted_in":   func(st *State) { st.Devices["d"] = &Device{PromotedIn: "h"} },
		"device.recovery":      func(st *State) { st.Devices["d"] = &Device{Recovery: true} },
		// G2-23 offers and sessions
		"offers":                 func(st *State) { st.Offers["o"] = &Offer{} },
		"offer.id":               func(st *State) { st.Offers["o"] = &Offer{ID: "o"} },
		"offer.account":          func(st *State) { st.Offers["o"] = &Offer{Account: "a"} },
		"offer.issuer":           func(st *State) { st.Offers["o"] = &Offer{Issuer: "i"} },
		"offer.issuer_cred":      func(st *State) { st.Offers["o"] = &Offer{IssuerCredential: "c"} },
		"offer.allowed_tiers":    func(st *State) { st.Offers["o"] = &Offer{AllowedTiers: []string{"shared"}} },
		"offer.device_count":     func(st *State) { st.Offers["o"] = &Offer{DeviceCount: 2} },
		"offer.replaces":         func(st *State) { st.Offers["o"] = &Offer{ReplacesOfferID: "x"} },
		"offer.code_hashes":      func(st *State) { st.Offers["o"] = &Offer{CodeHashes: []string{"ab"}} },
		"offer.issued_at":        func(st *State) { st.Offers["o"] = &Offer{IssuedAtMs: 5} },
		"offer.expires_at":       func(st *State) { st.Offers["o"] = &Offer{ExpiresAtMs: 5} },
		"offer.offer_seq":        func(st *State) { st.Offers["o"] = &Offer{OfferSeq: 5} },
		"offer.issued_in":        func(st *State) { st.Offers["o"] = &Offer{IssuedIn: "h"} },
		"offer.status":           func(st *State) { st.Offers["o"] = &Offer{Status: "revoked"} },
		"offer.ended_in":         func(st *State) { st.Offers["o"] = &Offer{EndedIn: "h"} },
		"offer.used":             func(st *State) { st.Offers["o"] = &Offer{Used: map[string]string{"ab": "h"}} },
		"offer.host_minted":      func(st *State) { st.Offers["o"] = &Offer{HostMinted: true} },
		"offer.countersigned_by": func(st *State) { st.Offers["o"] = &Offer{CountersignedBy: "c"} },
		"offer_seq":              func(st *State) { st.OfferSeq = 1 },
		"revoked_sessions":       func(st *State) { st.RevokedSessions["s"] = "h" },
		"sessions_revoked_at":    func(st *State) { st.SessionsRevokedAt["p"] = 3 },
		"principal.imported":     func(st *State) { st.Principals[ownerID].Imported = true },
		// G2-24 sheet
		"sheet_history":              func(st *State) { st.SheetHistory["1"] = &SheetGeneration{} },
		"sheetgen.generation":        func(st *State) { st.SheetHistory["1"] = &SheetGeneration{Generation: 1} },
		"sheetgen.sign_pub":          func(st *State) { st.SheetHistory["1"] = &SheetGeneration{SignPub: []byte{1}} },
		"sheetgen.age_recipient":     func(st *State) { st.SheetHistory["1"] = &SheetGeneration{AgeRecipient: []byte{1}} },
		"sheetgen.wraps":             func(st *State) { st.SheetHistory["1"] = &SheetGeneration{Wraps: json.RawMessage(`{"a":1}`)} },
		"sheetgen.status":            func(st *State) { st.SheetHistory["1"] = &SheetGeneration{Status: "retired"} },
		"sheetgen.started_in":        func(st *State) { st.SheetHistory["1"] = &SheetGeneration{StartedIn: "h"} },
		"sheetgen.retired_in":        func(st *State) { st.SheetHistory["1"] = &SheetGeneration{RetiredIn: "h"} },
		"recovery_head":              func(st *State) { st.RecoveryHead = "h" },
		"recovery_keys":              func(st *State) { st.RecoveryKeys["1/h"] = []string{"e"} },
		"credential.not_independent": func(st *State) { st.Credentials[ownerCred].NotIndependent = true },
		// G2-25 duplicates
		"duplicate_pairs":     func(st *State) { st.DuplicatePairs["k"] = &DuplicatePair{} },
		"pair.signer_kind":    func(st *State) { st.DuplicatePairs["k"] = &DuplicatePair{SignerKind: "credential"} },
		"pair.signer_id":      func(st *State) { st.DuplicatePairs["k"] = &DuplicatePair{SignerID: "c"} },
		"pair.signer_seq":     func(st *State) { st.DuplicatePairs["k"] = &DuplicatePair{SignerSeq: 2} },
		"pair.hashes":         func(st *State) { st.DuplicatePairs["k"] = &DuplicatePair{Hashes: []string{"a", "b"}} },
		"pair.anchored":       func(st *State) { st.DuplicatePairs["k"] = &DuplicatePair{Anchored: "a"} },
		"pair.recorded_in":    func(st *State) { st.DuplicatePairs["k"] = &DuplicatePair{RecordedIn: "h"} },
		"checkpoint_faults":   func(st *State) { st.CheckpointFaults["k"] = &CheckpointFault{} },
		"cpfault.node":        func(st *State) { st.CheckpointFaults["k"] = &CheckpointFault{Node: "n"} },
		"cpfault.reason":      func(st *State) { st.CheckpointFaults["k"] = &CheckpointFault{Reason: "gap"} },
		"cpfault.seq":         func(st *State) { st.CheckpointFaults["k"] = &CheckpointFault{Seq: 4} },
		"cpfault.recorded_in": func(st *State) { st.CheckpointFaults["k"] = &CheckpointFault{RecordedIn: "h"} },
		"frozen":              func(st *State) { st.Frozen["k"] = &Freeze{} },
		"freeze.signer_kind":  func(st *State) { st.Frozen["k"] = &Freeze{SignerKind: "credential"} },
		"freeze.signer_id":    func(st *State) { st.Frozen["k"] = &Freeze{SignerID: "c"} },
		"freeze.after_seq":    func(st *State) { st.Frozen["k"] = &Freeze{AfterSeq: 3} },
		"freeze.pair":         func(st *State) { st.Frozen["k"] = &Freeze{Pair: "p"} },
		"freeze.unfrozen_in":  func(st *State) { st.Frozen["k"] = &Freeze{UnfrozenIn: "h"} },
		// G2-25 and G2-29 nodes
		"node.status":      func(st *State) { st.Nodes[node].Status = NodeRetired },
		"node.retired_in":  func(st *State) { st.Nodes[node].RetiredIn = "h" },
		"node.replaced_by": func(st *State) { st.Nodes[node].ReplacedBy = "k" },
	}
	// Sub-field cases compare against a state holding the zero struct, so each
	// field on its own is shown to move the hash.
	zero := map[string]func(st *State){
		"device.":   func(st *State) { st.Devices["d"] = &Device{} },
		"offer.":    func(st *State) { st.Offers["o"] = &Offer{} },
		"sheetgen.": func(st *State) { st.SheetHistory["1"] = &SheetGeneration{} },
		"pair.":     func(st *State) { st.DuplicatePairs["k"] = &DuplicatePair{} },
		"cpfault.":  func(st *State) { st.CheckpointFaults["k"] = &CheckpointFault{} },
		"freeze.":   func(st *State) { st.Frozen["k"] = &Freeze{} },
	}
	for name, mut := range muts {
		base := folded(t)
		for prefix, z := range zero {
			if len(name) > len(prefix) && name[:len(prefix)] == prefix {
				z(base)
			}
		}
		before, err := base.Hash()
		if err != nil {
			t.Fatal(err)
		}
		mut(base)
		after, err := base.Hash()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if before == after {
			t.Errorf("field %s is not covered by State.Hash", name)
		}
	}
}
