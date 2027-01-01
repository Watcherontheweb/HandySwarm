package fold

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

// g3NewJSONKeys are the JSON keys added in G3-01. None may appear in a state
// that never fills them.
var g3NewJSONKeys = []string{
	"quorum_change", "quorum_history", "ranks", "tenure", "released", "contested",
	"annotations", "owner_cards", "grants", "grant_usage", "set_b", "agent_hosts",
	"policy_params", "rollback_orders", "device_settings", "content_keys",
	"guardian_links", "minor_modes", "conversation_opens", "unverified_sheet",
	"export_seq", "set_b_import",
}

// g3AllKinds lists every kind constant in kinds_g3.go.
var g3AllKinds = []string{
	KindQuorumChange, KindQuorumAck, KindQuorumChangeWithdraw, KindQuorumTotalLoss,
	KindRankChange, KindModeSwitch, KindPeerApprove, KindCoownerRetire, KindChangeObjection,
	KindRecoveryOffer, KindRecoveryRegister, KindRecoveryBind, KindRecoveryWithdraw,
	KindRecoveryResolve, KindOwnershipResolve,
	KindGrantIssue, KindGrantUsageRollup,
	KindWorkspaceCreate, KindWorkspaceUpdate, KindWorkspaceDelete,
	KindMemberInvite, KindMemberUpdate, KindMemberRemove,
	KindRoleCreate, KindRoleUpdate, KindRoleDelete,
	KindRolePermissionSet, KindRolePermissionDel,
	KindChannelCreate, KindChannelUpdate, KindChannelDelete,
	KindChannelRecipientSet, KindChannelRecipientDel,
	KindChannelAgentSet, KindChannelAgentDel,
	KindAgentProfileSet, KindAgentProfileDel,
	KindAgentHostSet, KindPolicySet, KindRollbackOrder,
	KindDeviceBackgroundSet, KindDeviceQuitPolicySet,
	KindContentKeyGenerationStart, KindContentKeyPublish, KindContentKeyWrap,
	KindGuardianLink, KindGuardianUnlink, KindMinorModeSet, KindMinorConvert,
	KindConversationOpen, KindConversationRewrap,
	KindImportSetB, KindNodeReplace, KindAnnotationAdd,
}

// gate2KindMeanings maps every Gate 2 kind string to its meaning. A G3 kind
// whose value matches one of these must carry the same meaning (a reuse), not
// a different one.
var gate2KindMeanings = map[string]string{
	genesis.Kind:          "genesis",
	KindPrincipalCreate:   "principal.create",
	KindNodeEnrol:         "node.enrol",
	KindCredentialAdd:     "credential.add",
	KindCredentialApprove: "credential.approve",
	KindCredentialDecline: "credential.decline",
	KindCredentialRevoke:  "credential.revoke",
	KindPendingWithdraw:   "pending.withdraw",
	KindPendingSupersede:  "pending.supersede",
	KindPendingCleanup:    "pending.cleanup",
	KindGrantReduce:       "grant.reduce",
	KindGrantRevoke:       "grant.revoke",
	KindSheetRotate:       "sheet.rotate",
	KindSheetRecover:      "sheet.recover",
	KindFaultDuplicate:    "fault.duplicate",
	KindFaultCheckpoint:   "fault.checkpoint",
	KindSignerUnfreeze:    "signer.unfreeze",
	KindNodeUnquarantine:  "node.unquarantine",
	KindSessionIdleLimit:  "session.idle_limit",
	KindImportSetA:        "import.set_a",
	KindNodeReenrol:       "node.reenrol",
	"mode.switch":         "multi-user mode switch",
	"rank.change":         "multi-user rank change",
	"peer.approve":        "multi-user peer approval",
}

// g3ReuseMeanings maps a G3 kind value that reuses a Gate 2 kind to the Gate 2
// meaning it must keep.
var g3ReuseMeanings = map[string]string{
	KindRankChange:  "multi-user rank change",
	KindModeSwitch:  "multi-user mode switch",
	KindPeerApprove: "multi-user peer approval",
}

func TestG3FoldStateG3_GoldenHashesUnchanged(t *testing.T) {
	// A Gate 2 state built two independent ways must hash the same, and the
	// marshalled state must carry none of the G3 keys. The full Gate 2 fold
	// suite is run by the orchestrator; this is the explicit fixture.
	a := gate2FixtureState()
	b := gate2FixtureState()
	ha, err := a.Hash()
	if err != nil {
		t.Fatalf("hash a: %v", err)
	}
	hb, err := b.Hash()
	if err != nil {
		t.Fatalf("hash b: %v", err)
	}
	if ha != hb {
		t.Fatalf("golden fixture hashes differ: %s != %s", ha, hb)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, k := range g3NewJSONKeys {
		if strings.Contains(string(raw), `"`+k+`"`) {
			t.Errorf("Gate 2 fixture state carries G3 key %q", k)
		}
	}
}

func TestG3FoldStateG3_EmptyFieldsOmitted(t *testing.T) {
	fresh, err := json.Marshal(NewState())
	if err != nil {
		t.Fatalf("marshal fresh: %v", err)
	}
	for _, k := range g3NewJSONKeys {
		if strings.Contains(string(fresh), `"`+k+`"`) {
			t.Errorf("fresh NewState carries G3 key %q", k)
		}
	}
	fixture, err := json.Marshal(gate2FixtureState())
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	for _, k := range g3NewJSONKeys {
		if strings.Contains(string(fixture), `"`+k+`"`) {
			t.Errorf("Gate 2 fixture state carries G3 key %q", k)
		}
	}
}

func TestG3FoldStateG3_KindNamesUnique(t *testing.T) {
	seen := map[string]string{}
	for _, k := range g3AllKinds {
		if k == "" {
			t.Fatal("empty kind constant")
		}
		if prev, dup := seen[k]; dup {
			t.Fatalf("kind %q collides with %q", k, prev)
		}
		seen[k] = k
		if want, reuse := g3ReuseMeanings[k]; reuse {
			if got, ok := gate2KindMeanings[k]; !ok || got != want {
				t.Errorf("kind %q reuses Gate 2 kind %q but meanings differ: got %q want %q", k, k, got, want)
			}
		} else if _, clash := gate2KindMeanings[k]; clash {
			t.Errorf("kind %q collides with a Gate 2 kind of a different meaning", k)
		}
	}
}

// TestG3FoldStateG3_NoBehaviour checks that G3-01 registers nothing: state.go
// and kinds_g3.go hold no registerKind call, and every Gate 3 kind that no
// later slice has registered yet is refused with ErrUnknownKind. Kinds are
// registered by their owning slices (G3-17, G3-18, ...) and Gate 2 kinds
// reused by name keep whatever their owning slice gives them, so the probe
// skips registered kinds (G3-FX1: the first version of this test refused any
// registration and so broke every owning slice).
func TestG3FoldStateG3_NoBehaviour(t *testing.T) {
	for _, path := range []string{"state.go", "kinds_g3.go"} {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "registerKind(") {
			t.Errorf("%s registers a kind; applying belongs to the owning slice", path)
		}
	}
	st := NewState()
	st.Household = "household-fixture"
	st.Genesis = "genesis-fixture"
	// A folded genesis, so the probe entries below are not refused as a second
	// root and the kind lookup is what decides the answer.
	st.idx["genesis-fixture"] = 0
	st.deps["genesis-fixture"] = []string{}
	v := allowVerifier{}
	for _, kind := range g3AllKinds {
		if _, ok := kinds[kind]; ok {
			continue
		}
		if _, reuse := g3ReuseMeanings[kind]; reuse {
			t.Errorf("kind %q: reused Gate 2 kind is no longer registered", kind)
			continue
		}
		e := entry.Entry{
			V:         1,
			Kind:      kind,
			Household: "household-fixture",
			Signer:    entry.Signer{Kind: entry.SignerCredential, ID: "cred-1"},
			SignerSeq: 1,
			Parents:   []string{"genesis-fixture"},
			Body:      json.RawMessage("{}"),
		}
		if _, err := Apply(st, e, v); !errors.Is(err, ErrUnknownKind) {
			t.Errorf("kind %q: Apply returned %v, want ErrUnknownKind", kind, err)
		}
	}
}

func TestG3FoldStateG3_NoClockReads(t *testing.T) {
	for _, path := range []string{"state.go", "kinds_g3.go"} {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		for _, bad := range []string{"time.Now", "time.Sleep", "time.After", "time.Tick"} {
			if strings.Contains(string(src), bad) {
				t.Errorf("%s contains %q", path, bad)
			}
		}
	}
}

// gate2FixtureState builds a state with only Gate 2 fields set, the way a Gate
// 2 fold would leave it.
func gate2FixtureState() *State {
	st := NewState()
	st.Household = "household-fixture"
	st.Genesis = "genesis-fixture"
	st.Owner = "owner-1"
	st.Mode = "solo"
	st.Policy = genesis.DefaultPolicy()
	st.Quorum = []string{"node-a"}
	st.Sheet = genesis.SheetRef{Generation: 1}
	st.Principals["owner-1"] = &Principal{ID: "owner-1", AccountType: AccountHuman, Rank: RankOwner, CreatedIn: st.Genesis}
	st.Nodes["node-a"] = &Node{Key: "node-a", Tier: TierTrusted, EnrolledIn: st.Genesis}
	st.Credentials["cred-1"] = &Credential{ID: "cred-1", Principal: "owner-1", Status: CredActive, AddedBy: st.Genesis, ActivatedBy: st.Genesis}
	st.CreatedBy["owner-1"] = ""
	st.Pending["pend-1"] = &PendingChange{Entry: "pend-1", Kind: KindCredentialAdd, Author: "owner-1", AuthorCredential: "cred-1", Subject: "cred-2", Status: PendingOpen}
	st.Rejected["rej-1"] = "fixture"
	st.Applied = 3
	st.Devices["dev-1"] = &Device{ID: "dev-1", Node: "node-a", Principal: "owner-1", Tier: TierTrusted}
	st.Offers["offer-1"] = &Offer{ID: "offer-1", Account: "owner-1"}
	st.OfferSeq = 1
	st.RevokedSessions["sess-1"] = "rej-1"
	st.SessionsRevokedAt["owner-1"] = 2
	st.SheetHistory["1"] = &SheetGeneration{Generation: 1, Status: SheetActive, StartedIn: st.Genesis}
	st.RecoveryHead = "rec-1"
	st.RecoveryKeys["1/rec-0"] = []string{"rec-1"}
	st.DuplicatePairs["pair-1"] = &DuplicatePair{SignerKind: entry.SignerCredential, SignerID: "cred-1", SignerSeq: 1, Hashes: []string{"a", "b"}, Anchored: "a", RecordedIn: "rej-1"}
	st.CheckpointFaults["node-a/gap/1"] = &CheckpointFault{Node: "node-a", Reason: "gap", Seq: 1, RecordedIn: "rej-1"}
	st.Frozen["credential:cred-1"] = &Freeze{SignerKind: entry.SignerCredential, SignerID: "cred-1", AfterSeq: 1, Pair: "pair-1"}
	return st
}

type allowVerifier struct{}

func (allowVerifier) Authorize(*State, entry.Entry) error { return nil }
