package fold_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fold/foldtest"
)

// testVerifier is a permissive verifier for tests: it authorises every entry.
type testVerifier struct{}

func (testVerifier) Authorize(*fold.State, entry.Entry) error { return nil }

func mustMarshal(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

// makeEntry builds and signs a non-genesis entry. seq varies the signer
// sequence so that entries with otherwise identical fields hash differently.
func makeEntry(t *testing.T, kind string, body any, signer entry.Signer, parents []string, seq uint64) entry.Entry {
	t.Helper()
	e := entry.Entry{
		V:         1,
		Kind:      kind,
		Household: household,
		Signer:    signer,
		SignerSeq: seq,
		Parents:   parents,
		Body:      mustMarshal(t, body),
		Admission: &entry.Admission{Node: firstNodeKey, Parents: parents},
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if err := entry.SignEd25519(&e, signer, priv); err != nil {
		t.Fatalf("sign entry: %v", err)
	}
	return e
}

func entryHash(t *testing.T, e entry.Entry) string {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatalf("hash entry: %v", err)
	}
	return h
}

// setupState folds the shared Gate 2 test genesis (fold_test.go) and returns
// the owner credential signer.
func setupState(t *testing.T) (*fold.State, entry.Signer) {
	t.Helper()
	st := fold.NewState()
	if _, err := fold.Apply(st, genesisEntry(t), testVerifier{}); err != nil {
		t.Fatalf("apply genesis: %v", err)
	}
	return st, entry.Signer{Kind: entry.SignerCredential, ID: ownerCred}
}

// firstNodeKey is the genesis first node (trusted) of the shared test genesis.
var firstNodeKey = keyHex(0x4e)

func createAgent(t *testing.T, st *fold.State, signer entry.Signer, id string) string {
	t.Helper()
	body := fold.PrincipalCreateBody{ID: id, AccountType: fold.AccountAgent, Rank: fold.RankAgent}
	e := makeEntry(t, fold.KindPrincipalCreate, body, signer, []string{st.Genesis}, 1)
	if _, err := fold.Apply(st, e, testVerifier{}); err != nil {
		t.Fatalf("apply agent create: %v", err)
	}
	return entryHash(t, e)
}

func TestG3FoldMisc_AgentHostSet(t *testing.T) {
	st, ownerSigner := setupState(t)
	agentHash := createAgent(t, st, ownerSigner, "agent-1")

	hostBody := fold.AgentHostSetBody{Agent: "agent-1", Node: firstNodeKey}
	hostEntry := makeEntry(t, fold.KindAgentHostSet, hostBody, ownerSigner, []string{agentHash}, 2)
	events, err := fold.Apply(st, hostEntry, testVerifier{})
	if err != nil {
		t.Fatalf("apply agent host set: %v", err)
	}
	if len(events) == 0 || events[0].Kind != fold.EventAgentHostSet {
		t.Fatalf("expected agent host set event, got %v", events)
	}
	rec, ok := st.AgentHosts["agent-1"]
	if !ok || rec.Host != firstNodeKey {
		t.Fatalf("expected agent host record, got %v", rec)
	}
}

func TestG3FoldMisc_ConcurrentAgentHostFieldContested(t *testing.T) {
	st, ownerSigner := setupState(t)
	agentHash := createAgent(t, st, ownerSigner, "agent-1")

	host1 := makeEntry(t, fold.KindAgentHostSet, fold.AgentHostSetBody{Agent: "agent-1", Node: firstNodeKey}, ownerSigner, []string{agentHash}, 2)
	if _, err := fold.Apply(st, host1, testVerifier{}); err != nil {
		t.Fatalf("apply first host set: %v", err)
	}

	// A second, concurrent edit of the same field: same parents, so neither is
	// in the other's causal past.
	host2 := makeEntry(t, fold.KindAgentHostSet, fold.AgentHostSetBody{Agent: "agent-1", Node: firstNodeKey}, ownerSigner, []string{agentHash}, 3)
	events, err := fold.Apply(st, host2, testVerifier{})
	if err != nil {
		t.Fatalf("apply second host set: %v", err)
	}
	if len(events) == 0 || events[0].Kind != fold.EventAgentHostContested {
		t.Fatalf("expected contested event, got %v", events)
	}
	rec, ok := st.Contested["agent-1"]
	if !ok || rec.Kind != "agent_host" {
		t.Fatalf("expected contest record, got %v", rec)
	}

	// A later edit of the contested field is refused until it is resolved.
	host3 := makeEntry(t, fold.KindAgentHostSet, fold.AgentHostSetBody{Agent: "agent-1", Node: firstNodeKey}, ownerSigner, []string{agentHash}, 4)
	_, err = fold.Apply(st, host3, testVerifier{})
	if !errors.Is(err, fold.ErrAgentHostContested) {
		t.Fatalf("expected contested refusal, got %v", err)
	}
}

func TestG3FoldMisc_PolicySetPending(t *testing.T) {
	st, ownerSigner := setupState(t)

	// In solo mode the owner applies a policy change at once.
	policyEntry := makeEntry(t, fold.KindPolicySet, fold.PolicySetBody{Name: "K", Value: "32"}, ownerSigner, []string{st.Genesis}, 2)
	events, err := fold.Apply(st, policyEntry, testVerifier{})
	if err != nil {
		t.Fatalf("apply policy set: %v", err)
	}
	if len(events) < 2 {
		t.Fatalf("expected pending and solo applied events, got %v", events)
	}
	rec, ok := st.PolicyParams["K"]
	if !ok || rec.Value != "32" {
		t.Fatalf("expected policy param record, got %v", rec)
	}
}

func TestG3FoldMisc_RollbackOrderPending(t *testing.T) {
	st, ownerSigner := setupState(t)

	orderEntry := makeEntry(t, fold.KindRollbackOrder, fold.RollbackOrderBody{Version: "1.2.3"}, ownerSigner, []string{st.Genesis}, 2)
	events, err := fold.Apply(st, orderEntry, testVerifier{})
	if err != nil {
		t.Fatalf("apply rollback order: %v", err)
	}
	if len(events) == 0 || events[0].Kind != fold.EventRollbackOrderPending {
		t.Fatalf("expected rollback order pending event, got %v", events)
	}
	rec, ok := st.RollbackOrders["1.2.3"]
	if !ok || rec.Target != "1.2.3" {
		t.Fatalf("expected rollback order record, got %v", rec)
	}
}

func TestG3FoldMisc_BackgroundModeByOwnerOfDevice(t *testing.T) {
	st, ownerSigner := setupState(t)

	// A device personal to the owner.
	st.Devices["dev-owner"] = &fold.Device{ID: "dev-owner", Node: firstNodeKey, Principal: ownerID, Tier: "personal"}

	bgEntry := makeEntry(t, fold.KindDeviceBackgroundSet, fold.DeviceSettingBody{Device: "dev-owner", Value: "allowed"}, ownerSigner, []string{st.Genesis}, 2)
	events, err := fold.Apply(st, bgEntry, testVerifier{})
	if err != nil {
		t.Fatalf("apply background mode set: %v", err)
	}
	if len(events) == 0 || events[0].Kind != fold.EventDeviceBackgroundSet {
		t.Fatalf("expected background mode set event, got %v", events)
	}
	if st.DeviceSettings == nil || st.DeviceSettings.BackgroundMode != "allowed" {
		t.Fatalf("expected device settings record, got %v", st.DeviceSettings)
	}
}

func TestG3FoldMisc_GuardianPathEnabled(t *testing.T) {
	st, ownerSigner := setupState(t)

	// A minor-used device and a guardian link, set up directly because minor
	// creation is not available in this gate.
	st.Principals["minor-1"] = &fold.Principal{ID: "minor-1", AccountType: fold.AccountHuman, Rank: fold.RankMinor, CreatedIn: st.Genesis}
	st.GuardianLinks["minor-1"] = []string{ownerID}
	st.Devices["dev-minor"] = &fold.Device{ID: "dev-minor", Node: firstNodeKey, Principal: "minor-1", Tier: "personal"}

	bgEntry := makeEntry(t, fold.KindDeviceBackgroundSet, fold.DeviceSettingBody{Device: "dev-minor", Value: "allowed"}, ownerSigner, []string{st.Genesis}, 2)
	_, err := fold.Apply(st, bgEntry, testVerifier{})
	if err != nil {
		t.Fatalf("guardian device setting (G3-38b): %v", err)
	}
}

func TestG3FoldMisc_NodeRecordsRefused(t *testing.T) {
	st, ownerSigner := setupState(t)

	for i, kind := range []string{fold.KindClientStarted, fold.KindClientStopped, fold.KindPresenceLost, fold.KindPresenceRestored} {
		body := map[string]string{"data": "test"}
		e := makeEntry(t, kind, body, ownerSigner, []string{st.Genesis}, uint64(2+i))
		_, err := fold.Apply(st, e, testVerifier{})
		if !errors.Is(err, fold.ErrNodeRecordRefused) {
			t.Fatalf("expected node record refusal for %s, got %v", kind, err)
		}
	}
}

// TestG3FoldMisc_ThreeNode is the fold-level three-node check for the misc
// kinds. The fold package may not import netsim (netsim imports fold), so the
// three shuffled arrivals and the rebuild run here are over the fold itself;
// netsim.ThreeNode runs the same rule across three nodes in exittest3.
func TestG3FoldMisc_ThreeNode(t *testing.T) {
	g := genesisEntry(t)
	gHash := entryHash(t, g)
	owner := entry.Signer{Kind: entry.SignerCredential, ID: ownerCred}

	agent := makeEntry(t, fold.KindPrincipalCreate, fold.PrincipalCreateBody{ID: "agent-1", AccountType: fold.AccountAgent, Rank: fold.RankAgent}, owner, []string{gHash}, 1)
	agentHash := entryHash(t, agent)
	host := makeEntry(t, fold.KindAgentHostSet, fold.AgentHostSetBody{Agent: "agent-1", Node: firstNodeKey}, owner, []string{agentHash}, 2)
	policy := makeEntry(t, fold.KindPolicySet, fold.PolicySetBody{Name: "K", Value: "32"}, owner, []string{gHash}, 3)
	order := makeEntry(t, fold.KindRollbackOrder, fold.RollbackOrderBody{Version: "1.2.3"}, owner, []string{gHash}, 4)
	log := []entry.Entry{g, agent, host, policy, order}

	// several arrival orders, one state hash
	want := foldtest.Determinism(t, log, func() *fold.Folder { return fold.NewFolder(testVerifier{}) })

	f := fold.NewFolder(testVerifier{})
	for _, e := range log {
		if _, err := f.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	st := f.State()
	for _, e := range log {
		if why, bad := st.Rejected[entryHash(t, e)]; bad {
			t.Fatalf("fixture entry %s refused: %s", e.Kind, why)
		}
	}
	got, err := f.Rebuild().Hash()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("rebuild from genesis gave a different hash: %s != %s", got, want)
	}
}
