package fold

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"testing"

	"skeinworks/shim/internal/node/entry"
)

func g22Body(t *testing.T, v interface{}) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func g22NewState(t *testing.T) *State {
	t.Helper()
	st := &State{Genesis: "genesis", Mode: "solo", Owner: "owner-1"}
	st.Principals = map[string]*Principal{
		"owner-1": {ID: "owner-1", CreatedIn: "genesis"},
		"agent-1": {ID: "agent-1", CreatedIn: "genesis"},
	}
	st.Credentials = map[string]*Credential{
		"cred-owner-1": {ID: "cred-owner-1", Principal: "owner-1", Status: CredActive, Device: "node-b", ActivatedBy: "genesis"},
		"cred-agent-1": {ID: "cred-agent-1", Principal: "agent-1", Status: CredActive, Device: "node-agent", ActivatedBy: "genesis"},
	}
	st.Devices = map[string]*Device{}
	st.Nodes = map[string]*Node{}
	st.Pending = map[string]*PendingChange{}
	return st
}

func g22Register(t *testing.T, st *State, node, tier, tag, principal string, recovery bool) error {
	t.Helper()
	kind := KindDeviceRegister
	if recovery {
		kind = sheetRecoverPrefix
	}
	e := entry.Entry{
		Kind:   kind,
		Body:   g22Body(t, DeviceRegisterBody{Node: node, Tier: tier, Tag: tag, Principal: principal}),
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-" + principal},
	}
	_, err := applyDeviceRegister(st, e, "h-"+node)
	return err
}

func g22NodeKey(t *testing.T, node string) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	RegisterNodeKey(node, pub)
	return priv
}

func g22AuthorityEntry(t *testing.T, node, principal string, sign bool) entry.Entry {
	t.Helper()
	e := entry.Entry{
		Kind:   KindCredentialApprove,
		Body:   g22Body(t, TargetBody{Target: "pend-1"}),
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-" + principal},
	}
	if sign {
		r := ClientRecord{ClientNode: node, Tier: devTierShared, Principal: principal}
		if err := SignClientRecord(&e, r, g22NodeKey(t, node)); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func g22PromoteEntry(t *testing.T, device, cosigner string) entry.Entry {
	t.Helper()
	return entry.Entry{
		Kind:   KindDevicePromote,
		Body:   g22Body(t, DevicePromoteBody{Device: device, Cosigner: cosigner}),
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"},
	}
}

func g22Cosign(e *entry.Entry, cred string) {
	e.Signatures = append(e.Signatures, entry.Signature{
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: cred},
		Sig:    []byte("cosign"),
	})
}

// g22Hash renders the device and node tables in a stable order.
func g22Hash(st *State) string {
	devs := make([]string, 0, len(st.Devices))
	for id, d := range st.Devices {
		if d == nil {
			continue
		}
		devs = append(devs, fmt.Sprintf("d|%s|%s|%s|%s", id, d.Node, d.Principal, d.Tier))
	}
	sort.Strings(devs)
	nodes := make([]string, 0, len(st.Nodes))
	for id, n := range st.Nodes {
		tier := ""
		if n != nil {
			tier = n.Tier
		}
		nodes = append(nodes, fmt.Sprintf("n|%s|%s", id, tier))
	}
	sort.Strings(nodes)
	h := sha256.New()
	for _, l := range append(devs, nodes...) {
		h.Write([]byte(l))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// g22Determinism applies the same arrivals in three shuffled orders and once
// more from a rebuild; every run must end in the same state hash. It mirrors
// foldtest.Determinism, which is only available once fold-core lands.
func g22Determinism(t *testing.T, build func() *State, steps []func(*State) error) {
	t.Helper()
	want := ""
	for round := 0; round < 4; round++ {
		st := build()
		order := make([]int, len(steps))
		for i := range order {
			order[i] = i
		}
		if round > 0 {
			r := rand.New(rand.NewSource(int64(round)))
			r.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		}
		for _, i := range order {
			if err := steps[i](st); err != nil {
				t.Fatalf("round %d step %d: %v", round, i, err)
			}
		}
		got := g22Hash(st)
		if round == 0 {
			want = got
			continue
		}
		if got != want {
			t.Fatalf("round %d hash %s, want %s", round, got, want)
		}
	}
}

func TestG2FoldDev_UntaggedRegistersShared(t *testing.T) {
	g22Determinism(t, func() *State { return g22NewState(t) }, []func(*State) error{
		func(st *State) error { return g22Register(t, st, "node-a", "", "", "owner-1", false) },
	})
	st := g22NewState(t)
	if err := g22Register(t, st, "node-a", "", "", "owner-1", false); err != nil {
		t.Fatal(err)
	}
	if d := st.Devices["node-a"]; d == nil || d.Tier != devTierShared {
		t.Fatalf("untagged device: %+v", d)
	}
	if n := st.Nodes["node-a"]; n == nil || n.Tier != nodeTierShared {
		t.Fatalf("untagged node: %+v", n)
	}
}

func TestG2FoldDev_TagSharedWinsOverRequestedPersonal(t *testing.T) {
	st := g22NewState(t)
	if err := g22Register(t, st, "node-a", devTierPersonal, devTierShared, "owner-1", false); err != nil {
		t.Fatal(err)
	}
	if d := st.Devices["node-a"]; d == nil || d.Tier != devTierShared {
		t.Fatalf("tagged shared: %+v", d)
	}
}

func TestG2FoldDev_SecondPrincipalCannotTakePersonalNode(t *testing.T) {
	st := g22NewState(t)
	if err := g22Register(t, st, "node-a", devTierPersonal, devTierPersonal, "owner-1", false); err != nil {
		t.Fatal(err)
	}
	err := g22Register(t, st, "node-a", devTierPersonal, devTierPersonal, "agent-1", false)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("want ErrConflict, got %v", err)
	}
	if d := st.Devices["node-a"]; d == nil || d.Principal != "owner-1" {
		t.Fatalf("first principal lost: %+v", d)
	}
}

func TestG2FoldDev_SheetRecoveryLandsSharedAndLeavesFirst(t *testing.T) {
	st := g22NewState(t)
	if err := g22Register(t, st, "node-a", devTierPersonal, devTierPersonal, "owner-1", false); err != nil {
		t.Fatal(err)
	}
	if err := g22Register(t, st, "node-a", devTierPersonal, devTierPersonal, "agent-1", true); err != nil {
		t.Fatal(err)
	}
	if d := st.Devices["node-a"]; d == nil || d.Tier != devTierPersonal || d.Principal != "owner-1" {
		t.Fatalf("first registration changed: %+v", d)
	}
	if d := st.Devices["node-a:sheet-recovery"]; d == nil || d.Tier != devTierShared || d.Principal != "agent-1" {
		t.Fatalf("recovery device: %+v", d)
	}
}

func TestG2FoldDev_PromoteNeedsCoSignature(t *testing.T) {
	st := g22NewState(t)
	if err := g22Register(t, st, "node-a", "", "", "owner-1", false); err != nil {
		t.Fatal(err)
	}
	e := g22PromoteEntry(t, "node-a", "cred-owner-1")
	if _, err := applyDevicePromote(st, e, "h1"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("want ErrNotAuthorized, got %v", err)
	}
	if d := st.Devices["node-a"]; d == nil || d.Tier != devTierShared {
		t.Fatalf("device changed: %+v", d)
	}
}

func TestG2FoldDev_PromoteWithPendingCoSignatureRefused(t *testing.T) {
	st := g22NewState(t)
	if err := g22Register(t, st, "node-a", "", "", "owner-1", false); err != nil {
		t.Fatal(err)
	}
	if err := g22Register(t, st, "node-b", devTierPersonal, devTierPersonal, "owner-1", false); err != nil {
		t.Fatal(err)
	}
	st.Credentials["cred-owner-1"].Status = CredPending
	e := g22PromoteEntry(t, "node-a", "cred-owner-1")
	g22Cosign(&e, "cred-owner-1")
	if _, err := applyDevicePromote(st, e, "h1"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("want ErrNotAuthorized, got %v", err)
	}
}

func TestG2FoldDev_PromoteWithActivePersonalDeviceAccepted(t *testing.T) {
	st := g22NewState(t)
	if err := g22Register(t, st, "node-a", "", "", "owner-1", false); err != nil {
		t.Fatal(err)
	}
	if err := g22Register(t, st, "node-b", devTierPersonal, devTierPersonal, "owner-1", false); err != nil {
		t.Fatal(err)
	}
	e := g22PromoteEntry(t, "node-a", "cred-owner-1")
	g22Cosign(&e, "cred-owner-1")
	if _, err := applyDevicePromote(st, e, "h1"); err != nil {
		t.Fatal(err)
	}
	if d := st.Devices["node-a"]; d == nil || d.Tier != devTierPersonal {
		t.Fatalf("device not promoted: %+v", d)
	}
}

func TestG2FoldDev_MinorUsedRefused(t *testing.T) {
	st := g22NewState(t)
	err := g22Register(t, st, "node-a", devTierShared, TagMinorUsed, "owner-1", false)
	if !errors.Is(err, ErrNotInGate2) {
		t.Fatalf("want ErrNotInGate2, got %v", err)
	}
	if len(st.Devices) != 0 {
		t.Fatalf("minor_used device registered: %+v", st.Devices)
	}
}

func TestG2FoldDev_GenesisDeviceIsPersonal(t *testing.T) {
	st := g22NewState(t)
	if err := RegisterGenesisDevice(st, "owner-1", "node-g"); err != nil {
		t.Fatal(err)
	}
	d := st.Devices["node-g"]
	if d == nil || d.Tier != devTierPersonal || d.Principal != "owner-1" {
		t.Fatalf("genesis device: %+v", d)
	}
	if n := st.Nodes["node-g"]; n == nil || n.Tier != nodeTierTrusted {
		t.Fatalf("genesis node: %+v", n)
	}
}

func TestG2FoldDev_AuthorityFromSharedDeviceRefused(t *testing.T) {
	st := g22NewState(t)
	if err := g22Register(t, st, "node-a", "", "", "owner-1", false); err != nil {
		t.Fatal(err)
	}
	e := g22AuthorityEntry(t, "node-a", "owner-1", true)
	if err := RequirePersonalDevice(st, e); !errors.Is(err, ErrUnregisteredDevice) {
		t.Fatalf("want ErrUnregisteredDevice, got %v", err)
	}
}

func TestG2FoldDev_UnregisteredDeviceOnlyCeremonies(t *testing.T) {
	st := g22NewState(t)
	e := g22AuthorityEntry(t, "node-x", "owner-1", true)
	if err := RequirePersonalDevice(st, e); !errors.Is(err, ErrUnregisteredDevice) {
		t.Fatalf("want ErrUnregisteredDevice, got %v", err)
	}
	cer := entry.Entry{Kind: KindCredentialAdd, Body: g22Body(t, CredentialAddBody{Principal: "owner-1"})}
	if err := RequirePersonalDevice(st, cer); err != nil {
		t.Fatalf("credential.add ceremony: %v", err)
	}
	sheet := entry.Entry{Kind: sheetRecoverPrefix, Body: g22Body(t, TargetBody{Target: "s"})}
	if err := RequirePersonalDevice(st, sheet); err != nil {
		t.Fatalf("sheet ceremony: %v", err)
	}
}

func TestG2FoldDev_GrantReduceFromSharedDeviceAccepted(t *testing.T) {
	st := g22NewState(t)
	if err := g22Register(t, st, "node-a", "", "", "owner-1", false); err != nil {
		t.Fatal(err)
	}
	e := entry.Entry{
		Kind:   KindGrantReduce,
		Body:   g22Body(t, TargetBody{Target: "pend-1"}),
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner-1"},
	}
	r := ClientRecord{ClientNode: "node-a", Tier: devTierShared, Principal: "owner-1"}
	if err := SignClientRecord(&e, r, g22NodeKey(t, "node-a")); err != nil {
		t.Fatal(err)
	}
	if err := RequirePersonalDevice(st, e); err != nil {
		t.Fatalf("grant.reduce from shared: %v", err)
	}
}

func TestG2FoldDev_ForgedClientRecordRefused(t *testing.T) {
	st := g22NewState(t)
	if err := g22Register(t, st, "node-a", devTierPersonal, devTierPersonal, "owner-1", false); err != nil {
		t.Fatal(err)
	}
	e := g22AuthorityEntry(t, "node-a", "owner-1", true)
	other := g22NodeKey(t, "node-b")
	for i, s := range e.Signatures {
		if s.Signer.Kind != entry.SignerNode {
			continue
		}
		cut := len(s.Sig) - ed25519.SignatureSize
		e.Signatures[i].Sig = append(append([]byte{}, s.Sig[:cut]...), ed25519.Sign(other, []byte("x"))...)
	}
	if err := RequirePersonalDevice(st, e); err == nil {
		t.Fatal("forged client record accepted")
	}
}
