package fold

// Tests of the grant kinds (G3-16). Every refusal rule has its own negative
// test, and the three-node check runs at fold level (D12): fold cannot import
// netsim, which imports fold.
//
// Multi-user mode lands in step (c) (G3-28), so these tests cannot create an
// adult or a minor through the log yet. gtFold folds genesis, then places the
// other people, their credentials and their devices directly in the state as if
// genesis had created them (lander default D26), then folds the rest of the log.
//
// Synthetic data only. No sleeps and no wall-clock reads: every time value in a
// body is a literal the test writes, and every key is derived from a fixed seed
// string with the standard library.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/genesis"
)

// allowAllVerifier accepts every signature: these tests are about the fold
// rules, not about signature bytes.
type allowAllVerifier struct{}

func (allowAllVerifier) Authorize(*State, entry.Entry) error { return nil }

const (
	gtHouseholdID = "00112233445566778899aabbccddeeff"
	gtOwner       = "owner-1"
	gtAdult       = "adult-1"
	gtMinor       = "minor-1"
	gtNodeA       = "node-a"
	gtNodeB       = "node-b"
	gtNodeC       = "node-c"

	// Client devices (serving-node ids of the client records).
	gtDevAdult  = "gt-dev-adult"
	gtDevMinor  = "gt-dev-minor"
	gtDevShared = "gt-dev-shared"

	gtNowMs  int64 = 1700000000000
	gtExpiry int64 = 1900000000000
)

func gtKey(t *testing.T, seed string) ed25519.PrivateKey {
	t.Helper()
	sum := sha256.Sum256([]byte("skein-test-" + seed))
	return ed25519.NewKeyFromSeed(sum[:ed25519.SeedSize])
}

func gtHexKey(t *testing.T, name string) string {
	t.Helper()
	sum := sha256.Sum256([]byte("skein-node-" + name))
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(sum)*2)
	for _, c := range sum {
		out = append(out, digits[c>>4], digits[c&0x0f])
	}
	return string(out)
}

func gtBody(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("body: %v", err)
	}
	return raw
}

func gtHash(t *testing.T, e entry.Entry) string {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	return h
}

// gtCredSigner is the credential signer of the owner's genesis passkey.
var gtCredSigner = entry.Signer{Kind: entry.SignerCredential, ID: "cred-owner"}

// gtGenesis builds the genesis entry of the test household.
func gtGenesis(t *testing.T) entry.Entry {
	t.Helper()
	body := genesis.Body{
		Household:       gtHouseholdID,
		Mode:            genesis.ModeSolo,
		Owner:           genesis.Principal{ID: gtOwner},
		OwnerCredential: genesis.Credential{ID: "cred-owner", PubCOSE: bytes.Repeat([]byte{1}, 77), Alg: -7},
		FirstNode:       genesis.NodeRef{Key: gtHexKey(t, gtNodeA), Tier: TierTrusted},
		Quorum:          []string{gtHexKey(t, gtNodeA)},
		Sheet: genesis.SheetRef{Generation: 1,
			SignPub:      ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, ed25519.SeedSize)).Public().(ed25519.PublicKey),
			AgeRecipient: bytes.Repeat([]byte{7}, 32)},
		Policy: genesis.DefaultPolicy(),
	}
	e, err := genesis.Build(body)
	if err != nil {
		t.Fatalf("genesis: %v", err)
	}
	if err := entry.SignEd25519(&e, genesis.OwnerSigner(body), gtKey(t, "owner")); err != nil {
		t.Fatalf("sign genesis: %v", err)
	}
	return e
}

// gtNodeKeys are the client-record keys of the test devices, registered once.
var gtNodeKeys = map[string]ed25519.PrivateKey{}

func gtDeviceKey(t *testing.T, dev string) ed25519.PrivateKey {
	t.Helper()
	if k, ok := gtNodeKeys[dev]; ok {
		return k
	}
	k := gtKey(t, "device/"+dev)
	RegisterNodeKey(dev, k.Public().(ed25519.PublicKey))
	gtNodeKeys[dev] = k
	return k
}

// gtEntry builds and signs one entry by a credential, with a client record
// from dev when dev is not empty.
func gtEntry(t *testing.T, kind, cred string, seq uint64, parents []string, body any, dev, principal, tier string) entry.Entry {
	t.Helper()
	e := entry.Entry{
		V: 1, Kind: kind, Household: gtHouseholdID,
		Signer:    entry.Signer{Kind: entry.SignerCredential, ID: cred},
		SignerSeq: seq,
		Parents:   parents,
		Body:      gtBody(t, body),
		Admission: &entry.Admission{Node: gtHexKey(t, gtNodeA), Parents: parents},
	}
	if dev != "" {
		r := ClientRecord{ClientNode: dev, Tier: tier, Principal: principal}
		if err := SignClientRecord(&e, r, gtDeviceKey(t, dev)); err != nil {
			t.Fatalf("client record: %v", err)
		}
	}
	if err := entry.SignEd25519(&e, e.Signer, gtKey(t, cred)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return e
}

func gtNodeEnrol(t *testing.T, parent, name, tier string, seq uint64) entry.Entry {
	t.Helper()
	return gtEntry(t, KindNodeEnrol, "cred-owner", seq, []string{parent},
		NodeEnrolBody{Key: gtHexKey(t, name), Tier: tier}, "", "", "")
}

func gtIssueBody(id, actingFor string, expires, claimed int64) GrantIssueBody {
	return GrantIssueBody{
		ID: id, ActingFor: actingFor,
		Scope:       json.RawMessage(`{"expires_at_ms":1900000000000,"max_calls":10,"path_prefix":"docs","patterns":["*"],"tools":["read","write"]}`),
		ExpiresAtMs: expires,
		ClaimedMs:   claimed,
	}
}

func gtReduceBody(id string) GrantReduceBody {
	return GrantReduceBody{ID: id, Scope: json.RawMessage(`{"expires_at_ms":1900000000000,"max_calls":5,"path_prefix":"docs","patterns":["*"],"tools":["read"]}`), ExpiresAtMs: gtExpiry, ClaimedMs: gtNowMs}
}

// gtSeed places the people of the test household in st as if genesis had
// created them: an adult approver and a minor, each with an active credential
// and a personal device, plus a shared device.
func gtSeed(st *State) {
	g := st.Genesis
	st.Principals[gtAdult] = &Principal{ID: gtAdult, AccountType: AccountHuman, Rank: RankAdult, CreatedBy: gtOwner, CreatedIn: g}
	st.Principals[gtMinor] = &Principal{ID: gtMinor, AccountType: AccountHuman, Rank: RankMinor, CreatedBy: gtOwner, CreatedIn: g}
	st.Credentials["cred-adult"] = &Credential{ID: "cred-adult", Principal: gtAdult, Alg: -7, Device: gtDevAdult, Status: CredActive, AddedBy: g, ActivatedBy: g}
	st.Credentials["cred-minor"] = &Credential{ID: "cred-minor", Principal: gtMinor, Alg: -7, Device: gtDevMinor, Status: CredActive, AddedBy: g, ActivatedBy: g}
	st.Devices[gtDevAdult] = &Device{ID: gtDevAdult, Node: gtDevAdult, Principal: gtAdult, Tier: devTierPersonal, RegisteredIn: g}
	st.Devices[gtDevMinor] = &Device{ID: gtDevMinor, Node: gtDevMinor, Principal: gtMinor, Tier: devTierPersonal, RegisteredIn: g}
	st.Devices[gtDevShared] = &Device{ID: gtDevShared, Node: gtDevShared, Tier: devTierShared, RegisteredIn: g}
}

// gtFold folds entries[0] (genesis), seeds the household and folds the rest in
// order.
func gtFold(t *testing.T, entries []entry.Entry) *State {
	t.Helper()
	f := NewFolder(allowAllVerifier{})
	if _, err := f.Add(entries[0]); err != nil {
		t.Fatalf("genesis: %v", err)
	}
	gtSeed(f.State())
	for _, e := range entries[1:] {
		_, _ = f.Add(e)
	}
	return f.State()
}

// gtBase is genesis plus two more enrolled nodes (B trusted, C shared).
func gtBase(t *testing.T) (string, []entry.Entry) {
	t.Helper()
	g := gtGenesis(t)
	gh := gtHash(t, g)
	b := gtNodeEnrol(t, gh, gtNodeB, TierTrusted, 2)
	c := gtNodeEnrol(t, gtHash(t, b), gtNodeC, TierShared, 3)
	return gh, []entry.Entry{g, b, c}
}

func gtLast(t *testing.T, entries []entry.Entry) []string {
	t.Helper()
	return []string{gtHash(t, entries[len(entries)-1])}
}

// gtGranted is gtBase plus a grant issued by the adult from dev, and returns
// the entries and the issue hash.
func gtGranted(t *testing.T, dev, tier string) ([]entry.Entry, string) {
	t.Helper()
	_, entries := gtBase(t)
	issue := gtEntry(t, KindGrantIssue, "cred-adult", 1, gtLast(t, entries),
		gtIssueBody("grant-1", gtAdult, gtExpiry, gtNowMs), dev, gtAdult, tier)
	entries = append(entries, issue)
	return entries, gtHash(t, issue)
}

func TestG3FoldGrants_IssueFromPersonalDevice(t *testing.T) {
	entries, issueHash := gtGranted(t, gtDevAdult, devTierPersonal)
	st := gtFold(t, entries)
	rec := st.Grants["grant-1"]
	if rec == nil {
		t.Fatalf("grant was not issued: %s", st.Rejected[issueHash])
	}
	if rec.ActingFor != gtAdult || rec.IssuedIn != issueHash || rec.RevokedIn != "" {
		t.Fatalf("grant record is wrong: %+v", rec)
	}
	if _, ok := GrantScopeOf(st, "grant-1"); !ok {
		t.Fatalf("grant scope was not recorded")
	}
}

func TestG3FoldGrants_IssueFromSharedRefused(t *testing.T) {
	entries, issueHash := gtGranted(t, gtDevShared, devTierShared)
	st := gtFold(t, entries)
	if st.Grants["grant-1"] != nil {
		t.Fatalf("a grant issued from a shared device was accepted")
	}
	if st.Rejected[issueHash] == "" {
		t.Fatalf("the shared-device issue was not recorded as rejected")
	}
}

func TestG3FoldGrants_IssueWithoutClientRecordRefused(t *testing.T) {
	entries, issueHash := gtGranted(t, "", "")
	st := gtFold(t, entries)
	if st.Grants["grant-1"] != nil || st.Rejected[issueHash] == "" {
		t.Fatalf("a grant with no client record was accepted")
	}
}

func TestG3FoldGrants_ReduceFromSharedOK(t *testing.T) {
	entries, issueHash := gtGranted(t, gtDevAdult, devTierPersonal)
	reduce := gtEntry(t, KindGrantReduce, "cred-adult", 2, []string{issueHash}, gtReduceBody("grant-1"), gtDevShared, gtAdult, devTierShared)
	st := gtFold(t, append(entries, reduce))
	if why := st.Rejected[gtHash(t, reduce)]; why != "" {
		t.Fatalf("a reduce from a shared device was refused: %s", why)
	}
	if st.Grants["grant-1"].Generation != 2 {
		t.Fatalf("the reduce did not take effect: %+v", st.Grants["grant-1"])
	}
}

func TestG3FoldGrants_RevokeFromSharedOK(t *testing.T) {
	entries, issueHash := gtGranted(t, gtDevAdult, devTierPersonal)
	revoke := gtEntry(t, KindGrantRevoke, "cred-adult", 2, []string{issueHash}, GrantRevokeBody{ID: "grant-1"}, gtDevShared, gtAdult, devTierShared)
	st := gtFold(t, append(entries, revoke))
	if why := st.Rejected[gtHash(t, revoke)]; why != "" {
		t.Fatalf("a revoke from a shared device was refused: %s", why)
	}
	if st.Grants["grant-1"].RevokedIn != gtHash(t, revoke) {
		t.Fatalf("the revoke did not take effect")
	}
}

func TestG3FoldGrants_ReduceVerifierApplied(t *testing.T) {
	entries, issueHash := gtGranted(t, gtDevAdult, devTierPersonal)
	body := gtReduceBody("grant-1")
	body.Scope = json.RawMessage(`{"expires_at_ms":1900000000000,"max_calls":5,"path_prefix":"docs","patterns":["*"],"tools":["admin","read"]}`)
	widen := gtEntry(t, KindGrantReduce, "cred-adult", 2, []string{issueHash}, body, gtDevAdult, gtAdult, devTierPersonal)
	st := gtFold(t, append(entries, widen))
	if st.Rejected[gtHash(t, widen)] == "" {
		t.Fatalf("a widening reduce was accepted")
	}
	if st.Grants["grant-1"].Generation != 1 {
		t.Fatalf("a widening reduce changed the grant")
	}
}

// gtWithPending is gtGranted plus a pending second credential of the adult.
func gtWithPending(t *testing.T) ([]entry.Entry, string, *State) {
	t.Helper()
	entries, issueHash := gtGranted(t, gtDevAdult, devTierPersonal)
	st := gtFold(t, entries)
	st.Credentials["cred-adult-pending"] = &Credential{ID: "cred-adult-pending", Principal: gtAdult, Alg: -7, Device: gtDevAdult, Status: CredPending, AddedBy: st.Genesis}
	return entries, issueHash, st
}

func TestG3FoldGrants_PendingCredentialMayReduce(t *testing.T) {
	entries, issueHash, _ := gtWithPending(t)
	reduce := gtEntry(t, KindGrantReduce, "cred-adult-pending", 1, []string{issueHash}, gtReduceBody("grant-1"), gtDevAdult, gtAdult, devTierPersonal)
	f := NewFolder(allowAllVerifier{})
	_, _ = f.Add(entries[0])
	gtSeed(f.State())
	f.State().Credentials["cred-adult-pending"] = &Credential{ID: "cred-adult-pending", Principal: gtAdult, Alg: -7, Device: gtDevAdult, Status: CredPending, AddedBy: f.State().Genesis}
	for _, e := range append(entries[1:], reduce) {
		_, _ = f.Add(e)
	}
	if why := f.State().Rejected[gtHash(t, reduce)]; why != "" {
		t.Fatalf("a pending credential may not reduce: %s", why)
	}
}

func TestG3FoldGrants_PendingCredentialCannotIssue(t *testing.T) {
	_, entries := gtBase(t)
	issue := gtEntry(t, KindGrantIssue, "cred-adult-pending", 1, gtLast(t, entries), gtIssueBody("grant-1", gtAdult, gtExpiry, gtNowMs), gtDevAdult, gtAdult, devTierPersonal)
	f := NewFolder(allowAllVerifier{})
	_, _ = f.Add(entries[0])
	gtSeed(f.State())
	f.State().Credentials["cred-adult-pending"] = &Credential{ID: "cred-adult-pending", Principal: gtAdult, Alg: -7, Device: gtDevAdult, Status: CredPending, AddedBy: f.State().Genesis}
	for _, e := range append(entries[1:], issue) {
		_, _ = f.Add(e)
	}
	st := f.State()
	if st.Grants["grant-1"] != nil {
		t.Fatalf("a pending credential issued a grant")
	}
	if st.Rejected[gtHash(t, issue)] == "" {
		t.Fatalf("the pending issue was not recorded as rejected")
	}
}

// gtMinorReduce builds a reduce by the minor's own credential with a
// minor_used client record (A1).
func gtMinorReduce(t *testing.T, id string, parents []string) entry.Entry {
	t.Helper()
	e := gtEntry(t, KindGrantReduce, "cred-minor", 1, parents, gtReduceBody(id), gtDevMinor, gtMinor, devTierPersonal)
	e.Signatures = append(e.Signatures, entry.Signature{
		Signer: entry.Signer{Kind: entry.SignerCredential, ID: "cred-minor"},
		Alg:    entry.AlgEd25519,
		Client: gtBody(t, ClientRecord{ClientNode: gtDevMinor, Tier: TagMinorUsed, Principal: gtMinor}),
	})
	return e
}

func TestG3FoldGrants_MinorSelfReduceA1(t *testing.T) {
	entries, _ := gtGranted(t, gtDevAdult, devTierPersonal)
	issue := gtEntry(t, KindGrantIssue, "cred-adult", 2, gtLast(t, entries),
		gtIssueBody("grant-2", gtMinor, gtExpiry, gtNowMs), gtDevAdult, gtAdult, devTierPersonal)
	entries = append(entries, issue)
	reduce := gtMinorReduce(t, "grant-2", []string{gtHash(t, issue)})
	st := gtFold(t, append(entries, reduce))
	if st.Grants["grant-2"] == nil {
		t.Fatalf("test picture: grant-2 was not issued: %s", st.Rejected[gtHash(t, issue)])
	}
	if why := st.Rejected[gtHash(t, reduce)]; why != "" {
		t.Fatalf("A1 refused the minor's own reduce: %s", why)
	}
}

func TestG3FoldGrants_MinorIssueRefused(t *testing.T) {
	entries, _ := gtGranted(t, gtDevAdult, devTierPersonal)
	issue := gtEntry(t, KindGrantIssue, "cred-minor", 1, gtLast(t, entries),
		gtIssueBody("grant-2", gtMinor, gtExpiry, gtNowMs), gtDevMinor, gtMinor, devTierPersonal)
	st := gtFold(t, append(entries, issue))
	if st.Grants["grant-2"] != nil {
		t.Fatalf("a minor issued a grant")
	}
	if st.Rejected[gtHash(t, issue)] == "" {
		t.Fatalf("the minor's issue was not recorded as rejected")
	}
}

func TestG3FoldGrants_MinorReduceOthersRefused(t *testing.T) {
	entries, _ := gtGranted(t, gtDevAdult, devTierPersonal)
	reduce := gtMinorReduce(t, "grant-1", gtLast(t, entries))
	st := gtFold(t, append(entries, reduce))
	if st.Rejected[gtHash(t, reduce)] == "" {
		t.Fatalf("a minor reduced a grant that does not act for it")
	}
	if st.Grants["grant-1"].Generation != 1 {
		t.Fatalf("a refused reduce changed the grant")
	}
}

// gtGuardianSeed places a second adult (the guardian of the minor) and links
// that adult as guardian of the minor.
func gtGuardianSeed(st *State) {
	gtSeed(st)
	g := st.Genesis
	st.Principals["guardian-1"] = &Principal{ID: "guardian-1", AccountType: AccountHuman, Rank: RankAdult, CreatedBy: gtOwner, CreatedIn: g}
	st.Credentials["cred-guardian"] = &Credential{ID: "cred-guardian", Principal: "guardian-1", Alg: -7, Device: "gt-dev-guardian", Status: CredActive, AddedBy: g, ActivatedBy: g}
	st.Devices["gt-dev-guardian"] = &Device{ID: "gt-dev-guardian", Node: "gt-dev-guardian", Principal: "guardian-1", Tier: devTierPersonal, RegisteredIn: g}
	st.GuardianLinks[gtMinor] = []string{"guardian-1"}
}

// gtFoldGuardian folds like gtFold but seeds the guardian link.
func gtFoldGuardian(t *testing.T, entries []entry.Entry) *State {
	t.Helper()
	f := NewFolder(allowAllVerifier{})
	if _, err := f.Add(entries[0]); err != nil {
		t.Fatalf("genesis: %v", err)
	}
	gtGuardianSeed(f.State())
	for _, e := range entries[1:] {
		_, _ = f.Add(e)
	}
	return f.State()
}

// gtMinorGrant is gtBase plus a grant acting for the minor, issued by the
// adult. Returns the entries and the issue hash.
func gtMinorGrant(t *testing.T) ([]entry.Entry, string) {
	t.Helper()
	_, entries := gtBase(t)
	issue := gtEntry(t, KindGrantIssue, "cred-adult", 1, gtLast(t, entries),
		gtIssueBody("grant-minor", gtMinor, gtExpiry, gtNowMs), gtDevAdult, gtAdult, devTierPersonal)
	entries = append(entries, issue)
	return entries, gtHash(t, issue)
}

func TestG3FoldGrants_GuardianReduceMinorGrant(t *testing.T) {
	entries, issueHash := gtMinorGrant(t)
	reduce := gtEntry(t, KindGrantReduce, "cred-guardian", 2, []string{issueHash},
		gtReduceBody("grant-minor"), "gt-dev-guardian", "guardian-1", devTierPersonal)
	st := gtFoldGuardian(t, append(entries, reduce))
	if st.Grants["grant-minor"] == nil {
		t.Fatalf("test picture: the minor grant was not issued: %s", st.Rejected[issueHash])
	}
	if why := st.Rejected[gtHash(t, reduce)]; why != "" {
		t.Fatalf("a guardian of the minor may reduce its grant: %s", why)
	}
	if st.Grants["grant-minor"].Generation != 2 {
		t.Fatalf("the guardian's reduce did not take effect: %+v", st.Grants["grant-minor"])
	}
}

func TestG3FoldGrants_GuardianRevokeMinorGrant(t *testing.T) {
	entries, issueHash := gtMinorGrant(t)
	revoke := gtEntry(t, KindGrantRevoke, "cred-guardian", 2, []string{issueHash},
		GrantRevokeBody{ID: "grant-minor"}, "gt-dev-guardian", "guardian-1", devTierPersonal)
	st := gtFoldGuardian(t, append(entries, revoke))
	if st.Grants["grant-minor"] == nil {
		t.Fatalf("test picture: the minor grant was not issued: %s", st.Rejected[issueHash])
	}
	if why := st.Rejected[gtHash(t, revoke)]; why != "" {
		t.Fatalf("a guardian of the minor may revoke its grant: %s", why)
	}
	if st.Grants["grant-minor"].RevokedIn != gtHash(t, revoke) {
		t.Fatalf("the guardian's revoke did not take effect")
	}
}

func TestG3FoldGrants_GuardianReduceFromSharedOK(t *testing.T) {
	entries, issueHash := gtMinorGrant(t)
	reduce := gtEntry(t, KindGrantReduce, "cred-guardian", 2, []string{issueHash},
		gtReduceBody("grant-minor"), gtDevShared, "guardian-1", devTierShared)
	st := gtFoldGuardian(t, append(entries, reduce))
	if why := st.Rejected[gtHash(t, reduce)]; why != "" {
		t.Fatalf("a guardian may reduce from a shared device: %s", why)
	}
	if st.Grants["grant-minor"].Generation != 2 {
		t.Fatalf("the guardian's shared-device reduce did not take effect")
	}
}

func TestG3FoldGrants_GuardianRevokeFromSharedOK(t *testing.T) {
	entries, issueHash := gtMinorGrant(t)
	revoke := gtEntry(t, KindGrantRevoke, "cred-guardian", 2, []string{issueHash},
		GrantRevokeBody{ID: "grant-minor"}, gtDevShared, "guardian-1", devTierShared)
	st := gtFoldGuardian(t, append(entries, revoke))
	if why := st.Rejected[gtHash(t, revoke)]; why != "" {
		t.Fatalf("a guardian may revoke from a shared device: %s", why)
	}
	if st.Grants["grant-minor"].RevokedIn != gtHash(t, revoke) {
		t.Fatalf("the guardian's shared-device revoke did not take effect")
	}
}

func TestG3FoldGrants_MinorReduceWithoutCountersignRefused(t *testing.T) {
	entries, issueHash := gtMinorGrant(t)
	// The minor signs a reduce of its own grant but without the minor_used
	// client record: A1 does not apply, and the minor is not an approver,
	// owner or guardian.
	reduce := gtEntry(t, KindGrantReduce, "cred-minor", 2, []string{issueHash},
		gtReduceBody("grant-minor"), gtDevMinor, gtMinor, devTierPersonal)
	st := gtFoldGuardian(t, append(entries, reduce))
	if st.Grants["grant-minor"] == nil {
		t.Fatalf("test picture: the minor grant was not issued")
	}
	if st.Rejected[gtHash(t, reduce)] == "" {
		t.Fatalf("a minor's reduce without a minor_used client record was accepted")
	}
	if st.Grants["grant-minor"].Generation != 1 {
		t.Fatalf("a refused reduce changed the grant")
	}
}

func TestG3FoldGrants_AgentReduceRefused(t *testing.T) {
	entries, issueHash := gtMinorGrant(t)
	// An agent principal (not human) tries to reduce the minor's grant.
	f := NewFolder(allowAllVerifier{})
	_, _ = f.Add(entries[0])
	gtGuardianSeed(f.State())
	f.State().Principals["agent-1"] = &Principal{ID: "agent-1", AccountType: AccountAgent, Rank: RankAdult, CreatedBy: gtOwner, CreatedIn: f.State().Genesis}
	f.State().Credentials["cred-agent"] = &Credential{ID: "cred-agent", Principal: "agent-1", Alg: -7, Device: "gt-dev-agent", Status: CredActive, AddedBy: f.State().Genesis, ActivatedBy: f.State().Genesis}
	f.State().Devices["gt-dev-agent"] = &Device{ID: "gt-dev-agent", Node: "gt-dev-agent", Principal: "agent-1", Tier: devTierPersonal, RegisteredIn: f.State().Genesis}
	reduce := gtEntry(t, KindGrantReduce, "cred-agent", 2, []string{issueHash},
		gtReduceBody("grant-minor"), "gt-dev-agent", "agent-1", devTierPersonal)
	for _, e := range append(entries[1:], reduce) {
		_, _ = f.Add(e)
	}
	st := f.State()
	if st.Grants["grant-minor"] == nil {
		t.Fatalf("test picture: the minor grant was not issued")
	}
	if st.Rejected[gtHash(t, reduce)] == "" {
		t.Fatalf("an agent reduced a grant it does not author")
	}
	if st.Grants["grant-minor"].Generation != 1 {
		t.Fatalf("a refused agent reduce changed the grant")
	}
}

func TestG3FoldGrants_UnrelatedAdultReduceRefused(t *testing.T) {
	entries, issueHash := gtMinorGrant(t)
	// An adult who is not the issuer, not an approver, not the owner and not
	// a guardian of the minor tries to reduce the minor's grant. The credential
	// is pending and never activated, so it is not in force in the entry's
	// causal past and the fold refuses the author before it reaches the
	// authorisation rule.
	f := NewFolder(allowAllVerifier{})
	_, _ = f.Add(entries[0])
	gtGuardianSeed(f.State())
	f.State().Principals["adult-2"] = &Principal{ID: "adult-2", AccountType: AccountHuman, Rank: RankAdult, CreatedBy: gtOwner, CreatedIn: f.State().Genesis}
	f.State().Credentials["cred-adult-2"] = &Credential{ID: "cred-adult-2", Principal: "adult-2", Alg: -7, Device: "gt-dev-adult-2", Status: CredPending, AddedBy: "entry-not-in-past", ActivatedBy: "entry-not-in-past"}
	f.State().Devices["gt-dev-adult-2"] = &Device{ID: "gt-dev-adult-2", Node: "gt-dev-adult-2", Principal: "adult-2", Tier: devTierPersonal, RegisteredIn: f.State().Genesis}
	reduce := gtEntry(t, KindGrantReduce, "cred-adult-2", 2, []string{issueHash},
		gtReduceBody("grant-minor"), "gt-dev-adult-2", "adult-2", devTierPersonal)
	for _, e := range append(entries[1:], reduce) {
		_, _ = f.Add(e)
	}
	st := f.State()
	if st.Grants["grant-minor"] == nil {
		t.Fatalf("test picture: the minor grant was not issued")
	}
	if st.Rejected[gtHash(t, reduce)] == "" {
		t.Fatalf("an unrelated adult reduced a grant it does not author")
	}
	if st.Grants["grant-minor"].Generation != 1 {
		t.Fatalf("a refused unrelated-adult reduce changed the grant")
	}
}

func TestG3FoldGrants_RollupNeverAuthorizes(t *testing.T) {
	entries, _ := gtGranted(t, gtDevAdult, devTierPersonal)
	nodeB := gtHexKey(t, gtNodeB)
	rollup := entry.Entry{
		V: 1, Kind: KindGrantUsageRollup, Household: gtHouseholdID,
		Signer:    entry.Signer{Kind: entry.SignerNode, ID: nodeB},
		SignerSeq: 1,
		Parents:   gtLast(t, entries),
		Body:      gtBody(t, GrantUsageRollupBody{ID: "grant-1", Node: nodeB, Uses: map[string]uint64{"read": 3}}),
		Admission: &entry.Admission{Node: gtHexKey(t, gtNodeA), Parents: gtLast(t, entries)},
	}
	if err := entry.SignEd25519(&rollup, rollup.Signer, gtKey(t, "node/"+gtNodeB)); err != nil {
		t.Fatal(err)
	}
	st := gtFold(t, append(entries, rollup))
	rec := st.GrantUsage["grant-1"]
	if rec == nil || rec.Uses["read"] != 3 {
		t.Fatalf("the rollup was not recorded: %+v (%s)", rec, st.Rejected[gtHash(t, rollup)])
	}
	if st.Grants["grant-1"].RevokedIn != "" || st.Grants["grant-1"].Generation != 1 {
		t.Fatalf("a rollup changed the grant")
	}
}

func TestG3FoldGrants_AdmittedAfterExpiryVoid(t *testing.T) {
	_, entries := gtBase(t)
	issue := gtEntry(t, KindGrantIssue, "cred-adult", 1, gtLast(t, entries),
		gtIssueBody("grant-1", gtAdult, gtExpiry, gtExpiry+1), gtDevAdult, gtAdult, devTierPersonal)
	st := gtFold(t, append(entries, issue))
	if st.Grants["grant-1"] != nil {
		t.Fatalf("a void grant entry was appended")
	}
	if st.Rejected[gtHash(t, issue)] == "" {
		t.Fatalf("the void entry was not recorded as rejected")
	}
}

// TestG3FoldGrants_ThreeNode is the exit item at fold level (D12): three
// arrival orders give one fold state hash, and so does the ordered fold. The
// seeded people are placed before any grant entry arrives, the same way on
// every node.
func TestG3FoldGrants_ThreeNode(t *testing.T) {
	entries, issueHash := gtGranted(t, gtDevAdult, devTierPersonal)
	reduce := gtEntry(t, KindGrantReduce, "cred-adult", 2, []string{issueHash}, gtReduceBody("grant-1"), gtDevShared, gtAdult, devTierShared)
	revoke := gtEntry(t, KindGrantRevoke, "cred-adult", 3, []string{gtHash(t, reduce)}, GrantRevokeBody{ID: "grant-1"}, gtDevAdult, gtAdult, devTierPersonal)
	rest := append(entries[1:], reduce, revoke)
	n := len(rest)
	orders := [][]int{make([]int, n), make([]int, n), {}}
	for i := 0; i < n; i++ {
		orders[0][i] = i
		orders[1][i] = n - 1 - i
	}
	for i := 0; i < n; i += 2 {
		orders[2] = append(orders[2], i)
	}
	for i := 1; i < n; i += 2 {
		orders[2] = append(orders[2], i)
	}
	var want string
	for k, order := range orders {
		f := NewFolder(allowAllVerifier{})
		if _, err := f.Add(entries[0]); err != nil {
			t.Fatal(err)
		}
		gtSeed(f.State())
		for _, i := range order {
			_, _ = f.Add(rest[i])
		}
		st := f.State()
		if st.Grants["grant-1"] == nil || st.Grants["grant-1"].RevokedIn == "" {
			t.Fatalf("order %d: the grant log did not fold to a revoked grant", k)
		}
		got, err := st.Hash()
		if err != nil {
			t.Fatal(err)
		}
		if k == 0 {
			want = got
		} else if got != want {
			t.Fatalf("arrival order %d gave a different fold state hash", k)
		}
	}
}

func TestG3FoldGrants_IssueUnknownScopeFieldRefused(t *testing.T) {
	_, entries := gtBase(t)
	body := gtIssueBody("grant-1", gtAdult, gtExpiry, gtNowMs)
	body.Scope = json.RawMessage(`{"expires_at_ms":1900000000000,"max_calls":10,"paths":["docs"]}`)
	issue := gtEntry(t, KindGrantIssue, "cred-adult", 1, gtLast(t, entries), body, gtDevAdult, gtAdult, devTierPersonal)
	st := gtFold(t, append(entries, issue))
	if st.Grants["grant-1"] != nil || st.Rejected[gtHash(t, issue)] == "" {
		t.Fatalf("a grant whose scope the reduce verifier cannot read was issued")
	}
}
