package fold

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/peerrecover"
)

// G3-35 tests: peer recovery entries. The household is the G3-30 one
// (ipState) for the rank and capability rules, and the G3-32 one (coFull,
// log-created, released co-owner) for the co-owner recovering the owner and
// the three-node check. Synthetic codes and ids only.

func prCode(n byte) []byte { return bytes.Repeat([]byte{n}, peerrecover.CodeBytes) }

// prOffer is recovery.offer of target by who (cred-<who>) from dev-<who>.
func prOffer(t *testing.T, who string, seq uint64, target, rid string, code []byte, parents ...entry.Entry) entry.Entry {
	return prOfferBy(t, "cred-"+who, "dev-"+who, who, seq, target, rid, code, parents...)
}

func prOfferBy(t *testing.T, cred, dev, who string, seq uint64, target, rid string, code []byte, parents ...entry.Entry) entry.Entry {
	b := RecoveryOfferBody{Target: target, RecoveryID: rid, CodePub: peerrecover.CodePub(code, gtHouseholdID, rid), CodeHash: peerrecover.CodeHash(code)}
	return ppSigned(t, rvE(t, cred, seq, KindRecoveryOffer, b, parents...), dev, who)
}

// prRegister is recovery.register signed with the key derived from code.
func prRegister(t *testing.T, code []byte, rid, credID, node, tag string, parents ...entry.Entry) entry.Entry {
	t.Helper()
	b := RecoveryRegisterBody{RecoveryID: rid, CredentialID: credID, PubCOSE: []byte("cose-" + credID), Alg: -7, Device: RecoveryDevice{Node: node, Tag: tag}}
	e := rvE(t, "", 1, KindRecoveryRegister, b, parents...)
	key := peerrecover.CodeKey(code, gtHouseholdID, rid)
	signer := entry.Signer{Kind: SignerRecoveryCode, ID: hex.EncodeToString(peerrecover.CodePub(code, gtHouseholdID, rid))}
	e.Signer = signer
	if err := entry.SignEd25519(&e, signer, key); err != nil {
		t.Fatal(err)
	}
	return e
}

func prPubHash(credID string) string {
	sum := sha256.Sum256([]byte("cose-" + credID))
	return hex.EncodeToString(sum[:])
}

// prBind is recovery.bind by who (cred-<who>) from dev-<who>.
func prBind(t *testing.T, who string, seq uint64, target, rid, credID string, parents ...entry.Entry) entry.Entry {
	return prBindBy(t, "cred-"+who, "dev-"+who, who, seq, target, rid, credID, parents...)
}

func prBindBy(t *testing.T, cred, dev, who string, seq uint64, target, rid, credID string, parents ...entry.Entry) entry.Entry {
	b := RecoveryBindBody{Target: target, RecoveryID: rid, CredentialID: credID, PubHash: prPubHash(credID)}
	return ppSigned(t, rvE(t, cred, seq, KindRecoveryBind, b, parents...), dev, who)
}

// prFlow is offer, registration and bind of adult-c by adult-a (independent
// peers of equal rank in the G3-30 household).
func prFlow(t *testing.T, node, tag string) (log []entry.Entry, offer, reg, bind entry.Entry) {
	_, log = ipState(t)
	on := log[1]
	offer = prOffer(t, "adult-a", 10, "adult-c", "rec-1", prCode(1), on)
	reg = prRegister(t, prCode(1), "rec-1", "cred-new", node, tag, offer)
	bind = prBind(t, "adult-a", 11, "adult-c", "rec-1", "cred-new", reg)
	return log, offer, reg, bind
}

func prState(t *testing.T, log []entry.Entry, extra ...entry.Entry) *State {
	return rvApply(t, append(append([]entry.Entry{}, log...), extra...), ipSeed(gtHash(t, log[1])))
}

func prRefused(t *testing.T, st *State, e entry.Entry) string {
	t.Helper()
	why, bad := st.Rejected[gtHash(t, e)]
	if !bad {
		return ""
	}
	return why
}

func TestG3PeerRecovery_RegistrationVerifiedAgainstCodeKey(t *testing.T) {
	log, offer, reg, _ := prFlow(t, "dev-new", "personal")
	st := prState(t, log, offer, reg)
	coApplied(t, st, offer, reg)
	if c := st.Credentials["cred-new"]; c != nil {
		t.Fatalf("registered credential usable before the bind: %+v", c)
	}
	// A registration whose signature does not verify under code_pub.
	bad := reg
	bad.Signatures = []entry.Signature{{Signer: reg.Signer, Alg: entry.AlgEd25519, Sig: bytes.Repeat([]byte{1}, 64)}}
	st2 := prState(t, log, offer)
	if err := mdErr(t, st2, bad); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("bad code signature: %v", err)
	}
	// A registration naming another recovery id is not this offer's.
	other := prRegister(t, prCode(1), "rec-9", "cred-new", "dev-new", "personal", offer)
	if err := mdErr(t, prState(t, log, offer), other); err == nil {
		t.Fatal("registration for an unknown recovery id accepted")
	}
}

func TestG3PeerRecovery_RivalWithoutCodeRejected(t *testing.T) {
	log, offer, _, _ := prFlow(t, "dev-new", "personal")
	st := prState(t, log, offer)
	if o := prOfferRecord(st, "rec-1"); o == nil || o.CodeHash != peerrecover.CodeHash(prCode(1)) {
		t.Fatalf("the offer does not carry the code hash: %+v", o)
	}
	rival := prRegister(t, prCode(2), "rec-1", "cred-rival", "dev-rival", "personal", offer)
	if err := mdErr(t, st, rival); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("rival without the code: %v", err)
	}
	// Signed by the right key id but someone else's signature bytes.
	forged := rival
	forged.Signer = entry.Signer{Kind: SignerRecoveryCode, ID: hex.EncodeToString(peerrecover.CodePub(prCode(1), gtHouseholdID, "rec-1"))}
	forged.Signatures[0].Signer = forged.Signer
	if err := mdErr(t, st, forged); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("forged registration: %v", err)
	}
}

func TestG3PeerRecovery_UsedCodeSaysSo(t *testing.T) {
	log, offer, reg, bind := prFlow(t, "dev-new", "personal")
	st := prState(t, log, offer, reg)
	second := prRegister(t, prCode(1), "rec-1", "cred-second", "dev-2nd", "personal", reg)
	err := mdErr(t, st, second)
	if !errors.Is(err, ErrRecoveryCodeUsed) || !strings.Contains(err.Error(), "code already used") {
		t.Fatalf("second registration: %v", err)
	}
	if err := mdErr(t, st, bind); err != nil {
		t.Fatal(err)
	}
	again := prBind(t, "adult-a", 12, "adult-c", "rec-1", "cred-new", bind)
	if err := mdErr(t, st, again); !errors.Is(err, ErrRecoveryCodeUsed) {
		t.Fatalf("second bind: %v", err)
	}
	// The read-back the recoverer types is the code key's.
	if peerrecover.ReadBack(prOfferRecord(st, "rec-1").CodePub) == "" {
		t.Fatal("no read-back code")
	}
	// The bind must name the registered credential and its key.
	wrong := prBindBy(t, "cred-adult-a", "dev-adult-a", "adult-a", 11, "adult-c", "rec-1", "cred-other", reg)
	if err := mdErr(t, prState(t, log, offer, reg), wrong); err == nil {
		t.Fatal("bind of an unregistered credential accepted")
	}
}

func TestG3PeerRecovery_BindInstantNotPending(t *testing.T) {
	log, offer, reg, bind := prFlow(t, "dev-new", "personal")
	st := prState(t, log, offer, reg, bind)
	coApplied(t, st, offer, reg, bind)
	c := st.Credentials["cred-new"]
	if c == nil || c.Status != CredActive || c.ActivatedBy != gtHash(t, bind) || c.Principal != "adult-c" {
		t.Fatalf("bound credential: %+v", c)
	}
	for _, p := range st.Pending {
		if p.Subject == "cred-new" {
			t.Fatal("the bind left a pending change")
		}
	}
	if d := st.Devices["dev-new"]; d == nil || d.Tier != devTierPersonal || d.Principal != "adult-c" {
		t.Fatalf("device: %+v", d)
	}
	// It signs at once, in the entry right after the bind.
	use := rvE(t, "cred-new", 1, KindSessionRevoke, SessionRevokeBody{SessionID: "s-1"}, bind)
	if err := mdErr(t, st, use); err != nil {
		t.Fatalf("bound credential cannot sign: %v", err)
	}
}

func TestG3PeerRecovery_BindsOnlyNamedCredential(t *testing.T) {
	log, offer, reg, bind := prFlow(t, "dev-new", "personal")
	before := prState(t, log)
	st := prState(t, log, offer, reg, bind)
	for id, c := range before.Credentials {
		if st.Credentials[id].Status != c.Status {
			t.Errorf("%s changed from %s to %s", id, c.Status, st.Credentials[id].Status)
		}
	}
	if len(st.Credentials) != len(before.Credentials)+1 {
		t.Fatal("the bind added more than the named credential")
	}
}

func TestG3PeerRecovery_TargetSessionsRevoked(t *testing.T) {
	log, offer, reg, bind := prFlow(t, "dev-new", "personal")
	st := prState(t, log, offer, reg, bind)
	pos, _ := st.PosOf(gtHash(t, bind))
	if st.SessionsRevokedAt["adult-c"] != pos {
		t.Fatalf("target sessions revoked at %d, want %d", st.SessionsRevokedAt["adult-c"], pos)
	}
	if _, other := st.SessionsRevokedAt["adult-a"]; other {
		t.Fatal("the recoverer's sessions were revoked")
	}
	var events []Event
	f := NewFolder(allowAllVerifier{})
	_ = f
	events = prEvents(t, log, bind, offer, reg)
	seen := map[string]bool{}
	for _, ev := range events {
		seen[ev.Kind+"/"+ev.Subject] = true
	}
	if !seen[EventSessionsRevoked+"/adult-c"] || !seen[EventPeerRecoveryNotice+"/cred-adult-c"] {
		t.Fatalf("notices missing: %v", seen)
	}
	if !seen[EventPeerRecoveryPeerNotice+"/admin-1"] || seen[EventPeerRecoveryPeerNotice+"/adult-c"] {
		t.Fatalf("same-or-higher notices: %v", seen)
	}
}

// prEvents applies the log (seeded) and returns the events of target.
func prEvents(t *testing.T, log []entry.Entry, target entry.Entry, before ...entry.Entry) []Event {
	t.Helper()
	st := prState(t, log, before...)
	ev, err := Apply(st, target, allowAllVerifier{})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestG3PeerRecovery_LowerRankRefused(t *testing.T) {
	_, log := ipState(t)
	on := log[1]
	// adult-a (adult) recovering admin-1 (admin).
	offer := prOffer(t, "adult-a", 10, "admin-1", "rec-2", prCode(3), on)
	if err := mdErr(t, prState(t, log), offer); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("lower-rank recoverer: %v", err)
	}
	// A minor target is refused here (G3-38 may allow a guardian later).
	seed := func(st *State) {
		ipSeed(gtHash(t, on))(st)
		st.Principals["minor-m"] = &Principal{ID: "minor-m", AccountType: AccountHuman, Rank: RankMinor, CreatedIn: gtHash(t, on)}
	}
	m := prOffer(t, "adult-a", 10, "minor-m", "rec-3", prCode(4), on)
	st := rvApply(t, log, seed)
	if err := mdErr(t, st, m); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("minor target: %v", err)
	}
	// A strictly higher creator may recover its creation (admin-1 -> adult-c).
	cr := prOffer(t, "admin-1", 10, "adult-c", "rec-4", prCode(5), on)
	if err := mdErr(t, prState(t, log), cr); err != nil {
		t.Fatalf("creator override: %v", err)
	}
	// A dependent peer of equal rank may not (adult-x1 -> adult-x2, siblings).
	dep := prOffer(t, "adult-x1", 10, "adult-x2", "rec-5", prCode(6), on)
	if err := mdErr(t, prState(t, log), dep); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("dependent recoverer: %v", err)
	}
}

func TestG3PeerRecovery_LowerCapabilitiesRefused(t *testing.T) {
	_, log := ipState(t)
	on := log[1]
	seed := func(st *State) {
		ipSeed(gtHash(t, on))(st)
		before := snapshotFacts(st)
		st.GuardianLinks["minor-q"] = []string{"adult-c"}
		recordFacts(st, before, snapshotFacts(st), st.Genesis, st.pos[st.Genesis])
	}
	offer := prOffer(t, "adult-a", 10, "adult-c", "rec-6", prCode(7), on)
	st := rvApply(t, log, seed)
	if err := mdErr(t, st, offer); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("recoverer without the target's capabilities: %v", err)
	}
}

func TestG3PeerRecovery_RecovererNeverBound(t *testing.T) {
	_, log := ipState(t)
	on := log[1]
	self := prOffer(t, "adult-a", 10, "adult-a", "rec-7", prCode(8), on)
	if err := mdErr(t, prState(t, log), self); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("recoverer as target: %v", err)
	}
	// Another person cannot bind someone else's offer.
	log2, offer, reg, _ := prFlow(t, "dev-new", "personal")
	other := prBind(t, "admin-1", 10, "adult-c", "rec-1", "cred-new", reg)
	if err := mdErr(t, prState(t, log2, offer, reg), other); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("bind by someone other than the recoverer: %v", err)
	}
	// Solo mode has no peers.
	g := gtGenesis(t)
	solo := prOfferBy(t, "cred-owner", "dev-owner", gtOwner, 2, gtOwner, "rec-8", prCode(9), g)
	if err := mdErr(t, rvApply(t, []entry.Entry{g}, nil), solo); !errors.Is(err, ErrNotInSoloMode) {
		t.Fatalf("solo: %v", err)
	}
}

func TestG3PeerRecovery_CoownerRecoversOwner(t *testing.T) {
	f, r, _ := coFull(t)
	log, offer, reg, bind := prCoowner(t, f, r)
	st := rvApply(t, append(log, offer, reg, bind), nil)
	coApplied(t, st, offer, reg, bind)
	if c := st.Credentials["cred-owner-new"]; c == nil || c.Principal != gtOwner || c.Status != CredActive {
		t.Fatalf("owner credential: %+v", c)
	}
}

// prCoowner is the released co-owner recovering the owner (G3-32 household).
func prCoowner(t *testing.T, f *coFix, r entry.Entry) (log []entry.Entry, offer, reg, bind entry.Entry) {
	offer = prOfferBy(t, "cred-c1", "dev-c1", coID, 3, gtOwner, "rec-o", prCode(11), r)
	reg = prRegister(t, prCode(11), "rec-o", "cred-owner-new", "dev-o9", "personal", offer)
	bind = prBindBy(t, "cred-c1", "dev-c1", coID, 4, gtOwner, "rec-o", "cred-owner-new", reg)
	return append([]entry.Entry{}, f.log...), offer, reg, bind
}

func TestG3PeerRecovery_ForeignPersonalDeviceRegistersShared(t *testing.T) {
	// Tracked: adult-c recovered on adult-x1's personal device.
	log, offer, reg, bind := prFlow(t, "dev-adult-x1", "")
	before := prState(t, log)
	st := prState(t, log, offer, reg, bind)
	coApplied(t, st, offer, reg, bind)
	if got, want := *st.Devices["dev-adult-x1"], *before.Devices["dev-adult-x1"]; got != want {
		t.Fatalf("existing registration changed: %+v -> %+v", want, got)
	}
	c := st.Credentials["cred-new"]
	d := st.Devices[c.Device]
	if c.Status != CredActive || d == nil || d.Tier != devTierShared || d.Node != "dev-adult-x1" || !c.NotIndependent {
		t.Fatalf("recovered credential %+v on %+v", c, d)
	}
	// Flag 1 default: it signs in and acts, but approvals stay refused until a
	// personal device of its own is registered.
	adult := rvCreateRank(t, 20, "adult-n", AccountHuman, RankAdult, bind)
	adult.Signer.ID = "cred-adult-a"
	if err := mdErr(t, st, adult); err != nil {
		t.Fatal(err)
	}
	appr := ppSigned(t, rvE(t, "cred-new", 1, KindPeerApprove, PeerApproveBody{Pending: gtHash(t, adult)}, adult), c.Device, "")
	if err := mdErr(t, st, appr); err == nil {
		t.Fatal("a credential on a shared device approved")
	}
	v := rkView(t, st, appr)
	if personalCredential(v, "adult-c", "adult-a") != true {
		// adult-c still has its own personal device from before.
		t.Fatal("adult-c lost its own personal device")
	}
}

func TestG3PeerRecovery_NoElapsedTimeInvolved(t *testing.T) {
	src, err := os.ReadFile("peerrecovery.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"time.", "rand.", "Sleep", "go func", "NodeTimeMs", "_ms"} {
		if strings.Contains(string(src), bad) {
			t.Errorf("peerrecovery.go uses %q", bad)
		}
	}
	// The bind applies in the very next entry after the registration: no
	// cooling-off.
	log, offer, reg, bind := prFlow(t, "dev-new", "personal")
	st := prState(t, log, offer, reg, bind)
	coApplied(t, st, bind)
}

func TestG3PeerRecovery_ThreeNode(t *testing.T) {
	f, r, _ := coFull(t)
	log, offer, reg, bind := prCoowner(t, f, r)
	rival := prRegister(t, prCode(12), "rec-o", "cred-rival", "dev-rival", "personal", offer)
	st := rvFold(t, append(log, offer, reg, bind, rival))
	if c := st.Credentials["cred-owner-new"]; c == nil || c.Status != CredActive {
		t.Fatal("three-node fold lost the bind")
	}
	if _, bad := st.Rejected[gtHash(t, rival)]; !bad {
		t.Fatal("rival registration applied")
	}
}

func prOfferRecord(st *State, rid string) *RecoveryOfferBody {
	o, _ := RecoveryOfferOf(st, rid)
	return o
}
