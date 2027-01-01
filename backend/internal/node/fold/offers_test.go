package fold_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/entry"
	. "skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/fold/foldtest"
	"skeinworks/shim/internal/node/genesis"
)

const (
	issuedAt = int64(1_000_000)
	dayMs    = int64(86_400_000)
)

func codeHash(i int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("synthetic-code-%d", i)))
	return hex.EncodeToString(sum[:])
}

// nodeSigned builds an entry signed by the genesis node key (a host command or
// a node-written entry).
func nodeSigned(t *testing.T, seq uint64, kind string, body any, parents ...entry.Entry) entry.Entry {
	t.Helper()
	e := signed(t, ownerCred, seq, kind, body, parents...)
	e.Signer = entry.Signer{Kind: entry.SignerNode, ID: keyHex(0x4e)}
	return e
}

func offerBody(id, account string, codes ...int) OfferBody {
	b := OfferBody{OfferID: id, Account: account, AllowedTiers: []string{TierShared}, DeviceCount: len(codes), IssuedAtMs: issuedAt}
	for _, c := range codes {
		b.CodeHashes = append(b.CodeHashes, codeHash(c))
	}
	return b
}

func useBody(id string, code int, device string, now int64) OfferUseBody {
	return OfferUseBody{OfferID: id, CodeHash: codeHash(code), Device: device, NodeTimeMs: now}
}

// foldAll runs the determinism harness and returns the folded state.
func foldAll(t *testing.T, log []entry.Entry) *State {
	t.Helper()
	foldtest.Determinism(t, log, newFolder)
	st, err := Fold(log, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func rejected(t *testing.T, st *State, e entry.Entry) bool {
	t.Helper()
	_, ok := st.Rejected[h(t, e)]
	return ok
}

func TestG2FoldOffers_UseOnceThenRefused(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	o := signed(t, ownerCred, 3, KindOnboardingOffer, offerBody("offer-1", "human-1", 1), p)
	u1 := nodeSigned(t, 1, KindOnboardingUse, useBody("offer-1", 1, "dev-1", issuedAt+10), o)
	u2 := nodeSigned(t, 2, KindOnboardingUse, useBody("offer-1", 1, "dev-2", issuedAt+20), u1)
	st := foldAll(t, []entry.Entry{g, p, o, u1, u2})
	if rejected(t, st, u1) || !rejected(t, st, u2) {
		t.Fatalf("first use must apply and the second be refused: %v", st.Rejected)
	}
	if err := OfferUsable(st, "offer-1", codeHash(1), issuedAt+30); !errors.Is(err, ErrOfferCodeUsed) {
		t.Fatalf("want ErrOfferCodeUsed, got %v", err)
	}
	if st.Offers["offer-1"].Status != OfferUsed || len(st.PendingOffers()) != 0 {
		t.Fatalf("a fully used offer is no longer outstanding: %+v", st.Offers["offer-1"])
	}
}

func TestG2FoldOffers_RevokeThenRefused(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	o := signed(t, ownerCred, 3, KindOnboardingOffer, offerBody("offer-1", "human-1", 1), p)
	r := signed(t, ownerCred, 4, KindOnboardingRevoke, OfferRevokeBody{OfferID: "offer-1"}, o)
	u := nodeSigned(t, 1, KindOnboardingUse, useBody("offer-1", 1, "dev-1", issuedAt+10), r)
	st := foldAll(t, []entry.Entry{g, p, o, r, u})
	if rejected(t, st, r) || !rejected(t, st, u) {
		t.Fatalf("revoke applies and the use is refused: %v", st.Rejected)
	}
	if err := OfferUsable(st, "offer-1", codeHash(1), issuedAt+10); !errors.Is(err, ErrOfferRevoked) {
		t.Fatalf("want ErrOfferRevoked, got %v", err)
	}
}

func TestG2FoldOffers_SupersedeOnlyTheNamedOffer(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	a := signed(t, ownerCred, 3, KindOnboardingOffer, offerBody("offer-a", "human-1", 1), p)
	b := signed(t, ownerCred, 4, KindOnboardingOffer, offerBody("offer-b", "human-1", 2), a)
	cb := offerBody("offer-c", "human-1", 3)
	cb.ReplacesOfferID = "offer-a"
	c := signed(t, ownerCred, 5, KindOnboardingOffer, cb, b)
	ua := nodeSigned(t, 1, KindOnboardingUse, useBody("offer-a", 1, "dev-1", issuedAt+10), c)
	ub := nodeSigned(t, 2, KindOnboardingUse, useBody("offer-b", 2, "dev-2", issuedAt+10), ua)
	st := foldAll(t, []entry.Entry{g, p, a, b, c, ua, ub})
	if st.Offers["offer-a"].Status != OfferSuperseded || st.Offers["offer-a"].EndedIn != h(t, c) {
		t.Fatalf("named offer: %+v", st.Offers["offer-a"])
	}
	if !rejected(t, st, ua) || rejected(t, st, ub) {
		t.Fatalf("only the named offer is superseded: %v", st.Rejected)
	}
	if err := OfferUsable(st, "offer-a", codeHash(1), issuedAt); !errors.Is(err, ErrOfferSuperseded) {
		t.Fatalf("want ErrOfferSuperseded, got %v", err)
	}
	if err := OfferUsable(st, "offer-c", codeHash(3), issuedAt); err != nil {
		t.Fatalf("the replacement is usable: %v", err)
	}
	// The unrelated newer offer for the same account (offer-b) changed nothing.
	if st.Offers["offer-b"].Status != OfferUsed {
		t.Fatalf("offer-b: %+v", st.Offers["offer-b"])
	}
}

func TestG2FoldOffers_TwoDevicesNeedTwoCodes(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	o := signed(t, ownerCred, 3, KindOnboardingOffer, offerBody("offer-1", "human-1", 1, 2), p)
	bad := offerBody("offer-bad", "human-1", 3, 4)
	bad.DeviceCount = 3
	ob := signed(t, ownerCred, 4, KindOnboardingOffer, bad, o)
	u1 := nodeSigned(t, 1, KindOnboardingUse, useBody("offer-1", 1, "dev-1", issuedAt+10), o)
	u2 := nodeSigned(t, 2, KindOnboardingUse, useBody("offer-1", 2, "dev-2", issuedAt+10), u1)
	again := nodeSigned(t, 3, KindOnboardingUse, useBody("offer-1", 1, "dev-3", issuedAt+10), u2)
	foreign := nodeSigned(t, 4, KindOnboardingUse, useBody("offer-1", 9, "dev-4", issuedAt+10), u2)
	st := foldAll(t, []entry.Entry{g, p, o, ob, u1, u2, again, foreign})
	if rejected(t, st, u1) || rejected(t, st, u2) {
		t.Fatalf("each code works once: %v", st.Rejected)
	}
	if !rejected(t, st, again) || !rejected(t, st, foreign) || !rejected(t, st, ob) {
		t.Fatalf("reuse, a foreign code and a count mismatch are refused: %v", st.Rejected)
	}
	if err := OfferUsable(st, "offer-1", codeHash(9), issuedAt); !errors.Is(err, ErrOfferCodeUnknown) {
		t.Fatalf("want ErrOfferCodeUnknown, got %v", err)
	}
}

func TestG2FoldOffers_ExpiresAtNodeTimeAndStaysExpired(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	o := signed(t, ownerCred, 3, KindOnboardingOffer, offerBody("offer-1", "human-1", 1, 2, 3), p)
	at := issuedAt + dayMs
	early := nodeSigned(t, 1, KindOnboardingUse, useBody("offer-1", 1, "dev-1", at-1), o)
	onTime := nodeSigned(t, 2, KindOnboardingUse, useBody("offer-1", 2, "dev-2", at), early)
	later := nodeSigned(t, 3, KindOnboardingUse, useBody("offer-1", 3, "dev-3", at+10*60_000), onTime)
	st := foldAll(t, []entry.Entry{g, p, o, early, onTime, later})
	if st.Offers["offer-1"].ExpiresAtMs != at {
		t.Fatalf("default expiry is issue time plus the policy TTL: %d", st.Offers["offer-1"].ExpiresAtMs)
	}
	if rejected(t, st, early) || !rejected(t, st, onTime) || !rejected(t, st, later) {
		t.Fatalf("accepted just before expiry, refused at and after it: %v", st.Rejected)
	}
	if err := OfferUsable(st, "offer-1", codeHash(2), at-1); err != nil {
		t.Fatalf("just before expiry: %v", err)
	}
	// Ten checkpoints later (synthetic node times), still refused.
	for i := int64(0); i <= 10; i++ {
		if err := OfferUsable(st, "offer-1", codeHash(2), at+i*60_000); !errors.Is(err, ErrOfferExpired) {
			t.Fatalf("checkpoint %d: want ErrOfferExpired, got %v", i, err)
		}
	}
}

func TestG2FoldOffers_ExplicitExpiryOnlyShortens(t *testing.T) {
	g := genesisEntry(t)
	short := offerBody("offer-short", ownerID, 1)
	short.ExpiresAtMs = issuedAt + 5
	long := offerBody("offer-long", ownerID, 2)
	long.ExpiresAtMs = issuedAt + 10*dayMs
	a := signed(t, ownerCred, 2, KindOnboardingOffer, short, g)
	b := signed(t, ownerCred, 3, KindOnboardingOffer, long, a)
	st := foldAll(t, []entry.Entry{g, a, b})
	if st.Offers["offer-short"].ExpiresAtMs != issuedAt+5 || st.Offers["offer-long"].ExpiresAtMs != issuedAt+dayMs {
		t.Fatalf("expiries: %d %d", st.Offers["offer-short"].ExpiresAtMs, st.Offers["offer-long"].ExpiresAtMs)
	}
}

// genesisWithPolicy is genesisEntry with a changed policy.
func genesisWithPolicy(t *testing.T, edit func(*genesis.Policy)) entry.Entry {
	t.Helper()
	sheet := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	pol := genesis.DefaultPolicy()
	edit(&pol)
	body := genesis.Body{
		Household:       household,
		Owner:           genesis.Principal{ID: ownerID},
		OwnerCredential: genesis.Credential{ID: ownerCred, PubCOSE: bytes.Repeat([]byte{1}, 77), Alg: -7},
		FirstNode:       genesis.NodeRef{Key: keyHex(0x4e), Tier: genesis.TierTrusted},
		Quorum:          []string{keyHex(0x4e)},
		Policy:          pol,
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: sheet, AgeRecipient: bytes.Repeat([]byte{7}, 32)},
	}
	e, err := genesis.Build(body)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestG2FoldOffers_PolicyTTLZeroNeverExpires(t *testing.T) {
	g := genesisWithPolicy(t, func(p *genesis.Policy) { p.OnboardingCodeTTLMs = 0 })
	o := signed(t, ownerCred, 2, KindOnboardingOffer, offerBody("offer-1", ownerID, 1), g)
	u := nodeSigned(t, 1, KindOnboardingUse, useBody("offer-1", 1, "dev-1", issuedAt+1000*dayMs), o)
	st := foldAll(t, []entry.Entry{g, o, u})
	if rejected(t, st, u) || st.Offers["offer-1"].ExpiresAtMs != 0 {
		t.Fatalf("TTL 0 is no limit: %v %+v", st.Rejected, st.Offers["offer-1"])
	}
}

// TestG2FoldOffers_NoLaterTimeRevivesAnOffer is a property over 100 random
// runs: once OfferUsable refuses an offer, every later node time refuses it
// too, whether it expired, was revoked, superseded or its code used.
func TestG2FoldOffers_NoLaterTimeRevivesAnOffer(t *testing.T) {
	g := genesisEntry(t)
	live := signed(t, ownerCred, 2, KindOnboardingOffer, offerBody("offer-live", ownerID, 1), g)
	rev := signed(t, ownerCred, 3, KindOnboardingOffer, offerBody("offer-rev", ownerID, 2), live)
	r := signed(t, ownerCred, 4, KindOnboardingRevoke, OfferRevokeBody{OfferID: "offer-rev"}, rev)
	used := signed(t, ownerCred, 5, KindOnboardingOffer, offerBody("offer-used", ownerID, 3), r)
	u := nodeSigned(t, 1, KindOnboardingUse, useBody("offer-used", 3, "dev-1", issuedAt+1), used)
	old := signed(t, ownerCred, 6, KindOnboardingOffer, offerBody("offer-old", ownerID, 4), u)
	nb := offerBody("offer-new", ownerID, 5)
	nb.ReplacesOfferID = "offer-old"
	nw := signed(t, ownerCred, 7, KindOnboardingOffer, nb, old)
	st := foldAll(t, []entry.Entry{g, live, rev, r, used, u, old, nw})
	cases := map[string]int{"offer-live": 1, "offer-rev": 2, "offer-used": 3, "offer-old": 4, "offer-new": 5}
	rng := rand.New(rand.NewSource(23))
	for run := 0; run < 100; run++ {
		now := issuedAt + rng.Int63n(2*dayMs)
		refused := map[string]bool{}
		for step := 0; step < 20; step++ {
			for id, code := range cases {
				err := OfferUsable(st, id, codeHash(code), now)
				if refused[id] && err == nil {
					t.Fatalf("run %d: %s usable again at %d", run, id, now)
				}
				if err != nil {
					refused[id] = true
				}
			}
			now += rng.Int63n(dayMs / 2)
		}
		for _, id := range []string{"offer-rev", "offer-used", "offer-old"} {
			if !refused[id] {
				t.Fatalf("run %d: %s was never refused", run, id)
			}
		}
	}
}

func TestG2FoldOffers_HostMintedNeedsOwnerCountersignature(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	bare := nodeSigned(t, 1, KindOnboardingOffer, offerBody("offer-host", "human-1", 1), p)
	own := nodeSigned(t, 2, KindOnboardingOffer, offerBody("offer-own", ownerID, 2), p)
	fake := offerBody("offer-fake", "human-1", 3)
	fake.CountersignedBy = ownerCred // named but not signed
	forged := nodeSigned(t, 3, KindOnboardingOffer, fake, p)
	st := foldAll(t, []entry.Entry{g, p, bare, own, forged})
	for _, e := range []entry.Entry{bare, own, forged} {
		if !rejected(t, st, e) {
			t.Fatalf("a host-minted offer without the owner's countersignature applied: %s", h(t, e))
		}
		if !strings.Contains(st.Rejected[h(t, e)], "not allowed") {
			t.Fatalf("refusal reason: %s", st.Rejected[h(t, e)])
		}
	}
	if len(st.Offers) != 0 {
		t.Fatalf("offers: %v", st.Offers)
	}
}

func countersignedOffer(t *testing.T, seq uint64, b OfferBody, parents ...entry.Entry) entry.Entry {
	t.Helper()
	b.CountersignedBy = ownerCred
	e := nodeSigned(t, seq, KindOnboardingOffer, b, parents...)
	e.Signatures = []entry.Signature{{Signer: entry.Signer{Kind: entry.SignerCredential, ID: ownerCred}, Alg: "ES256", Sig: []byte{1}}}
	return e
}

func TestG2FoldOffers_HostMintedFirstCredentialIsPendingAndPowerless(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	o := countersignedOffer(t, 1, offerBody("offer-host", "human-1", 1), p)
	u := nodeSigned(t, 2, KindOnboardingUse, useBody("offer-host", 1, "dev-1", issuedAt+10), o)
	add := signed(t, "cred-new", 1, KindCredentialAdd, CredentialAddBody{
		Principal: "human-1", CredentialID: "cred-new", PubCOSE: []byte{2, 2}, Alg: -7, Device: "dev-1", AuthorPendingSeq: 1,
	}, u)
	act := signed(t, "cred-new", 2, KindPrincipalCreate,
		PrincipalCreateBody{ID: "agent-x", AccountType: AccountAgent, Rank: RankAgent}, add)
	st := foldAll(t, []entry.Entry{g, p, o, u, add, act})
	off := st.Offers["offer-host"]
	if off == nil || !off.HostMinted || off.CountersignedBy != ownerCred || rejected(t, st, u) {
		t.Fatalf("countersigned host offer: %+v %v", off, st.Rejected)
	}
	c := st.Credentials["cred-new"]
	if c == nil || c.Status != CredPending {
		t.Fatalf("first credential from a host-minted code must be pending: %+v", c)
	}
	if !rejected(t, st, act) || CanSign(c, KindPrincipalCreate) {
		t.Fatal("a pending credential signed authority")
	}
}

func TestG2FoldOffers_OnlyTheOwnerIssues(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	add := signed(t, "cred-h1", 1, KindCredentialAdd, CredentialAddBody{
		Principal: "human-1", CredentialID: "cred-h1", PubCOSE: []byte{2}, Alg: -7, Device: "d", AuthorPendingSeq: 1,
	}, p)
	ap := signed(t, "cred-h1", 2, KindCredentialApprove, TargetBody{Target: h(t, add)}, add)
	o := signed(t, "cred-h1", 3, KindOnboardingOffer, offerBody("offer-1", "human-1", 1), ap)
	st := foldAll(t, []entry.Entry{g, p, add, ap, o})
	if !rejected(t, st, o) {
		t.Fatal("a non-owner issued an offer")
	}
}

func TestG2FoldOffers_AdultOfferIsSoloApplied(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	a := create(t, 3, "agent-1", AccountAgent, RankAgent, g)
	f := newFolder()
	var solo []string
	for _, e := range []entry.Entry{g, p, a,
		signed(t, ownerCred, 4, KindOnboardingOffer, offerBody("offer-adult", "human-1", 1), p),
		signed(t, ownerCred, 5, KindOnboardingOffer, offerBody("offer-agent", "agent-1", 2), a),
	} {
		ev, err := f.Add(e)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range ev {
			if x.Kind == EventSoloApplied && strings.HasPrefix(x.Subject, "offer-") {
				solo = append(solo, x.Subject)
			}
		}
	}
	if len(solo) != 1 || solo[0] != "offer-adult" {
		t.Fatalf("solo-applied notices: %v", solo)
	}
}

func TestG2FoldOffers_PendingOffersAndAgeAsCount(t *testing.T) {
	g := genesisEntry(t)
	a := signed(t, ownerCred, 2, KindOnboardingOffer, offerBody("offer-a", ownerID, 1), g)
	b := signed(t, ownerCred, 3, KindOnboardingOffer, offerBody("offer-b", ownerID, 2), a)
	c := signed(t, ownerCred, 4, KindOnboardingOffer, offerBody("offer-c", ownerID, 3), b)
	r := signed(t, ownerCred, 5, KindOnboardingRevoke, OfferRevokeBody{OfferID: "offer-b"}, c)
	st := foldAll(t, []entry.Entry{g, a, b, c, r})
	var ids []string
	for _, o := range st.PendingOffers() {
		ids = append(ids, o.ID)
	}
	if strings.Join(ids, ",") != "offer-a,offer-c" {
		t.Fatalf("outstanding offers: %v", ids)
	}
	if n := st.OffersIssuedSince(st.Offers["offer-a"]); n != 2 {
		t.Fatalf("offers issued since offer-a: %d", n)
	}
	if n := st.OffersIssuedSince(st.Offers["offer-c"]); n != 0 {
		t.Fatalf("offers issued since offer-c: %d", n)
	}
}

func TestG2FoldOffers_ImportedAccountNeedsAnOffer(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	st, err := Fold([]entry.Entry{g, p}, allowAll{})
	if err != nil {
		t.Fatal(err)
	}
	st.Principals["human-1"].Imported = true
	u := nodeSigned(t, 1, KindOnboardingUse, useBody("no-such-offer", 1, "dev-1", issuedAt), p)
	if _, err := Apply(st, u, allowAll{}); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("an imported account joined without an offer: %v", err)
	}
}

func TestG2FoldOffers_SessionRevokeAllIsIdempotent(t *testing.T) {
	g := genesisEntry(t)
	p := create(t, 2, "human-1", AccountHuman, RankAdult, g)
	one := signed(t, ownerCred, 3, KindSessionRevoke, SessionRevokeBody{SessionID: "sess-9"}, p)
	all := signed(t, ownerCred, 4, KindSessionRevokeAll, SessionRevokeAllBody{Principal: "human-1"}, one)
	st := foldAll(t, []entry.Entry{g, p, one, all})
	at, _ := st.PosOf(h(t, all))
	if st.SessionsRevokedAt["human-1"] != at || at == 0 {
		t.Fatalf("revoke_all position %d, recorded %d", at, st.SessionsRevokedAt["human-1"])
	}
	for pos := uint64(0); pos <= at; pos++ {
		for _, s := range []string{"sess-1", "sess-2", "sess-3"} {
			if !SessionRevoked(st, "human-1", s, pos) {
				t.Fatalf("session %s certified at %d not revoked", s, pos)
			}
		}
	}
	if SessionRevoked(st, ownerID, "sess-1", 1) || !SessionRevoked(st, ownerID, "sess-9", 1) {
		t.Fatal("revoke_all reached another principal, or session.revoke missed its session")
	}
	again := signed(t, ownerCred, 5, KindSessionRevokeAll, SessionRevokeAllBody{Principal: "human-1"}, all)
	twice := signed(t, ownerCred, 6, KindSessionRevoke, SessionRevokeBody{SessionID: "sess-9"}, again)
	st2 := foldAll(t, []entry.Entry{g, p, one, all, again, twice})
	if rejected(t, st2, again) || rejected(t, st2, twice) {
		t.Fatalf("a repeated revocation is refused: %v", st2.Rejected)
	}
	for pos := uint64(0); pos <= at; pos++ {
		if !SessionRevoked(st2, "human-1", "sess-1", pos) {
			t.Fatalf("a second revoke_all un-revoked a session at %d", pos)
		}
	}
	if st2.RevokedSessions["sess-9"] != h(t, one) {
		t.Fatal("a repeated session.revoke changed the first revocation")
	}
}

func TestG2FoldOffers_NoStartOfValidityField(t *testing.T) {
	banned := []string{"not" + "before", "unlock" + "at", "cool" + "ing", "cool" + "off", "delay" + "until"}
	for _, typ := range []reflect.Type{reflect.TypeOf(Offer{}), reflect.TypeOf(OfferBody{}), reflect.TypeOf(OfferUseBody{}), reflect.TypeOf(OfferRevokeBody{})} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			for _, name := range []string{f.Name, f.Tag.Get("json")} {
				n := strings.ToLower(strings.ReplaceAll(name, "_", ""))
				for _, b := range banned {
					if strings.Contains(n, b) {
						t.Fatalf("%s.%s grants power by time", typ.Name(), f.Name)
					}
				}
			}
		}
	}
}
