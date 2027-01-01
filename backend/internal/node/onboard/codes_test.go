package onboard

import (
	"errors"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/peer"
)

// fakeHasher counts how often a redeem actually reaches a hash comparison.
type fakeHasher struct {
	inner Hasher
	calls int
}

func (f *fakeHasher) Hash(code string) string {
	f.calls++
	return f.inner.Hash(code)
}

// fakeOffers is the fold-backed offer view, with the same monotone expiry rule:
// once an offer is expired at a node time it stays expired at every later one.
type fakeOffers struct {
	account string
	tiers   []string
	offers  map[string]fakeOffer
	used    map[string]bool
}

type fakeOffer struct {
	account   string
	tiers     []string
	expiresAt int64
	status    string
}

func newFakeOffers(account string, tiers []string) *fakeOffers {
	return &fakeOffers{
		account: account,
		tiers:   tiers,
		offers:  map[string]fakeOffer{},
		used:    map[string]bool{},
	}
}

func (f *fakeOffers) add(offerID string, expiresAt int64) {
	f.offers[offerID] = fakeOffer{account: f.account, tiers: f.tiers, expiresAt: expiresAt, status: fold.OfferOpen}
}

func (f *fakeOffers) revoke(offerID string) {
	if o := f.offers[offerID]; o.status == fold.OfferOpen {
		o.status = fold.OfferRevoked
		f.offers[offerID] = o
	}
}

func (f *fakeOffers) Usable(offerID, codeHash string, nowMs int64) error {
	o, ok := f.offers[offerID]
	if !ok {
		return fold.ErrOfferUnknown
	}
	switch o.status {
	case fold.OfferRevoked:
		return fold.ErrOfferRevoked
	case fold.OfferSuperseded:
		return fold.ErrOfferSuperseded
	case fold.OfferOpen:
	default:
		return fold.ErrOfferCodeUsed
	}
	if f.used[codeHash] {
		return fold.ErrOfferCodeUsed
	}
	if o.expiresAt > 0 && nowMs >= o.expiresAt {
		return fold.ErrOfferExpired
	}
	return nil
}

func (f *fakeOffers) Offer(offerID string) (OfferInfo, bool) {
	o, ok := f.offers[offerID]
	if !ok {
		return OfferInfo{}, false
	}
	return OfferInfo{Account: o.account, Tiers: append([]string{}, o.tiers...)}, true
}

// fixedClock is a node time that only tests move.
type fixedClock struct{ ms int64 }

func (c *fixedClock) now() int64 { return c.ms }

func (c *fixedClock) advance(d time.Duration) { c.ms += d.Milliseconds() }

// sleeper records every delay a redeem asked for instead of waiting.
type sleeper struct{ waits []time.Duration }

func (s *sleeper) sleep(d time.Duration) { s.waits = append(s.waits, d) }

// deterministic source: the same bytes in the same order on every run.
type seqSource struct{ n byte }

func (s *seqSource) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = s.n
		s.n++
	}
	return len(p), nil
}

type harness struct {
	svc    *Service
	offers *fakeOffers
	clock  *fixedClock
	sleep  *sleeper
	hasher *fakeHasher
}

func newHarness(t *testing.T, burst int) *harness {
	t.Helper()
	clock := &fixedClock{ms: 1_700_000_000_000}
	offers := newFakeOffers("owner-1", []string{fold.TierTrusted})
	offers.add("offer-1", clock.ms+24*60*60*1000)
	sl := &sleeper{}
	h := &fakeHasher{inner: SHA256{}}
	svc := New(Config{
		Bucket: peer.NewBucket(1, burst, clock.now),
		Delay:  peer.NewFailureDelay(),
		Sleep:  sl.sleep,
		Hasher: h,
		Clock:  clock.now,
		Offers: offers,
	})
	return &harness{svc: svc, offers: offers, clock: clock, sleep: sl, hasher: h}
}

func mintOne(t *testing.T, h *harness, offerID string) Minted {
	t.Helper()
	m, err := h.svc.Mint(offerID, 1, &seqSource{})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	return m
}

func TestG2Onboard_MintCountAndLength(t *testing.T) {
	h := newHarness(t, 100)
	m, err := h.svc.Mint("offer-1", 3, &seqSource{})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if len(m.Codes) != 3 || len(m.Hashes) != 3 || len(m.Payloads) != 3 {
		t.Fatalf("mint gave %d codes, %d hashes, %d payloads", len(m.Codes), len(m.Hashes), len(m.Payloads))
	}
	seen := map[string]bool{}
	for i, c := range m.Codes {
		if len(c) != CodeLen {
			t.Fatalf("code %d has length %d, want %d", i, len(c), CodeLen)
		}
		if strings.ContainsRune(c, '=') {
			t.Fatalf("code %d is padded", i)
		}
		if seen[c] {
			t.Fatalf("code %d repeats", i)
		}
		seen[c] = true
		if len(m.Hashes[i]) != 64 {
			t.Fatalf("hash %d is not SHA-256 hex", i)
		}
		if m.Payloads[i] != QRPrefix+c {
			t.Fatalf("payload %d is not the QR payload", i)
		}
	}
}

func TestG2Onboard_MintTwoDevicesTwoCodes(t *testing.T) {
	h := newHarness(t, 100)
	m, err := h.svc.Mint("offer-1", 2, &seqSource{})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if m.Codes[0] == m.Codes[1] {
		t.Fatal("two devices drew the same code")
	}
	if m.Hashes[0] == m.Hashes[1] {
		t.Fatal("two devices drew the same code hash")
	}
	for i := 0; i < 2; i++ {
		if _, err := h.svc.Redeem(m.Codes[i], "peer-1", "owner-1", "device-"+string(rune('1'+i))); err != nil {
			t.Fatalf("redeem device %d: %v", i, err)
		}
	}
}

func TestG2Onboard_MintNeedsDevices(t *testing.T) {
	h := newHarness(t, 100)
	if _, err := h.svc.Mint("offer-1", 0, &seqSource{}); !errors.Is(err, ErrDeviceCount) {
		t.Fatalf("mint with no device: err = %v, want ErrDeviceCount", err)
	}
	if _, err := h.svc.Mint("", 1, &seqSource{}); !errors.Is(err, ErrDeviceCount) {
		t.Fatalf("mint with no offer id: err = %v, want ErrDeviceCount", err)
	}
}

func TestG2Onboard_StoreKeepsHashesOnly(t *testing.T) {
	h := newHarness(t, 100)
	m, err := h.svc.Mint("offer-1", 2, &seqSource{})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if _, err := h.svc.Redeem(m.Codes[0], "peer-1", "owner-1", "device-1"); err != nil {
		t.Fatalf("redeem: %v", err)
	}
	dump := strings.Join(h.svc.Dump(), "\n")
	for i, c := range m.Codes {
		if strings.Contains(dump, c) {
			t.Fatalf("store dump holds the raw code of device %d", i)
		}
		if strings.Contains(dump, QRPrefix+c) {
			t.Fatalf("store dump holds the QR payload of device %d", i)
		}
	}
	found := false
	for _, hh := range h.svc.Dump() {
		if hh == m.Hashes[0] {
			found = true
		}
	}
	if !found {
		t.Fatal("store keeps no hash of the redeemed code")
	}
}

func TestG2Onboard_RedeemOnceThenRefused(t *testing.T) {
	h := newHarness(t, 100)
	m := mintOne(t, h, "offer-1")
	res, err := h.svc.Redeem(m.Codes[0], "peer-1", "owner-1", "device-1")
	if err != nil {
		t.Fatalf("first redeem: %v", err)
	}
	if res.Body.OfferID != "offer-1" || res.Body.CodeHash != m.Hashes[0] ||
		res.Body.Device != "device-1" || res.Body.NodeTimeMs != h.clock.ms {
		t.Fatalf("entry body is %+v", res.Body)
	}
	if _, err := h.svc.Redeem(m.Codes[0], "peer-1", "owner-1", "device-1"); !errors.Is(err, ErrCodeUsed) {
		t.Fatalf("second redeem: err = %v, want ErrCodeUsed", err)
	}
}

func TestG2Onboard_WrongAccountRefused(t *testing.T) {
	h := newHarness(t, 100)
	m := mintOne(t, h, "offer-1")
	_, err := h.svc.Redeem(m.Codes[0], "peer-1", "agent-1", "device-1")
	if !errors.Is(err, ErrAccountMismatch) {
		t.Fatalf("err = %v, want ErrAccountMismatch", err)
	}
	// The refusal counts as a failure but the code is still unused.
	if len(h.sleep.waits) != 1 || h.sleep.waits[0] != 250*time.Millisecond {
		t.Fatalf("waits = %v", h.sleep.waits)
	}
	if _, err := h.svc.Redeem(m.Codes[0], "peer-1", "owner-1", "device-1"); err != nil {
		t.Fatalf("the right account still redeems: %v", err)
	}
}

func TestG2Onboard_BucketRunsBeforeAnyHash(t *testing.T) {
	h := newHarness(t, 2)
	m := mintOne(t, h, "offer-1")
	if _, err := h.svc.Redeem(m.Codes[0], "peer-1", "owner-1", "device-1"); err != nil {
		t.Fatalf("first: %v", err)
	}
	if _, err := h.svc.Redeem(m.Codes[0], "peer-1", "owner-1", "device-1"); !errors.Is(err, ErrCodeUsed) {
		t.Fatalf("second: err = %v, want ErrCodeUsed", err)
	}
	calls := h.hasher.calls
	if calls == 0 {
		t.Fatal("the fake hasher was never used")
	}
	if _, err := h.svc.Redeem("no-such-code", "peer-1", "owner-1", "device-2"); !errors.Is(err, ErrFlooded) {
		t.Fatalf("flood: err = %v, want ErrFlooded", err)
	}
	if h.hasher.calls != calls {
		t.Fatalf("the bucket refusal still hashed: %d calls before, %d after", calls, h.hasher.calls)
	}
}

func TestG2Onboard_FailureDelayGrowsToFourSecondsAndStays(t *testing.T) {
	h := newHarness(t, 1000)
	want := []time.Duration{
		250 * time.Millisecond,
		500 * time.Millisecond,
		1000 * time.Millisecond,
		2000 * time.Millisecond,
		4000 * time.Millisecond,
		4000 * time.Millisecond,
		4000 * time.Millisecond,
	}
	for i := range want {
		if _, err := h.svc.Redeem("wrong-code", "peer-1", "owner-1", "device-1"); !errors.Is(err, ErrCodeUnknown) {
			t.Fatalf("wrong code %d: err = %v, want ErrCodeUnknown", i, err)
		}
	}
	if len(h.sleep.waits) != len(want) {
		t.Fatalf("waits = %v, want %d", h.sleep.waits, len(want))
	}
	for i, w := range want {
		if h.sleep.waits[i] != w {
			t.Fatalf("wait %d = %v, want %v", i, h.sleep.waits[i], w)
		}
	}
	// A correct code is never refused because of the delay.
	m := mintOne(t, h, "offer-1")
	if _, err := h.svc.Redeem(m.Codes[0], "peer-1", "owner-1", "device-1"); err != nil {
		t.Fatalf("correct code after the delay: %v", err)
	}
}

func TestG2Onboard_ExpiredOfferRefusedAndStaysRefused(t *testing.T) {
	h := newHarness(t, 1000)
	m := mintOne(t, h, "offer-1")
	h.clock.advance(24 * time.Hour)
	_, err := h.svc.Redeem(m.Codes[0], "peer-1", "owner-1", "device-1")
	if !errors.Is(err, ErrOfferUnusable) || !errors.Is(err, fold.ErrOfferExpired) {
		t.Fatalf("err = %v, want an expired offer refusal", err)
	}
	h.clock.advance(48 * time.Hour)
	if _, err := h.svc.Redeem(m.Codes[0], "peer-1", "owner-1", "device-1"); !errors.Is(err, fold.ErrOfferExpired) {
		t.Fatalf("later redeem: err = %v, want the offer still expired", err)
	}
}

func TestG2Onboard_RevokedOfferRefused(t *testing.T) {
	h := newHarness(t, 1000)
	m := mintOne(t, h, "offer-1")
	h.offers.revoke("offer-1")
	_, err := h.svc.Redeem(m.Codes[0], "peer-1", "owner-1", "device-1")
	if !errors.Is(err, fold.ErrOfferRevoked) {
		t.Fatalf("err = %v, want a revoked offer refusal", err)
	}
}

func TestG2Onboard_OneCodePerDevice(t *testing.T) {
	h := newHarness(t, 100)
	m, err := h.svc.Mint("offer-1", 2, &seqSource{})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if _, err := h.svc.Redeem(m.Codes[0], "peer-1", "owner-1", "device-1"); err != nil {
		t.Fatalf("first device: %v", err)
	}
	if _, err := h.svc.Redeem(m.Codes[1], "peer-1", "owner-1", "device-1"); !errors.Is(err, ErrDeviceUsed) {
		t.Fatalf("second code for the same device: err = %v, want ErrDeviceUsed", err)
	}
	if _, err := h.svc.Redeem(m.Codes[1], "peer-1", "owner-1", "device-2"); err != nil {
		t.Fatalf("second device: %v", err)
	}
}

func TestG2Onboard_TierBinding(t *testing.T) {
	h := newHarness(t, 100)
	m := mintOne(t, h, "offer-1")
	if _, err := h.svc.RedeemTier(m.Codes[0], "peer-1", "owner-1", "personal", "device-1"); !errors.Is(err, ErrTierNotAllowed) {
		t.Fatalf("err = %v, want ErrTierNotAllowed", err)
	}
	if _, err := h.svc.RedeemTier(m.Codes[0], "peer-1", "owner-1", fold.TierTrusted, "device-1"); err != nil {
		t.Fatalf("allowed tier: %v", err)
	}
}

func TestG2Onboard_UnknownCodeRefused(t *testing.T) {
	h := newHarness(t, 100)
	if _, err := h.svc.Redeem("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "peer-1", "owner-1", "device-1"); !errors.Is(err, ErrCodeUnknown) {
		t.Fatalf("err = %v, want ErrCodeUnknown", err)
	}
}

func TestG2Onboard_NoCodeInAnyErrorString(t *testing.T) {
	h := newHarness(t, 1000)
	m, err := h.svc.Mint("offer-1", 2, &seqSource{})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	cases := []struct {
		code string
		dev  string
		want error
	}{
		{m.Codes[0], "device-1", nil},
		{m.Codes[0], "device-1", ErrCodeUsed},
		{"wrong-code", "device-2", ErrCodeUnknown},
		{m.Codes[1], "device-1", ErrDeviceUsed},
	}
	for i, c := range cases {
		_, err := h.svc.Redeem(c.code, "peer-1", "owner-1", c.dev)
		if c.want != nil && !errors.Is(err, c.want) {
			t.Fatalf("case %d: err = %v, want %v", i, err, c.want)
		}
		if err == nil {
			continue
		}
		text := err.Error()
		for _, code := range m.Codes {
			if strings.Contains(text, code) {
				t.Fatalf("case %d: the error string holds a code", i)
			}
			if strings.Contains(text, QRPrefix+code) {
				t.Fatalf("case %d: the error string holds a QR payload", i)
			}
		}
	}
}

func TestG2Onboard_LogRedactsCodes(t *testing.T) {
	h := newHarness(t, 100)
	m := mintOne(t, h, "offer-1")
	line := LogLine("redeem", "offer_id", "offer-1", "code", m.Codes[0], "code_hash", m.Hashes[0])
	if strings.Contains(line, m.Codes[0]) {
		t.Fatal("the log line holds the code")
	}
	if !strings.Contains(line, Redacted) {
		t.Fatal("the log line does not redact the unknown key")
	}
	if !strings.Contains(line, "offer_id=offer-1") || !strings.Contains(line, "code_hash="+m.Hashes[0]) {
		t.Fatalf("the log line dropped an allow-listed field: %s", line)
	}
}
