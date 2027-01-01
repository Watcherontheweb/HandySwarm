package onboard_test

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"skeinworks/shim/internal/node/onboard"
	"skeinworks/shim/internal/node/peer"
)

// fakeOffers is a controllable Offers implementation so redeem paths can be
// exercised without a fold state.
type fakeOffers struct {
	info   onboard.OfferInfo
	ok     bool
	usable error
}

func (f fakeOffers) Usable(offerID, codeHash string, nowMs int64) error {
	return f.usable
}

func (f fakeOffers) Offer(offerID string) (onboard.OfferInfo, bool) {
	return f.info, f.ok
}

// constReader always yields the same bytes, so a two-device mint draws the same
// code twice and trips the duplicate guard.
type constReader struct{ data []byte }

func (r constReader) Read(p []byte) (int, error) {
	return copy(p, r.data), nil
}

// errReader fails immediately, standing in for a source with too little
// randomness.
type errReader struct{}

func (errReader) Read(p []byte) (int, error) { return 0, io.EOF }

func fixedClock(ms int64) func() int64 { return func() int64 { return ms } }

func mintOne(t *testing.T, svc *onboard.Service, offerID string) onboard.Minted {
	t.Helper()
	m, err := svc.Mint(offerID, 1, nil)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if len(m.Codes) != 1 || len(m.Hashes) != 1 || len(m.Payloads) != 1 {
		t.Fatalf("Mint returned %d codes, %d hashes, %d payloads", len(m.Codes), len(m.Hashes), len(m.Payloads))
	}
	return m
}

func TestG3Onboard_LogLineAllowList(t *testing.T) {
	line := onboard.LogLine("redeem",
		"offer_id", "offer-1",
		"code", "SECRET-CODE",
		"result", "ok",
	)
	if !strings.Contains(line, "onboard redeem") {
		t.Errorf("line missing op: %q", line)
	}
	if !strings.Contains(line, "offer_id=offer-1") {
		t.Errorf("line missing allow-listed offer_id: %q", line)
	}
	if !strings.Contains(line, "result=ok") {
		t.Errorf("line missing allow-listed result: %q", line)
	}
	if strings.Contains(line, "SECRET-CODE") {
		t.Errorf("line leaked a non-allow-listed value: %q", line)
	}
	if !strings.Contains(line, "redacted="+onboard.Redacted) {
		t.Errorf("line missing redaction marker: %q", line)
	}
}

func TestG3Onboard_LogLineDropsOddTail(t *testing.T) {
	line := onboard.LogLine("mint", "offer_id", "offer-1", "dangling")
	if strings.Contains(line, "dangling") {
		t.Errorf("odd trailing key leaked: %q", line)
	}
	if !strings.Contains(line, "offer_id=offer-1") {
		t.Errorf("line missing allow-listed offer_id: %q", line)
	}
}

func TestG3Onboard_SHA256Hash(t *testing.T) {
	h := (onboard.SHA256{}).Hash("abc")
	if len(h) != 64 {
		t.Errorf("hash length = %d, want 64", len(h))
	}
	if h != (onboard.SHA256{}).Hash("abc") {
		t.Error("hash is not deterministic")
	}
	if h == (onboard.SHA256{}).Hash("abd") {
		t.Error("distinct codes produced the same hash")
	}
}

func TestG3Onboard_FoldGateNilState(t *testing.T) {
	var g onboard.FoldGate
	if err := g.Usable("offer-1", "hash", 0); !errors.Is(err, onboard.ErrOfferUnknown) {
		t.Errorf("Usable on nil state = %v, want ErrOfferUnknown", err)
	}
	if _, ok := g.Offer("offer-1"); ok {
		t.Error("Offer on nil state reported ok, want false")
	}
}

func TestG3Onboard_MintErrors(t *testing.T) {
	svc := onboard.New(onboard.Config{Clock: fixedClock(1)})
	if _, err := svc.Mint("", 1, nil); !errors.Is(err, onboard.ErrDeviceCount) {
		t.Errorf("Mint with empty offer id = %v, want ErrDeviceCount", err)
	}
	if _, err := svc.Mint("offer-1", 0, nil); !errors.Is(err, onboard.ErrDeviceCount) {
		t.Errorf("Mint with zero devices = %v, want ErrDeviceCount", err)
	}
	if _, err := svc.Mint("offer-1", 1, errReader{}); !errors.Is(err, onboard.ErrShortRandom) {
		t.Errorf("Mint with short random = %v, want ErrShortRandom", err)
	}
}

func TestG3Onboard_MintDuplicateCode(t *testing.T) {
	svc := onboard.New(onboard.Config{Clock: fixedClock(1)})
	_, err := svc.Mint("offer-1", 2, constReader{data: make([]byte, onboard.CodeBytes)})
	if !errors.Is(err, onboard.ErrShortRandom) {
		t.Errorf("Mint with duplicate draw = %v, want ErrShortRandom", err)
	}
}

func TestG3Onboard_MintShape(t *testing.T) {
	svc := onboard.New(onboard.Config{Clock: fixedClock(1)})
	m := mintOne(t, svc, "offer-1")
	if m.OfferID != "offer-1" {
		t.Errorf("OfferID = %q, want offer-1", m.OfferID)
	}
	if len(m.Codes[0]) != onboard.CodeLen {
		t.Errorf("code length = %d, want %d", len(m.Codes[0]), onboard.CodeLen)
	}
	if !strings.HasPrefix(m.Payloads[0], onboard.QRPrefix) {
		t.Errorf("payload missing QR prefix: %q", m.Payloads[0])
	}
	if len(m.Hashes[0]) != 64 {
		t.Errorf("hash length = %d, want 64", len(m.Hashes[0]))
	}
}

func TestG3Onboard_RedeemFlooded(t *testing.T) {
	b := peer.NewBucket(0, 1, func() int64 { return 0 })
	_ = b.Allow("peer-flood") // drain any initial token so the bucket is empty
	svc := onboard.New(onboard.Config{
		Bucket: b,
		Clock:  fixedClock(1),
		Offers: fakeOffers{info: onboard.OfferInfo{Account: "acct-1"}, ok: true},
	})
	m := mintOne(t, svc, "offer-1")
	_, err := svc.Redeem(m.Codes[0], "peer-flood", "acct-1", "device-1")
	if !errors.Is(err, onboard.ErrFlooded) {
		t.Errorf("Redeem on flooded peer = %v, want ErrFlooded", err)
	}
}

func TestG3Onboard_RedeemNeedsCodeAndDevice(t *testing.T) {
	svc := onboard.New(onboard.Config{
		Clock:  fixedClock(1),
		Offers: fakeOffers{info: onboard.OfferInfo{Account: "acct-1"}, ok: true},
	})
	m := mintOne(t, svc, "offer-1")
	if _, err := svc.Redeem("", "peer-1", "acct-1", "device-1"); err == nil {
		t.Error("Redeem with empty code succeeded, want error")
	}
	if _, err := svc.Redeem(m.Codes[0], "peer-1", "acct-1", ""); err == nil {
		t.Error("Redeem with empty device succeeded, want error")
	}
}

func TestG3Onboard_RedeemUnknownCode(t *testing.T) {
	svc := onboard.New(onboard.Config{
		Clock:  fixedClock(1),
		Offers: fakeOffers{info: onboard.OfferInfo{Account: "acct-1"}, ok: true},
	})
	_, err := svc.Redeem("not-a-minted-code", "peer-1", "acct-1", "device-1")
	if !errors.Is(err, onboard.ErrCodeUnknown) {
		t.Errorf("Redeem with unknown code = %v, want ErrCodeUnknown", err)
	}
}

func TestG3Onboard_RedeemNoOffers(t *testing.T) {
	svc := onboard.New(onboard.Config{Clock: fixedClock(1)})
	m := mintOne(t, svc, "offer-1")
	_, err := svc.Redeem(m.Codes[0], "peer-1", "acct-1", "device-1")
	if !errors.Is(err, onboard.ErrOfferUnknown) {
		t.Errorf("Redeem with no offers = %v, want ErrOfferUnknown", err)
	}
}

func TestG3Onboard_RedeemOfferUnknown(t *testing.T) {
	svc := onboard.New(onboard.Config{
		Clock:  fixedClock(1),
		Offers: fakeOffers{ok: false},
	})
	m := mintOne(t, svc, "offer-1")
	_, err := svc.Redeem(m.Codes[0], "peer-1", "acct-1", "device-1")
	if !errors.Is(err, onboard.ErrOfferUnknown) {
		t.Errorf("Redeem with unknown offer = %v, want ErrOfferUnknown", err)
	}
}

func TestG3Onboard_RedeemOfferUnusable(t *testing.T) {
	gateErr := errors.New("gate: expired")
	svc := onboard.New(onboard.Config{
		Clock:  fixedClock(1),
		Offers: fakeOffers{info: onboard.OfferInfo{Account: "acct-1"}, ok: true, usable: gateErr},
	})
	m := mintOne(t, svc, "offer-1")
	_, err := svc.Redeem(m.Codes[0], "peer-1", "acct-1", "device-1")
	if !errors.Is(err, onboard.ErrOfferUnusable) {
		t.Errorf("Redeem with unusable offer = %v, want ErrOfferUnusable", err)
	}
	if !errors.Is(err, gateErr) {
		t.Errorf("Redeem error does not unwrap to the gate error: %v", err)
	}
	if !strings.Contains(err.Error(), onboard.ErrOfferUnusable.Error()) {
		t.Errorf("error text missing ErrOfferUnusable: %q", err.Error())
	}
}

func TestG3Onboard_RedeemAccountMismatch(t *testing.T) {
	svc := onboard.New(onboard.Config{
		Clock:  fixedClock(1),
		Offers: fakeOffers{info: onboard.OfferInfo{Account: "acct-1"}, ok: true},
	})
	m := mintOne(t, svc, "offer-1")
	_, err := svc.Redeem(m.Codes[0], "peer-1", "acct-2", "device-1")
	if !errors.Is(err, onboard.ErrAccountMismatch) {
		t.Errorf("Redeem with wrong account = %v, want ErrAccountMismatch", err)
	}
}

func TestG3Onboard_RedeemTierNotAllowed(t *testing.T) {
	svc := onboard.New(onboard.Config{
		Clock:  fixedClock(1),
		Offers: fakeOffers{info: onboard.OfferInfo{Account: "acct-1", Tiers: []string{"adult"}}, ok: true},
	})
	m := mintOne(t, svc, "offer-1")
	_, err := svc.RedeemTier(m.Codes[0], "peer-1", "acct-1", "child", "device-1")
	if !errors.Is(err, onboard.ErrTierNotAllowed) {
		t.Errorf("RedeemTier with disallowed tier = %v, want ErrTierNotAllowed", err)
	}
}

func TestG3Onboard_RedeemSuccess(t *testing.T) {
	svc := onboard.New(onboard.Config{
		Clock:  fixedClock(1234),
		Offers: fakeOffers{info: onboard.OfferInfo{Account: "acct-1", Tiers: []string{"adult"}}, ok: true},
	})
	m := mintOne(t, svc, "offer-1")
	res, err := svc.RedeemTier(m.Codes[0], "peer-1", "acct-1", "adult", "device-1")
	if err != nil {
		t.Fatalf("RedeemTier: %v", err)
	}
	if res.OfferID != "offer-1" || res.Account != "acct-1" || res.Device != "device-1" || res.Tier != "adult" {
		t.Errorf("unexpected redeem result: %+v", res)
	}
	if res.NodeTimeMs != 1234 {
		t.Errorf("NodeTimeMs = %d, want 1234", res.NodeTimeMs)
	}
	if res.CodeHash != m.Hashes[0] {
		t.Errorf("CodeHash = %q, want %q", res.CodeHash, m.Hashes[0])
	}
	if res.Body.OfferID != "offer-1" || res.Body.CodeHash != m.Hashes[0] || res.Body.Device != "device-1" {
		t.Errorf("unexpected body: %+v", res.Body)
	}
}

func TestG3Onboard_RedeemCodeUsed(t *testing.T) {
	svc := onboard.New(onboard.Config{
		Clock:  fixedClock(1),
		Offers: fakeOffers{info: onboard.OfferInfo{Account: "acct-1"}, ok: true},
	})
	m := mintOne(t, svc, "offer-1")
	if _, err := svc.Redeem(m.Codes[0], "peer-1", "acct-1", "device-1"); err != nil {
		t.Fatalf("first Redeem: %v", err)
	}
	_, err := svc.Redeem(m.Codes[0], "peer-1", "acct-1", "device-2")
	if !errors.Is(err, onboard.ErrCodeUsed) {
		t.Errorf("second Redeem = %v, want ErrCodeUsed", err)
	}
}

func TestG3Onboard_RedeemDeviceUsed(t *testing.T) {
	svc := onboard.New(onboard.Config{
		Clock:  fixedClock(1),
		Offers: fakeOffers{info: onboard.OfferInfo{Account: "acct-1"}, ok: true},
	})
	m1 := mintOne(t, svc, "offer-1")
	m2 := mintOne(t, svc, "offer-1")
	if _, err := svc.Redeem(m1.Codes[0], "peer-1", "acct-1", "device-1"); err != nil {
		t.Fatalf("first Redeem: %v", err)
	}
	_, err := svc.Redeem(m2.Codes[0], "peer-1", "acct-1", "device-1")
	if !errors.Is(err, onboard.ErrDeviceUsed) {
		t.Errorf("Redeem of a second code for an onboarded device = %v, want ErrDeviceUsed", err)
	}
}

func TestG3Onboard_FailureDelayRecorded(t *testing.T) {
	var slept []time.Duration
	sleeper := func(d time.Duration) { slept = append(slept, d) }
	svc := onboard.New(onboard.Config{
		Clock:  fixedClock(1),
		Delay:  peer.NewFailureDelay(),
		Sleep:  sleeper,
		Offers: fakeOffers{info: onboard.OfferInfo{Account: "acct-1"}, ok: true},
	})
	if _, err := svc.Redeem("not-a-minted-code", "peer-1", "acct-1", "device-1"); !errors.Is(err, onboard.ErrCodeUnknown) {
		t.Fatalf("Redeem with unknown code = %v, want ErrCodeUnknown", err)
	}
	if len(slept) == 0 {
		t.Error("failure did not wait through the injected sleeper")
	}
	for _, d := range slept {
		if d < 0 {
			t.Errorf("negative delay %v", d)
		}
	}
}

func TestG3Onboard_DumpKeepsNoRawCode(t *testing.T) {
	svc := onboard.New(onboard.Config{
		Clock:  fixedClock(1),
		Offers: fakeOffers{info: onboard.OfferInfo{Account: "acct-1"}, ok: true},
	})
	m := mintOne(t, svc, "offer-1")
	if _, err := svc.Redeem(m.Codes[0], "peer-1", "acct-1", "device-1"); err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	for _, s := range svc.Dump() {
		if s == m.Codes[0] {
			t.Error("Dump leaked a raw code")
		}
		if strings.Contains(s, m.Codes[0]) {
			t.Errorf("Dump entry contains a raw code: %q", s)
		}
	}
}
