// Package onboard holds the onboarding code mechanics of plan 3.8: minting,
// storing and redeeming the one-time codes an owner hands to a new device.
//
// Rules this package keeps:
//
//   - A code is 256 bits of randomness, printed as 52 base32 characters without
//     padding. Only the SHA-256 hex of a code is ever stored, so a store dump
//     can never leak a code.
//   - Codes are never logged. LogLine only emits allow-listed keys and drops
//     everything else behind Redacted.
//   - Redeem checks the per-peer bucket first, then hashes, then compares. A
//     flood never reaches the hash comparison, and a wrong code never blocks an
//     account or the owner: failures only add a bounded delay, capped at four
//     seconds, and never a lockout.
//   - Time only takes power away. Offer usability, expiry included, is decided
//     by the injected offer gate, whose production adapter is fold.OfferUsable.
package onboard

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/peer"
)

// QRPrefix is the prefix of the payload a device's QR code carries. No image is
// drawn here: Mint only returns the payload string.
const QRPrefix = "skein-onboard:1:"

// CodeBytes is the randomness behind one code: 256 bits.
const CodeBytes = 32

// CodeLen is the length of the printed code: 52 base32 characters, no padding.
const CodeLen = 52

// MaxFailureDelayMs is the cap of the repeated-failure delay. It is a delay,
// never a lockout, and it never refuses a correct code.
const MaxFailureDelayMs = 4000

// Redacted stands in for anything that must not reach a log.
const Redacted = "[redacted]"

// Refusals. Compare with errors.Is. None of them ever carries a code.
var (
	// ErrFlooded is the per-peer bucket refusal: too many requests, and no code
	// was looked at.
	ErrFlooded = errors.New("onboard: peer is rate limited")
	// ErrCodeUnknown is a code that is not one of this node's minted codes.
	ErrCodeUnknown = errors.New("onboard: unknown onboarding code")
	// ErrCodeUsed is the second redeem of a code: codes are single use.
	ErrCodeUsed = errors.New("onboard: onboarding code already used")
	// ErrAccountMismatch is a code offered for an account other than its own.
	ErrAccountMismatch = errors.New("onboard: code is not for this account")
	// ErrTierNotAllowed is a tier the offer does not allow.
	ErrTierNotAllowed = errors.New("onboard: tier is not allowed by the offer")
	// ErrDeviceUsed is a second code for a device that is already onboarded.
	ErrDeviceUsed = errors.New("onboard: device is already onboarded")
	// ErrOfferUnusable wraps the offer gate's refusal: revoked, superseded,
	// expired or otherwise not usable.
	ErrOfferUnusable = errors.New("onboard: offer is not usable")
	// ErrOfferUnknown is a code whose offer this node does not know.
	ErrOfferUnknown = errors.New("onboard: no such onboarding offer")
	// ErrDeviceCount is a mint with no device to onboard.
	ErrDeviceCount = errors.New("onboard: an offer needs at least one device")
	// ErrShortRandom is a source that gave too little randomness for a code.
	ErrShortRandom = errors.New("onboard: not enough randomness for a code")
)

// offerUnusableError wraps the offer gate's refusal. It stays comparable with
// ErrOfferUnusable and also unwraps to the gate's own error, so a caller can
// tell an expired offer from a revoked one without either string carrying a
// code.
type offerUnusableError struct{ err error }

// Error names the refusal and the gate's reason.
func (e *offerUnusableError) Error() string {
	return ErrOfferUnusable.Error() + ": " + e.err.Error()
}

// Unwrap exposes the gate's own refusal.
func (e *offerUnusableError) Unwrap() error { return e.err }

// Is keeps errors.Is(err, ErrOfferUnusable) true.
func (e *offerUnusableError) Is(target error) bool { return target == ErrOfferUnusable }

// logKeys is the allow list of an onboarding log line. A key outside it is
// dropped together with its value, so a code passed by mistake cannot be
// logged.
var logKeys = map[string]bool{
	"offer_id":  true,
	"code_hash": true,
	"account":   true,
	"device":    true,
	"peer":      true,
	"result":    true,
	"devices":   true,
	"tier":      true,
}

// LogLine renders one onboarding log line. op names the operation and kv is a
// flat list of key/value pairs. Only allow-listed keys are emitted; every other
// pair becomes "redacted=[redacted]", so no code text can reach a log.
func LogLine(op string, kv ...string) string {
	var b strings.Builder
	b.WriteString("onboard ")
	b.WriteString(op)
	for i := 0; i+1 < len(kv); i += 2 {
		k, v := kv[i], kv[i+1]
		if !logKeys[k] {
			k, v = "redacted", Redacted
		}
		b.WriteByte(' ')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
	}
	return b.String()
}

// Hasher turns a code into the digest that is stored and compared. It is
// injected so tests can count how often a redeem reaches a comparison.
type Hasher interface {
	Hash(code string) string
}

// SHA256 is the production Hasher: SHA-256, lowercase hex, 64 characters.
type SHA256 struct{}

// Hash returns the SHA-256 hex of code.
func (SHA256) Hash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// OfferInfo is the part of an onboarding offer a redeem needs: the account the
// codes are bound to and the device tiers they may admit.
type OfferInfo struct {
	Account string
	Tiers   []string
}

// Offers is the fold-backed view of onboarding offers. The production adapter
// is FoldGate, which decides usability through fold.OfferUsable.
type Offers interface {
	// Usable reports whether codeHash of offerID may be used at node time
	// nowMs. It refuses a used, revoked, superseded or expired code.
	Usable(offerID, codeHash string, nowMs int64) error
	// Offer returns the offer's account and allowed tiers.
	Offer(offerID string) (OfferInfo, bool)
}

// FoldGate adapts a fold state to Offers. Usability, including the 24 hour
// expiry, comes from fold.OfferUsable, so an expired offer stays expired at
// every later node time and no time makes a revoked or used code usable.
type FoldGate struct {
	State *fold.State
}

// Usable reports whether the code may be used at nowMs, through fold.OfferUsable.
func (g FoldGate) Usable(offerID, codeHash string, nowMs int64) error {
	if g.State == nil {
		return ErrOfferUnknown
	}
	return fold.OfferUsable(g.State, offerID, codeHash, nowMs)
}

// Offer returns the offer's account and allowed tiers.
func (g FoldGate) Offer(offerID string) (OfferInfo, bool) {
	if g.State == nil {
		return OfferInfo{}, false
	}
	o := g.State.Offers[offerID]
	if o == nil {
		return OfferInfo{}, false
	}
	return OfferInfo{Account: o.Account, Tiers: append([]string{}, o.AllowedTiers...)}, true
}

// Minted is what Mint hands back once. Codes and Payloads are delivered to the
// owner and are never stored; Hashes are what the node keeps.
type Minted struct {
	OfferID  string
	Codes    []string
	Payloads []string
	Hashes   []string
}

// RedeemResult is the data the node writes as an onboarding.use entry. This
// slice does not append to the log: it returns the entry body.
type RedeemResult struct {
	OfferID    string
	CodeHash   string
	Account    string
	Device     string
	Tier       string
	Tiers      []string
	NodeTimeMs int64
	Body       fold.OfferUseBody
}

// codeRecord is the stored half of a code: its digest and its offer, never its
// text.
type codeRecord struct {
	hash    string
	offerID string
	used    bool
}

// Config wires a Service. Every field has a safe default; only Offers must be
// supplied for a redeem to succeed.
type Config struct {
	// Bucket is the per-peer flood control. Nil means no flood control.
	Bucket *peer.Bucket
	// Delay is the bounded repeated-failure delay. Nil means no delay.
	Delay *peer.FailureDelay
	// Sleep waits the delay. Nil means the delay is computed and dropped.
	Sleep peer.Sleeper
	// Hasher digests a code. Nil means SHA256.
	Hasher Hasher
	// Clock returns the node time in milliseconds. Nil means the wall clock,
	// and only in the default constructor.
	Clock func() int64
	// Offers decides usability and supplies the account and the tiers.
	Offers Offers
}

// Service mints, stores and redeems onboarding codes.
type Service struct {
	mu     sync.Mutex
	bucket *peer.Bucket
	delay  *peer.FailureDelay
	sleep  peer.Sleeper
	hasher Hasher
	clock  func() int64
	offers Offers

	codes   map[string]*codeRecord
	devices map[string]string
}

// New builds a Service. A nil clock falls back to the wall clock here and only
// here; tests always inject one.
func New(cfg Config) *Service {
	if cfg.Hasher == nil {
		cfg.Hasher = SHA256{}
	}
	if cfg.Clock == nil {
		cfg.Clock = func() int64 { return time.Now().UnixMilli() }
	}
	return &Service{
		bucket:  cfg.Bucket,
		delay:   cfg.Delay,
		sleep:   cfg.Sleep,
		hasher:  cfg.Hasher,
		clock:   cfg.Clock,
		offers:  cfg.Offers,
		codes:   make(map[string]*codeRecord),
		devices: make(map[string]string),
	}
}

// Mint makes one 256-bit code per device. The codes are returned once and only
// their SHA-256 hex is stored, so nothing in the service can print a code.
func (s *Service) Mint(offerID string, devices int, rdr io.Reader) (Minted, error) {
	if offerID == "" {
		return Minted{}, fmt.Errorf("%w: an offer needs an id", ErrDeviceCount)
	}
	if devices < 1 {
		return Minted{}, fmt.Errorf("%w: an offer needs at least one device", ErrDeviceCount)
	}
	if rdr == nil {
		rdr = rand.Reader
	}
	out := Minted{
		OfferID:  offerID,
		Codes:    make([]string, 0, devices),
		Payloads: make([]string, 0, devices),
		Hashes:   make([]string, 0, devices),
	}
	buf := make([]byte, CodeBytes)
	for i := 0; i < devices; i++ {
		if _, err := io.ReadFull(rdr, buf); err != nil {
			return Minted{}, ErrShortRandom
		}
		code := strings.TrimRight(base32.StdEncoding.EncodeToString(buf), "=")
		if len(code) != CodeLen {
			return Minted{}, ErrShortRandom
		}
		hash := s.hasher.Hash(code)
		s.mu.Lock()
		if _, dup := s.codes[hash]; dup {
			s.mu.Unlock()
			return Minted{}, fmt.Errorf("%w: two devices drew the same code", ErrShortRandom)
		}
		s.codes[hash] = &codeRecord{hash: hash, offerID: offerID}
		s.mu.Unlock()
		out.Codes = append(out.Codes, code)
		out.Payloads = append(out.Payloads, QRPrefix+code)
		out.Hashes = append(out.Hashes, hash)
	}
	return out, nil
}

// Redeem spends one code. The per-peer bucket runs before anything is hashed,
// so a flood never reaches a comparison. Every failed attempt records a failure
// and waits the bounded delay through the injected sleeper; a failure never
// locks anything out and never refuses a later correct code.
func (s *Service) Redeem(code, peerKey, account, device string) (RedeemResult, error) {
	return s.redeem(code, peerKey, account, "", device)
}

// RedeemTier is Redeem with the tier the device asks for, which the offer must
// allow. An empty tier asks for nothing and is returned as such.
func (s *Service) RedeemTier(code, peerKey, account, tier, device string) (RedeemResult, error) {
	return s.redeem(code, peerKey, account, tier, device)
}

func (s *Service) redeem(code, peerKey, account, tier, device string) (RedeemResult, error) {
	// 1. Flood control first: nothing is hashed and no failure is recorded.
	if s.bucket != nil && !s.bucket.Allow(peerKey) {
		return RedeemResult{}, ErrFlooded
	}
	if code == "" || device == "" {
		return RedeemResult{}, s.fail(peerKey, errors.New("onboard: a redeem needs a code and a device"))
	}

	// 2. Hash, then compare in constant time against every stored digest.
	hash := s.hasher.Hash(code)
	match := ""
	s.mu.Lock()
	for h := range s.codes {
		if subtle.ConstantTimeCompare([]byte(h), []byte(hash)) == 1 {
			match = h
		}
	}
	rec := s.codes[match]
	offerID := ""
	if rec != nil {
		offerID = rec.offerID
	}
	s.mu.Unlock()
	if match == "" {
		return RedeemResult{}, s.fail(peerKey, ErrCodeUnknown)
	}

	// 3. The offer must be known and usable at this node time.
	if s.offers == nil {
		return RedeemResult{}, s.fail(peerKey, ErrOfferUnknown)
	}
	info, ok := s.offers.Offer(offerID)
	if !ok {
		return RedeemResult{}, s.fail(peerKey, ErrOfferUnknown)
	}
	nowMs := s.clock()
	if err := s.offers.Usable(offerID, match, nowMs); err != nil {
		return RedeemResult{}, s.fail(peerKey, &offerUnusableError{err: err})
	}

	// 4. Binding: the account, the tier and the device.
	if account != info.Account {
		return RedeemResult{}, s.fail(peerKey, ErrAccountMismatch)
	}
	if tier != "" && !tierAllowed(info.Tiers, tier) {
		return RedeemResult{}, s.fail(peerKey, ErrTierNotAllowed)
	}
	s.mu.Lock()
	rec = s.codes[match]
	if rec == nil {
		s.mu.Unlock()
		return RedeemResult{}, s.fail(peerKey, ErrCodeUnknown)
	}
	if rec.used {
		s.mu.Unlock()
		return RedeemResult{}, s.fail(peerKey, ErrCodeUsed)
	}
	if at, taken := s.devices[deviceKey(offerID, device)]; taken && at != match {
		s.mu.Unlock()
		return RedeemResult{}, s.fail(peerKey, ErrDeviceUsed)
	}
	rec.used = true
	s.devices[deviceKey(offerID, device)] = match
	s.mu.Unlock()

	body := fold.OfferUseBody{OfferID: offerID, CodeHash: match, Device: device, NodeTimeMs: nowMs}
	return RedeemResult{
		OfferID: offerID, CodeHash: match, Account: info.Account, Device: device,
		Tier: tier, Tiers: info.Tiers, NodeTimeMs: nowMs, Body: body,
	}, nil
}

// fail records one consecutive failure for the peer, waits the bounded delay
// through the injected sleeper and returns err. It never refuses on its own.
func (s *Service) fail(peerKey string, err error) error {
	if s.delay != nil {
		s.delay.Record(peerKey)
		s.delay.Wait(peerKey, s.sleep)
	}
	return err
}

func deviceKey(offerID, device string) string {
	return offerID + "\x00" + device
}

func tierAllowed(tiers []string, tier string) bool {
	for _, t := range tiers {
		if t == tier {
			return true
		}
	}
	return false
}

// Dump returns every string the service stores, so a test can check that no raw
// code is kept. Only digests, offer ids and device names are stored.
func (s *Service) Dump() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, 2*(len(s.codes)+len(s.devices)))
	for h, rec := range s.codes {
		out = append(out, h, rec.offerID)
	}
	for dev, h := range s.devices {
		out = append(out, dev, h)
	}
	return out
}

// PersistedCode holds the non-secret hash and offer metadata of one minted
// onboarding code for atomic restart persistence. Plaintext codes are never stored.
type PersistedCode struct {
	Hash    string `json:"hash"`
	OfferID string `json:"offer_id"`
	Used    bool   `json:"used"`
}

// Snapshot returns the hashed code records and redeemed device map.
func (s *Service) Snapshot() ([]PersistedCode, map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	codes := make([]PersistedCode, 0, len(s.codes))
	for _, rec := range s.codes {
		codes = append(codes, PersistedCode{Hash: rec.hash, OfferID: rec.offerID, Used: rec.used})
	}
	devs := make(map[string]string, len(s.devices))
	for k, v := range s.devices {
		devs[k] = v
	}
	return codes, devs
}

// Restore loads previously persisted hashed code records and redeemed devices.
func (s *Service) Restore(codes []PersistedCode, devices map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range codes {
		if c.Hash == "" || c.OfferID == "" {
			continue
		}
		s.codes[c.Hash] = &codeRecord{hash: c.Hash, offerID: c.OfferID, used: c.Used}
	}
	for k, v := range devices {
		if k != "" && v != "" {
			s.devices[k] = v
		}
	}
}
