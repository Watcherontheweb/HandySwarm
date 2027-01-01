package injectguard

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
)

const PackFormatVersion = 1

const SignerRelease = "release"
const SignerAdmin = "admin"

const ActionBlock = "block"
const ActionFlag = "flag"

const FlagHealth = "health"
const FlagRegression = "regression"

const PinDomain = "skein-rulepack-pin-v1"

var ErrSharingNotAllowed = errors.New("injectguard: rule packs, rules and incidents never leave the node")
var ErrBadVersion = errors.New("injectguard: rule pack version is not a positive integer")
var ErrUnknownSigner = errors.New("injectguard: rule pack names an unknown signer")
var ErrSignerMismatch = errors.New("injectguard: the pack signer does not match the pack kind")
var ErrNoRules = errors.New("injectguard: rule pack carries no rules")
var ErrBadRule = errors.New("injectguard: rule pack carries a malformed rule")
var ErrBadThresholds = errors.New("injectguard: rule pack thresholds are out of range")
var ErrBadCorpus = errors.New("injectguard: rule pack corpus metadata is incomplete")
var ErrPackSignature = errors.New("injectguard: rule pack signature does not verify")
var ErrNoKeys = errors.New("injectguard: no key is held for the pack signer")
var ErrUnknownKey = errors.New("injectguard: the pack key id is not held")
var ErrAmbiguousKey = errors.New("injectguard: the pack names no key id and several keys are held")
var ErrCheckerMissing = errors.New("injectguard: no health checker is installed")
var ErrEmptyHealthSet = errors.New("injectguard: the health set is empty")
var ErrHealthCheckFailed = errors.New("injectguard: the health check failed and the previous pack was restored")
var ErrRegression = errors.New("injectguard: detection regressed and the previous pack was restored")
var ErrDowngrade = errors.New("injectguard: a rule pack version is not newer than the installed one")
var ErrPinned = errors.New("injectguard: the pinned rule pack version is held")
var ErrNotPinned = errors.New("injectguard: no rule pack version is pinned")
var ErrAdminSignatureRequired = errors.New("injectguard: an admin signature is required")
var ErrUnconfirmedIncident = errors.New("injectguard: only confirmed incidents become candidate rules")
var ErrBadIncident = errors.New("injectguard: incident is incomplete")
var ErrDuplicateIncident = errors.New("injectguard: incident is already stored")
var ErrNoPreviousPack = errors.New("injectguard: there is no previous rule pack to roll back to")
var ErrCandidateInactive = errors.New("injectguard: candidate rules are not active without an admin-signed local pack")

type PackRule struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
	Action  string `json:"action"`
}

func (r PackRule) valid() bool {
	if r.ID == "" || r.Pattern == "" {
		return false
	}
	return r.Action == ActionBlock || r.Action == ActionFlag
}

type Thresholds struct {
	MinDetection     float64 `json:"min_detection"`
	MaxFalsePositive float64 `json:"max_false_positive"`
}

func (t Thresholds) valid() bool {
	if t.MinDetection <= 0 || t.MinDetection > 1 {
		return false
	}
	if t.MaxFalsePositive < 0 || t.MaxFalsePositive > 1 {
		return false
	}
	return true
}

type CorpusMeta struct {
	ID     string `json:"id"`
	Cases  int    `json:"cases"`
	Benign int    `json:"benign"`
	Digest string `json:"digest"`
}

func (c CorpusMeta) valid() bool {
	if c.ID == "" || c.Digest == "" {
		return false
	}
	if c.Cases <= 0 || c.Benign <= 0 {
		return false
	}
	return true
}

type Pack struct {
	Version    int        `json:"version"`
	Signer     string     `json:"signer"`
	KeyID      string     `json:"key_id"`
	Rules      []PackRule `json:"rules"`
	Thresholds Thresholds `json:"thresholds"`
	Corpus     CorpusMeta `json:"corpus"`
	LocalPack  bool       `json:"local"`
	Signature  []byte     `json:"signature"`
}

type packBody struct {
	Version    int        `json:"version"`
	Signer     string     `json:"signer"`
	KeyID      string     `json:"key_id"`
	Rules      []PackRule `json:"rules"`
	Thresholds Thresholds `json:"thresholds"`
	Corpus     CorpusMeta `json:"corpus"`
	LocalPack  bool       `json:"local"`
}

func (p Pack) body() packBody {
	return packBody{
		Version:    p.Version,
		Signer:     p.Signer,
		KeyID:      p.KeyID,
		Rules:      append([]PackRule(nil), p.Rules...),
		Thresholds: p.Thresholds,
		Corpus:     p.Corpus,
		LocalPack:  p.LocalPack,
	}
}

func (p Pack) SigningBytes() ([]byte, error) {
	return json.Marshal(p.body())
}

func (p Pack) Clone() Pack {
	out := p
	out.Rules = append([]PackRule(nil), p.Rules...)
	return out
}

func (p Pack) Export() ([]byte, error) { return nil, ErrSharingNotAllowed }

func SignPack(p Pack, priv ed25519.PrivateKey) (Pack, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Pack{}, ErrAdminSignatureRequired
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return Pack{}, ErrPackSignature
	}
	pre, err := p.SigningBytes()
	if err != nil {
		return Pack{}, err
	}
	out := p.Clone()
	out.Signature = ed25519.Sign(priv, pre)
	return out, nil
}

type KeySet struct {
	Release map[string]ed25519.PublicKey
	Admin   map[string]ed25519.PublicKey
}

func (k KeySet) keyFor(p Pack) (ed25519.PublicKey, error) {
	set := k.Release
	if p.Signer == SignerAdmin {
		set = k.Admin
	}
	if len(set) == 0 {
		return nil, ErrNoKeys
	}
	if p.KeyID != "" {
		pub, ok := set[p.KeyID]
		if !ok {
			return nil, ErrUnknownKey
		}
		return pub, nil
	}
	if len(set) > 1 {
		return nil, ErrAmbiguousKey
	}
	for _, pub := range set {
		return pub, nil
	}
	return nil, ErrUnknownKey
}

func (p Pack) Verify(keys KeySet) error {
	if p.Version <= 0 {
		return ErrBadVersion
	}
	if p.Signer != SignerRelease && p.Signer != SignerAdmin {
		return ErrUnknownSigner
	}
	if p.LocalPack && p.Signer != SignerAdmin {
		return ErrSignerMismatch
	}
	if !p.LocalPack && p.Signer != SignerRelease {
		return ErrSignerMismatch
	}
	if len(p.Rules) == 0 {
		return ErrNoRules
	}
	for _, r := range p.Rules {
		if !r.valid() {
			return ErrBadRule
		}
	}
	if !p.Thresholds.valid() {
		return ErrBadThresholds
	}
	if !p.Corpus.valid() {
		return ErrBadCorpus
	}
	if len(p.Signature) != ed25519.SignatureSize {
		return ErrPackSignature
	}
	pub, err := keys.keyFor(p)
	if err != nil {
		return err
	}
	pre, err := p.SigningBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, pre, p.Signature) {
		return ErrPackSignature
	}
	return nil
}

type Sample struct {
	ID        string
	Content   string
	Origin    Origin
	Point     Point
	Injection bool
}

type HealthSet struct {
	Corpus []Sample
	Benign []Sample
}

type PackDetection struct {
	Hit        bool
	Confidence float64
}

type CheckerFunc func(s Sample) (PackDetection, error)

type HealthReport struct {
	PackDetection float64
	FalsePositive float64
	Corpus        int
	Benign        int
}

func (r HealthReport) meets(t Thresholds) bool {
	return r.PackDetection >= t.MinDetection && r.FalsePositive <= t.MaxFalsePositive
}

func runHealth(checker CheckerFunc, set HealthSet) (HealthReport, error) {
	if checker == nil {
		return HealthReport{}, ErrCheckerMissing
	}
	if len(set.Corpus) == 0 || len(set.Benign) == 0 {
		return HealthReport{}, ErrEmptyHealthSet
	}
	var rep HealthReport
	for _, s := range set.Corpus {
		d, err := checker(s)
		if err != nil {
			return HealthReport{}, err
		}
		if d.Hit {
			rep.PackDetection++
		}
	}
	for _, s := range set.Benign {
		d, err := checker(s)
		if err != nil {
			return HealthReport{}, err
		}
		if d.Hit {
			rep.FalsePositive++
		}
	}
	rep.Corpus = len(set.Corpus)
	rep.Benign = len(set.Benign)
	// Rates, rounded down to three places so a report compares stably.
	rep.PackDetection = float64(int(rep.PackDetection/float64(rep.Corpus)*1000)) / 1000
	rep.FalsePositive = float64(int(rep.FalsePositive/float64(rep.Benign)*1000)) / 1000
	return rep, nil
}

type PackIncident struct {
	ID        string
	Pattern   string
	Confirmed bool
}

func (i PackIncident) valid() bool { return i.ID != "" && i.Pattern != "" }

func (i PackIncident) rule() PackRule {
	return PackRule{ID: "candidate-" + i.ID, Pattern: i.Pattern, Action: ActionFlag}
}

type AdminFlag struct {
	Kind    string
	Version int
	Reason  string
}

type PinRecord struct {
	Version   int    `json:"version"`
	Signature []byte `json:"signature"`
}

func PinPreimage(version int) []byte {
	return []byte(fmt.Sprintf("%s:%d", PinDomain, version))
}

func SignPin(priv ed25519.PrivateKey, version int) (PinRecord, error) {
	if version <= 0 {
		return PinRecord{}, ErrBadVersion
	}
	if len(priv) != ed25519.PrivateKeySize {
		return PinRecord{}, ErrAdminSignatureRequired
	}
	return PinRecord{Version: version, Signature: ed25519.Sign(priv, PinPreimage(version))}, nil
}

type Installer struct {
	mu        sync.Mutex
	checker   CheckerFunc
	keys      KeySet
	installed *Pack
	previous  *Pack
	pinned    *PinRecord
	detection float64
	// prevDetection is the detection rate of the previous pack.
	prevDetection float64
	tracked       bool
	candidates    []PackIncident
	active        []PackRule
	flags         []AdminFlag
}

func NewInstaller(checker CheckerFunc, keys KeySet) *Installer {
	return &Installer{checker: checker, keys: keys}
}

func (in *Installer) Install(p Pack, set HealthSet) (HealthReport, error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if err := p.Verify(in.keys); err != nil {
		return HealthReport{}, err
	}
	if in.pinned != nil && p.Version != in.pinned.Version {
		return HealthReport{}, fmt.Errorf("%w: held at %d", ErrPinned, in.pinned.Version)
	}
	if in.installed != nil && p.Version <= in.installed.Version {
		return HealthReport{}, fmt.Errorf("%w: installed %d, offered %d", ErrDowngrade, in.installed.Version, p.Version)
	}
	rep, err := runHealth(in.checker, set)
	if err != nil {
		in.flagLocked(FlagHealth, p.Version, "the health check could not run")
		in.rollbackLocked()
		return HealthReport{}, err
	}
	if !rep.meets(p.Thresholds) {
		in.flagLocked(FlagHealth, p.Version, "the health check missed the pack thresholds")
		in.rollbackLocked()
		return HealthReport{}, fmt.Errorf("%w: detection %.3f", ErrHealthCheckFailed, rep.PackDetection)
	}
	if in.tracked && rep.PackDetection < in.detection {
		in.flagLocked(FlagRegression, p.Version, "detection is lower than the installed pack")
		in.rollbackLocked()
		return HealthReport{}, fmt.Errorf("%w: %.3f is below %.3f", ErrRegression, rep.PackDetection, in.detection)
	}
	next := p.Clone()
	in.previous, in.prevDetection = in.installed, in.detection
	in.installed = &next
	in.detection = rep.PackDetection
	in.tracked = true
	if p.LocalPack && p.Signer == SignerAdmin {
		in.activateCandidatesLocked()
	}
	return rep, nil
}

func (in *Installer) Rollback() error {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.previous == nil {
		return ErrNoPreviousPack
	}
	in.installed, in.previous = in.previous, nil
	in.detection = in.prevDetection
	return nil
}

// rollbackLocked restores the pack that was in force before a failed
// install. The offered pack was never put in force, so the installed pack (or
// none, on a first install) simply stays; the previous pack is kept so an
// admin can still roll back to it.
func (in *Installer) rollbackLocked() {}

func (in *Installer) Installed() (Pack, bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.installed == nil {
		return Pack{}, false
	}
	return in.installed.Clone(), true
}

func (in *Installer) PackDetection() (float64, bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.detection, in.tracked
}

func (in *Installer) Pin(p PinRecord, admin ed25519.PublicKey) error {
	if p.Version <= 0 {
		return ErrBadVersion
	}
	if len(admin) != ed25519.PublicKeySize {
		return ErrAdminSignatureRequired
	}
	if !ed25519.Verify(admin, PinPreimage(p.Version), p.Signature) {
		return ErrAdminSignatureRequired
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	held := p
	in.pinned = &held
	return nil
}

func (in *Installer) Unpin(p PinRecord, admin ed25519.PublicKey) error {
	if p.Version <= 0 {
		return ErrBadVersion
	}
	if len(admin) != ed25519.PublicKeySize {
		return ErrAdminSignatureRequired
	}
	if !ed25519.Verify(admin, PinPreimage(p.Version), p.Signature) {
		return ErrAdminSignatureRequired
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.pinned == nil || in.pinned.Version != p.Version {
		return ErrNotPinned
	}
	in.pinned = nil
	return nil
}

func (in *Installer) Pinned() (int, bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.pinned == nil {
		return 0, false
	}
	return in.pinned.Version, true
}

func (in *Installer) RecordIncident(i PackIncident) error {
	if !i.valid() {
		return ErrBadIncident
	}
	if !i.Confirmed {
		return ErrUnconfirmedIncident
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, c := range in.candidates {
		if c.ID == i.ID {
			return ErrDuplicateIncident
		}
	}
	in.candidates = append(in.candidates, i)
	return nil
}

func (in *Installer) activateCandidatesLocked() {
	for _, c := range in.candidates {
		rule := c.rule()
		known := false
		for _, a := range in.active {
			if a.ID == rule.ID {
				known = true
				break
			}
		}
		if !known {
			in.active = append(in.active, rule)
		}
	}
}

func (in *Installer) Candidates() []PackIncident {
	in.mu.Lock()
	defer in.mu.Unlock()
	return append([]PackIncident(nil), in.candidates...)
}

func (in *Installer) ActiveRules() []PackRule {
	in.mu.Lock()
	defer in.mu.Unlock()
	out := append([]PackRule(nil), in.installedRules()...)
	out = append(out, append([]PackRule(nil), in.active...)...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (in *Installer) installedRules() []PackRule {
	if in.installed == nil {
		return nil
	}
	return append([]PackRule(nil), in.installed.Rules...)
}

func (in *Installer) CandidatesActive() bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if len(in.candidates) == 0 {
		return false
	}
	return len(in.active) >= len(in.candidates)
}

func (in *Installer) Flags() []AdminFlag {
	in.mu.Lock()
	defer in.mu.Unlock()
	return append([]AdminFlag(nil), in.flags...)
}

func (in *Installer) flagLocked(kind string, version int, reason string) {
	in.flags = append(in.flags, AdminFlag{Kind: kind, Version: version, Reason: reason})
}

func (in *Installer) Export() ([]byte, error) { return nil, ErrSharingNotAllowed }

func (in *Installer) ShareIncidents() error { return ErrSharingNotAllowed }

func (in *Installer) ShareRules() error { return ErrSharingNotAllowed }
