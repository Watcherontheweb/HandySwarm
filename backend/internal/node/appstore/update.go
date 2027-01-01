// Package appstore update flow (Gate 9, G9-06).
//
// An update is only ever a plan: PlanUpdate refuses the cases the spec
// refuses and reports what the update would widen. Nothing here takes power
// away from a user, nothing is approved by a timer, an agent or the server,
// and the default is deny: an unwired check refuses instead of passing.
package appstore

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"

	"skeinworks/shim/internal/node/canon"
)

// Refusals of the update flow. Every refusal rule has its own negative test.
var (
	// ErrUpdateAppMismatch is an update package for a different app.
	ErrUpdateAppMismatch = errors.New("appstore: the update is for a different app")
	// ErrUpdateBadVersion is a version that is not dotted numbers.
	ErrUpdateBadVersion = errors.New("appstore: version is not dotted numbers")
	// ErrUpdateUnverified is an update whose publisher signature did not verify.
	ErrUpdateUnverified = errors.New("appstore: the update package signature is not verified")
	// ErrUpdateFreeStaysFree is a free app turning paid in place. A paid
	// edition is a separate app id (proposed default Q5).
	ErrUpdateFreeStaysFree = errors.New("appstore: a free app stays free; a paid edition needs its own app id")
	// ErrUpdateNoPackageOpener is an update checked before the node wired the
	// package store, so the no-weights check could not read the files.
	ErrUpdateNoPackageOpener = errors.New("appstore: no package store is wired for the weights check")
	// ErrUpdateNoPlan is an empty or half-built plan.
	ErrUpdateNoPlan = errors.New("appstore: the update plan is incomplete")
	// ErrUpdateApprovalMissing is an update applied with no admin approval.
	ErrUpdateApprovalMissing = errors.New("appstore: an update needs a signed admin approval")
	// ErrUpdateApprovalNotBound is an approval signed for another package.
	ErrUpdateApprovalNotBound = errors.New("appstore: the approval is not bound to this package")
	// ErrUpdateUnknownAdmin is an approval from an admin this node does not hold.
	ErrUpdateUnknownAdmin = errors.New("appstore: the approving admin key is unknown")
	// ErrUpdateBadApproval is an approval whose signature does not verify.
	ErrUpdateBadApproval = errors.New("appstore: the admin approval signature does not verify")
	// ErrUpdatePermissionHeld is a widened permission still held for a fresh approval.
	ErrUpdatePermissionHeld = errors.New("appstore: the widened permission is held until a fresh approval")
	// ErrUpdateModelHeld is a new or changed model still held for a fresh approval.
	ErrUpdateModelHeld = errors.New("appstore: the requested model is held until a fresh approval")
)

// ApprovalDomain binds an admin approval to this node's app updates.
const ApprovalDomain = "skein-app-update-v1"

// RequestedModel is one model an app asks the node to fetch. Model downloads
// still go through the Gate 8 request with a passkey; this only records what
// the app asked for.
type RequestedModel struct {
	ID     string `json:"id"`
	Source string `json:"source"`
}

// Installed is what the node holds for an installed app.
type Installed struct {
	AppID     string
	Version   string
	PriceKind string
	Grants    []string
	Models    []RequestedModel
}

// SignatureCheck is the result of the publisher signature verification (G9-02).
// An update is planned only from a check that verified.
type SignatureCheck struct {
	Verified  bool
	Publisher string
	Err       error
}

// UpdatePlan is what an update would do. It is a plan, not an action: Apply
// needs a signed admin approval bound to PackageHash.
type UpdatePlan struct {
	AppID         string
	FromVersion   string
	ToVersion     string
	PackageHash   string
	Widened       []string
	NewModels     []RequestedModel
	ChangedModels []RequestedModel
	// NeedsApproval is true for every update (proposed default Q6). The
	// front end reads it to show the approval card; Apply never trusts it.
	NeedsApproval bool
}

// Held reports whether the update widens permissions or asks for a model the
// app did not ask for before. Those are held until a fresh approval names them.
func (p UpdatePlan) Held() bool {
	return len(p.Widened) > 0 || len(p.NewModels) > 0 || len(p.ChangedModels) > 0
}

// Approval is a signed admin approval of one update package. It names the
// package hash it is bound to and the held items it releases.
type Approval struct {
	Admin       string
	PackageHash string
	Permissions []string
	Models      []RequestedModel
	Sig         []byte
}

// PackageOpener opens a file inside a staged package by its declared path so
// a content check can read it. The node wires this when it mounts the app
// store; until then PlanUpdate refuses rather than skipping the check.
type PackageOpener func(path string) (io.Reader, error)

var packageOpener PackageOpener

// SetPackageOpener wires the package store used by the no-weights check. It
// is called once at start-up, before the node serves anything.
func SetPackageOpener(fn PackageOpener) { packageOpener = fn }

// AdminKeyFunc looks up an admin's ed25519 key by name.
type AdminKeyFunc func(admin string) (ed25519.PublicKey, bool)

var adminKeys AdminKeyFunc

// SetAdminKeys wires the admin key lookup used to verify update approvals.
// It is called once at start-up, before the node serves anything.
func SetAdminKeys(fn AdminKeyFunc) { adminKeys = fn }

// PackageHash is the digest an approval is bound to: the canonical manifest.
func PackageHash(m Manifest) (string, error) {
	raw, err := canon.Marshal(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ApprovalPreimage is what an admin signs to approve one update.
func ApprovalPreimage(plan UpdatePlan) []byte {
	return []byte(ApprovalDomain + "\x00" + plan.AppID + "\x00" + plan.FromVersion +
		"\x00" + plan.ToVersion + "\x00" + plan.PackageHash)
}

// SignApproval signs an approval of plan for the admin holding priv.
func SignApproval(priv ed25519.PrivateKey, plan UpdatePlan, permissions []string, models []RequestedModel) (Approval, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Approval{}, ErrBadKeyLength
	}
	a := Approval{
		PackageHash: plan.PackageHash,
		Permissions: append([]string(nil), permissions...),
		Models:      append([]RequestedModel(nil), models...),
	}
	a.Sig = ed25519.Sign(priv, ApprovalPreimage(plan))
	return a, nil
}

// PlanUpdate plans an update of installed to pkg. It refuses a different app,
// a version that is not greater, an unverified signature, a manifest carrying
// weights and a free app turning paid. It reports the permission widening and
// the new or changed models; the result still needs a signed admin approval.
func PlanUpdate(installed Installed, pkg Manifest, sig SignatureCheck) (UpdatePlan, error) {
	if installed.AppID == "" {
		return UpdatePlan{}, ErrUpdateNoPlan
	}
	if pkg.AppID != installed.AppID {
		return UpdatePlan{}, ErrUpdateAppMismatch
	}
	if sig.Err != nil || !sig.Verified {
		return UpdatePlan{}, ErrUpdateUnverified
	}
	from, err := parseVersion(installed.Version)
	if err != nil {
		return UpdatePlan{}, err
	}
	to, err := parseVersion(pkg.Version)
	if err != nil {
		return UpdatePlan{}, err
	}
	if !versionGreater(to, from) {
		return UpdatePlan{}, ErrDowngrade
	}
	if installed.PriceKind == PriceFree && pkg.Price != PriceFree {
		return UpdatePlan{}, ErrUpdateFreeStaysFree
	}
	if packageOpener == nil {
		return UpdatePlan{}, ErrUpdateNoPackageOpener
	}
	if err := CheckNoWeights(pkg.Files, packageOpener); err != nil {
		return UpdatePlan{}, err
	}
	hash, err := PackageHash(pkg)
	if err != nil {
		return UpdatePlan{}, err
	}
	plan := UpdatePlan{
		AppID:         pkg.AppID,
		FromVersion:   installed.Version,
		ToVersion:     pkg.Version,
		PackageHash:   hash,
		Widened:       Diff(installed.Grants, pkg.Permissions),
		NewModels:     newModels(installed.Models, pkg.Models),
		ChangedModels: changedModels(installed.Models, pkg.Models),
		NeedsApproval: true,
	}
	return plan, nil
}

// Apply releases a plan. It refuses without a signed admin approval bound to
// the package hash, and it keeps holding any widened permission or new or
// changed model the approval does not name. Model downloads still go through
// the Gate 8 request with a passkey.
func Apply(plan UpdatePlan, approval Approval) error {
	if plan.AppID == "" || plan.PackageHash == "" {
		return ErrUpdateNoPlan
	}
	if approval.Admin == "" {
		return ErrUpdateApprovalMissing
	}
	if approval.PackageHash != plan.PackageHash {
		return ErrUpdateApprovalNotBound
	}
	if adminKeys == nil {
		return ErrUpdateUnknownAdmin
	}
	pub, ok := adminKeys(approval.Admin)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return ErrUpdateUnknownAdmin
	}
	if !ed25519.Verify(pub, ApprovalPreimage(plan), approval.Sig) {
		return ErrUpdateBadApproval
	}
	for _, perm := range plan.Widened {
		if !hasString(approval.Permissions, perm) {
			return ErrUpdatePermissionHeld
		}
	}
	held := append(append([]RequestedModel(nil), plan.NewModels...), plan.ChangedModels...)
	for _, m := range held {
		if !hasModel(approval.Models, m) {
			return ErrUpdateModelHeld
		}
	}
	return nil
}

// requestedModelOf copies a manifest model request into the plan's shape. The
// manifest type is owned by another slice, so the copy is positional: the
// first declared string field names the model and the second names where it
// comes from. The update flow never assumes more, so the manifest can grow
// fields without touching this file.
func requestedModelOf(m ModelRequest) RequestedModel {
	var out RequestedModel
	v := reflect.ValueOf(m)
	n := 0
	for i := 0; i < v.NumField() && n < 2; i++ {
		f := v.Field(i)
		if f.Kind() != reflect.String {
			continue
		}
		if n == 0 {
			out.ID = f.String()
		} else {
			out.Source = f.String()
		}
		n++
	}
	return out
}

func newModels(have []RequestedModel, want []ModelRequest) []RequestedModel {
	haveIDs := make(map[string]bool, len(have))
	for _, m := range have {
		haveIDs[m.ID] = true
	}
	out := []RequestedModel(nil)
	for _, m := range want {
		r := requestedModelOf(m)
		if !haveIDs[r.ID] {
			out = append(out, r)
		}
	}
	return out
}

func changedModels(have []RequestedModel, want []ModelRequest) []RequestedModel {
	byID := make(map[string]RequestedModel, len(have))
	for _, m := range have {
		byID[m.ID] = m
	}
	out := []RequestedModel(nil)
	for _, m := range want {
		r := requestedModelOf(m)
		old, ok := byID[r.ID]
		if ok && old != r {
			out = append(out, r)
		}
	}
	return out
}

func hasString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func hasModel(list []RequestedModel, want RequestedModel) bool {
	for _, m := range list {
		if m == want {
			return true
		}
	}
	return false
}

func parseVersion(v string) ([]int, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, fmt.Errorf("%w: empty", ErrUpdateBadVersion)
	}
	parts := strings.Split(v, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p != strconv.Itoa(n) {
			return nil, fmt.Errorf("%w: %q", ErrUpdateBadVersion, v)
		}
		out = append(out, n)
	}
	return out, nil
}

func versionGreater(a, b []int) bool {
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x > y {
			return true
		}
		if x < y {
			return false
		}
	}
	return false
}
