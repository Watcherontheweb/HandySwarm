package appstore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

const (
	testUpdateApp   = "app-example-1"
	testUpdateAdmin = "admin-1"
)

// testModel builds a manifest model request. The manifest type is owned by
// another slice, so the helper fills its first two string fields by position,
// matching requestedModelOf in update.go.
func testModel(t *testing.T, id, source string) ModelRequest {
	t.Helper()
	var m ModelRequest
	v := reflect.ValueOf(&m).Elem()
	var fields []reflect.Value
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if f.Kind() == reflect.String && f.CanSet() {
			fields = append(fields, f)
		}
	}
	if len(fields) < 2 {
		t.Fatal("the manifest model request has fewer than two string fields")
	}
	fields[0].SetString(id)
	fields[1].SetString(source)
	return m
}

func testUpdateManifest(t *testing.T, version, price string, perms []string, models []ModelRequest) Manifest {
	t.Helper()
	return Manifest{
		AppID:       testUpdateApp,
		Version:     version,
		Price:       price,
		Permissions: append([]string(nil), perms...),
		Files:       []File{{Path: "app/main.skw"}},
		Models:      append([]ModelRequest(nil), models...),
	}
}

func testUpdateInstalled(t *testing.T) Installed {
	t.Helper()
	return Installed{
		AppID:     testUpdateApp,
		Version:   "1.0.0",
		PriceKind: PriceFree,
		Grants:    []string{"chat"},
		Models:    []RequestedModel{{ID: "model-a", Source: "huggingface"}},
	}
}

func testUpdateVerified() SignatureCheck {
	return SignatureCheck{Verified: true, Publisher: "publisher-1"}
}

// testUpdateOpener wires a package store whose only file is empty, so the
// no-weights check reads it and finds nothing.
func testUpdateOpener(t *testing.T, files map[string][]byte) {
	t.Helper()
	prev := packageOpener
	SetPackageOpener(func(path string) (io.Reader, error) {
		b, ok := files[path]
		if !ok {
			return nil, errors.New("appstore: no such package file")
		}
		return bytes.NewReader(b), nil
	})
	t.Cleanup(func() { SetPackageOpener(prev) })
}

// testUpdateKeys wires an admin key lookup for admin-1 and returns the private
// key of the admin plus the public key the node holds for it.
func testUpdateKeys(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	prev := adminKeys
	SetAdminKeys(func(admin string) (ed25519.PublicKey, bool) {
		if admin != testUpdateAdmin {
			return nil, false
		}
		return pub, true
	})
	t.Cleanup(func() { SetAdminKeys(prev) })
	return priv, pub
}

func TestG9AppUpdate_HappyPath(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, []string{"chat", "files"}, nil)
	plan, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.AppID != testUpdateApp || plan.FromVersion != "1.0.0" || plan.ToVersion != "1.1.0" {
		t.Fatalf("plan identity: %+v", plan)
	}
	if !plan.NeedsApproval {
		t.Fatal("every update needs an admin approval")
	}
	if len(plan.Widened) != 1 || plan.Widened[0] != "files" {
		t.Fatalf("widened: %v", plan.Widened)
	}
	if len(plan.NewModels) != 0 || len(plan.ChangedModels) != 0 {
		t.Fatalf("models: %v %v", plan.NewModels, plan.ChangedModels)
	}
	if plan.PackageHash == "" {
		t.Fatal("the plan carries no package hash")
	}
}

func TestG9AppUpdate_DifferentAppRefused(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, nil, nil)
	manifest.AppID = "app-example-2"
	_, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if !errors.Is(err, ErrUpdateAppMismatch) {
		t.Fatalf("want ErrUpdateAppMismatch, got %v", err)
	}
}

func TestG9AppUpdate_DowngradeRefused(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "0.9.0", PriceFree, nil, nil)
	_, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if !errors.Is(err, ErrDowngrade) {
		t.Fatalf("want ErrDowngrade, got %v", err)
	}
}

func TestG9AppUpdate_SameVersionRefused(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.0.0", PriceFree, nil, nil)
	_, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if !errors.Is(err, ErrDowngrade) {
		t.Fatalf("want ErrDowngrade, got %v", err)
	}
}

func TestG9AppUpdate_BadVersionRefused(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "one.point.zero", PriceFree, nil, nil)
	_, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if !errors.Is(err, ErrUpdateBadVersion) {
		t.Fatalf("want ErrUpdateBadVersion, got %v", err)
	}
}

func TestG9AppUpdate_UnverifiedSignatureRefused(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, nil, nil)
	_, err := PlanUpdate(installed, manifest, SignatureCheck{Verified: false, Publisher: "publisher-1"})
	if !errors.Is(err, ErrUpdateUnverified) {
		t.Fatalf("want ErrUpdateUnverified, got %v", err)
	}
}

func TestG9AppUpdate_VerificationErrorRefused(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, nil, nil)
	sig := SignatureCheck{Verified: true, Err: errors.New("appstore: publisher signature does not verify")}
	_, err := PlanUpdate(installed, manifest, sig)
	if !errors.Is(err, ErrUpdateUnverified) {
		t.Fatalf("want ErrUpdateUnverified, got %v", err)
	}
}

// testUpdateWeightBytes is a weight-shaped header: a container magic followed
// by a little-endian length that no real code file would carry. The no-weights
// check (G9-01) reads package files, so this is what a staged weight looks like.
func testUpdateWeightBytes() []byte {
	head := []byte("GGUF")
	var len8 [8]byte
	binary.LittleEndian.PutUint64(len8[:], 1<<20)
	return append(head, len8[:]...)
}

func TestG9AppUpdate_WeightsRefused(t *testing.T) {
	// The manifest declares a weight file and the package store refuses to
	// serve it, while the one file it does serve carries weight-shaped bytes.
	// Whichever way the no-weights check looks, the update is refused.
	testUpdateOpener(t, map[string][]byte{
		"app/main.skw": testUpdateWeightBytes(),
	})
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, nil, nil)
	manifest.Files = append(manifest.Files, File{Path: "app/model.safetensors"})
	prev := packageOpener
	SetPackageOpener(func(path string) (io.Reader, error) {
		if path == "app/main.skw" {
			return bytes.NewReader(testUpdateWeightBytes()), nil
		}
		return nil, errors.New("appstore: the package store refuses this file")
	})
	t.Cleanup(func() { SetPackageOpener(prev) })
	_, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if err == nil {
		t.Fatal("a manifest carrying weights was planned")
	}
	if errors.Is(err, ErrUpdateNoPackageOpener) {
		t.Fatalf("the weights check did not run: %v", err)
	}
}

func TestG9AppUpdate_NoOpenerRefused(t *testing.T) {
	prev := packageOpener
	SetPackageOpener(nil)
	t.Cleanup(func() { SetPackageOpener(prev) })
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, nil, nil)
	_, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if !errors.Is(err, ErrUpdateNoPackageOpener) {
		t.Fatalf("want ErrUpdateNoPackageOpener, got %v", err)
	}
}

func TestG9AppUpdate_FreeToPaidRefused(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PricePaid, nil, nil)
	_, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if !errors.Is(err, ErrUpdateFreeStaysFree) {
		t.Fatalf("want ErrUpdateFreeStaysFree, got %v", err)
	}
}

func TestG9AppUpdate_PaidStaysPaidAllowed(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	installed := testUpdateInstalled(t)
	installed.PriceKind = PricePaid
	manifest := testUpdateManifest(t, "1.1.0", PricePaid, nil, nil)
	if _, err := PlanUpdate(installed, manifest, testUpdateVerified()); err != nil {
		t.Fatalf("plan: %v", err)
	}
}

func TestG9AppUpdate_NewModelHeld(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	priv, _ := testUpdateKeys(t)
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, nil, []ModelRequest{testModel(t, "model-b", "huggingface")})
	plan, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if !plan.Held() || len(plan.NewModels) != 1 {
		t.Fatalf("the new model is not held: %+v", plan)
	}
	approval, err := SignApproval(priv, plan, nil, nil)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	approval.Admin = testUpdateAdmin
	if err := Apply(plan, approval); !errors.Is(err, ErrUpdateModelHeld) {
		t.Fatalf("want ErrUpdateModelHeld, got %v", err)
	}
	approval.Models = []RequestedModel{{ID: "model-b", Source: "huggingface"}}
	if err := Apply(plan, approval); err != nil {
		t.Fatalf("apply: %v", err)
	}
}

func TestG9AppUpdate_ChangedModelHeld(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	priv, _ := testUpdateKeys(t)
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, nil, []ModelRequest{testModel(t, "model-a", "other-source")})
	plan, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(plan.ChangedModels) != 1 || len(plan.NewModels) != 0 {
		t.Fatalf("the changed model is not reported: %+v", plan)
	}
	approval, err := SignApproval(priv, plan, nil, nil)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	approval.Admin = testUpdateAdmin
	if err := Apply(plan, approval); !errors.Is(err, ErrUpdateModelHeld) {
		t.Fatalf("want ErrUpdateModelHeld, got %v", err)
	}
	approval.Models = []RequestedModel{{ID: "model-a", Source: "other-source"}}
	if err := Apply(plan, approval); err != nil {
		t.Fatalf("apply: %v", err)
	}
}

func TestG9AppUpdate_WideningHeld(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	priv, _ := testUpdateKeys(t)
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, []string{"chat", "files"}, nil)
	plan, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(plan.Widened) != 1 {
		t.Fatalf("the widening is not reported: %+v", plan)
	}
	approval, err := SignApproval(priv, plan, nil, nil)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	approval.Admin = testUpdateAdmin
	if err := Apply(plan, approval); !errors.Is(err, ErrUpdatePermissionHeld) {
		t.Fatalf("want ErrUpdatePermissionHeld, got %v", err)
	}
	approval.Permissions = []string{plan.Widened[0]}
	if err := Apply(plan, approval); err != nil {
		t.Fatalf("apply: %v", err)
	}
}

func TestG9AppUpdate_ApprovalBoundToHash(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	priv, _ := testUpdateKeys(t)
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, nil, nil)
	plan, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	other := plan
	other.PackageHash = strings.Repeat("0", 64)
	approval, err := SignApproval(priv, other, nil, nil)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	approval.Admin = testUpdateAdmin
	if err := Apply(plan, approval); !errors.Is(err, ErrUpdateApprovalNotBound) {
		t.Fatalf("want ErrUpdateApprovalNotBound, got %v", err)
	}
}

func TestG9AppUpdate_ApprovalMissingRefused(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	_, _ = testUpdateKeys(t)
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, nil, nil)
	plan, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if err := Apply(plan, Approval{PackageHash: plan.PackageHash}); !errors.Is(err, ErrUpdateApprovalMissing) {
		t.Fatalf("want ErrUpdateApprovalMissing, got %v", err)
	}
}

func TestG9AppUpdate_UnknownAdminRefused(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	priv, _ := testUpdateKeys(t)
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, nil, nil)
	plan, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	approval, err := SignApproval(priv, plan, nil, nil)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	approval.Admin = "admin-unknown"
	if err := Apply(plan, approval); !errors.Is(err, ErrUpdateUnknownAdmin) {
		t.Fatalf("want ErrUpdateUnknownAdmin, got %v", err)
	}
}

func TestG9AppUpdate_BadApprovalSignatureRefused(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	// The node holds one admin key; the approval is signed by a different key,
	// so the signature must not verify.
	knownPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	prev := adminKeys
	SetAdminKeys(func(string) (ed25519.PublicKey, bool) { return knownPub, true })
	t.Cleanup(func() { SetAdminKeys(prev) })
	installed := testUpdateInstalled(t)
	manifest := testUpdateManifest(t, "1.1.0", PriceFree, nil, nil)
	plan, err := PlanUpdate(installed, manifest, testUpdateVerified())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	approval, err := SignApproval(otherPriv, plan, nil, nil)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	approval.Admin = testUpdateAdmin
	if err := Apply(plan, approval); !errors.Is(err, ErrUpdateBadApproval) {
		t.Fatalf("want ErrUpdateBadApproval, got %v", err)
	}
}

func TestG9AppUpdate_EmptyPlanRefused(t *testing.T) {
	testUpdateOpener(t, map[string][]byte{"app/main.skw": {}})
	_, _ = testUpdateKeys(t)
	if err := Apply(UpdatePlan{}, Approval{Admin: testUpdateAdmin}); !errors.Is(err, ErrUpdateNoPlan) {
		t.Fatalf("want ErrUpdateNoPlan, got %v", err)
	}
}
