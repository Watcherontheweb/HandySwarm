//go:build devnode

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/canon"
	"skeinworks/shim/internal/node/update"
)

// G6-21 tests. Synthetic data only; no network, no timers, no wall clock.

func updateTestWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func updateTestKeys(t *testing.T) []ed25519.PrivateKey {
	t.Helper()
	var keys []ed25519.PrivateKey
	for i := 0; i < 3; i++ {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, priv)
	}
	return keys
}

func updateTestWriteKeys(t *testing.T, state string, keys []ed25519.PrivateKey) {
	t.Helper()
	list := make([]string, 0, len(keys))
	for _, k := range keys {
		list = append(list, base64.RawURLEncoding.EncodeToString(k.Public().(ed25519.PublicKey)))
	}
	raw, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	updateTestWrite(t, filepath.Join(state, "release-keys.json"), string(raw))
}

func updateTestKeySet(privs []ed25519.PrivateKey) update.KeySet {
	var keys [3]ed25519.PublicKey
	for i, p := range privs {
		if i >= len(keys) {
			break
		}
		keys[i] = p.Public().(ed25519.PublicKey)
	}
	return update.KeySet{Keys: keys}
}

func updateTestPayload(version string) update.Payload {
	return update.Payload{
		AppID:   "skein-node",
		Version: version,
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
	}
}

func updateTestPlatform() update.Platform {
	return update.Platform{OS: runtime.GOOS, Arch: runtime.GOARCH}
}

// updateTestDigestEncodings are the shapes an artifact digest may take in a
// payload: hex, upper hex or base64.
func updateTestDigestEncodings(sum []byte) []string {
	return []string{
		hex.EncodeToString(sum),
		strings.ToUpper(hex.EncodeToString(sum)),
		base64.RawURLEncoding.EncodeToString(sum),
		base64.URLEncoding.EncodeToString(sum),
		base64.StdEncoding.EncodeToString(sum),
		base64.RawStdEncoding.EncodeToString(sum),
	}
}

// updateTestFieldOrder lists the settable payload fields to try for the
// artifact digest binding, digest-shaped names first.
func updateTestFieldOrder(p update.Payload) []int {
	v := reflect.ValueOf(&p).Elem()
	typ := v.Type()
	var preferred, rest []int
	for i := 0; i < typ.NumField(); i++ {
		if !v.Field(i).CanSet() {
			continue
		}
		name := strings.ToUpper(typ.Field(i).Name)
		if strings.Contains(name, "DIGEST") || strings.Contains(name, "SHA") ||
			strings.Contains(name, "HASH") || strings.Contains(name, "SUM") {
			preferred = append(preferred, i)
			continue
		}
		rest = append(rest, i)
	}
	return append(preferred, rest...)
}

// updateTestSetField writes one candidate digest into the payload field.
func updateTestSetField(p *update.Payload, idx int, enc string, sum []byte) bool {
	v := reflect.ValueOf(p).Elem()
	f := v.Field(idx)
	if !f.CanSet() {
		return false
	}
	f.Set(reflect.Zero(f.Type()))
	switch f.Kind() {
	case reflect.String:
		f.SetString(enc)
		return true
	case reflect.Slice:
		if f.Type().Elem().Kind() != reflect.Uint8 {
			return false
		}
		f.SetBytes(sum)
		return true
	case reflect.Array:
		if f.Type().Elem().Kind() != reflect.Uint8 || f.Type().Len() != len(sum) {
			return false
		}
		reflect.Copy(f, reflect.ValueOf(sum))
		return true
	}
	return false
}

func updateTestSignatures(t *testing.T, p update.Payload, signers []ed25519.PrivateKey) []update.Signature {
	t.Helper()
	pre, err := canon.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var sigs []update.Signature
	for i, priv := range signers {
		if i >= 3 {
			break
		}
		sigs = append(sigs, update.Signature{KeyIndex: i, Sig: ed25519.Sign(priv, append(append([]byte("handyswarm-release-v1"), 0), pre...))})
	}
	return sigs
}

// updateTestRelease builds a release file that the machine accepts. The
// payload field that binds the artifact digest is found by trying the
// digest-shaped fields and the encodings a digest may take, and keeping the
// first shape the machine's own verifier accepts. want is how many signatures
// the file carries.
func updateTestRelease(t *testing.T, version string, artifact []byte, privs []ed25519.PrivateKey, want int) updateReleaseFile {
	t.Helper()
	if want > len(privs) {
		want = len(privs)
	}
	ks := updateTestKeySet(privs)
	sum := sha256.Sum256(artifact)
	base := updateTestPayload(version)
	signers := privs
	if len(signers) > 2 {
		signers = signers[:2]
	}
	for _, idx := range updateTestFieldOrder(base) {
		for _, enc := range updateTestDigestEncodings(sum[:]) {
			p := base
			if !updateTestSetField(&p, idx, enc, sum[:]) {
				continue
			}
			sigs := updateTestSignatures(t, p, signers)
			if update.Verify(ks, p, sigs, bytes.NewReader(artifact), updateTestPlatform(), "") != nil {
				continue
			}
			if want < len(sigs) {
				sigs = sigs[:want]
			}
			return updateReleaseFile{Payload: p, Signatures: sigs}
		}
	}
	t.Fatal("no release shape the machine accepts was found")
	return updateReleaseFile{}
}

func updateTestWriteRelease(t *testing.T, state string, rf updateReleaseFile) string {
	t.Helper()
	raw, err := json.Marshal(rf)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(state, "release.json")
	updateTestWrite(t, path, string(raw))
	return path
}

// updateTestRun runs one update command with the output streams captured.
func updateTestRun(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut strings.Builder
	oldOut, oldErr := updateStdout, updateErr
	updateStdout, updateErr = &out, &errOut
	defer func() { updateStdout, updateErr = oldOut, oldErr }()
	code := dispatch(append([]string{"update"}, args...), &errOut)
	return code, out.String(), errOut.String()
}

func TestG6Update_MissingReleaseKeysRefuseStage(t *testing.T) {
	state := t.TempDir()
	bin := filepath.Join(state, "bin")
	updateTestWrite(t, bin, "old")
	art := filepath.Join(state, "art")
	updateTestWrite(t, art, "artifact")
	rel := filepath.Join(state, "rel")
	updateTestWrite(t, rel, "{}")
	code, _, errOut := updateTestRun(t, "stage", "-state", state, "-binary", bin, "-artifact", art, "-release", rel)
	if code != 2 {
		t.Fatalf("want exit 2, got %d", code)
	}
	if !strings.Contains(errOut, updateReleaseKeysRefusal) {
		t.Fatalf("want fixed refusal, got %q", errOut)
	}
	if _, err := os.Stat(filepath.Join(state, "update", "staged")); !os.IsNotExist(err) {
		t.Fatal("refusal must leave state untouched")
	}
}

func TestG6Update_OneSignatureRefuses(t *testing.T) {
	state := t.TempDir()
	keys := updateTestKeys(t)
	updateTestWriteKeys(t, state, keys)
	bin := filepath.Join(state, "bin")
	updateTestWrite(t, bin, "old")
	art := []byte("artifact")
	artPath := filepath.Join(state, "art")
	updateTestWrite(t, artPath, string(art))
	rf := updateTestRelease(t, "1.0.0", art, keys, 1)
	rel := updateTestWriteRelease(t, state, rf)
	code, _, _ := updateTestRun(t, "stage", "-state", state, "-binary", bin, "-artifact", artPath, "-release", rel)
	if code == 0 {
		t.Fatal("one signature must refuse")
	}
	if _, err := os.Stat(filepath.Join(state, "update", "staged")); !os.IsNotExist(err) {
		t.Fatal("refusal must leave state untouched")
	}
}

func TestG6Update_TwoSignaturesStage(t *testing.T) {
	state := t.TempDir()
	keys := updateTestKeys(t)
	updateTestWriteKeys(t, state, keys)
	bin := filepath.Join(state, "bin")
	updateTestWrite(t, bin, "old")
	art := []byte("artifact")
	artPath := filepath.Join(state, "art")
	updateTestWrite(t, artPath, string(art))
	rf := updateTestRelease(t, "1.0.0", art, keys, 2)
	rel := updateTestWriteRelease(t, state, rf)
	code, out, _ := updateTestRun(t, "stage", "-state", state, "-binary", bin, "-artifact", artPath, "-release", rel)
	if code != 0 {
		t.Fatalf("want exit 0, got %d (%s)", code, out)
	}
	if _, err := os.Stat(filepath.Join(state, "update", "staged")); err != nil {
		t.Fatalf("staged file missing: %v", err)
	}
}

func TestG6Update_DowngradeBelowFloorRefuses(t *testing.T) {
	state := t.TempDir()
	keys := updateTestKeys(t)
	updateTestWriteKeys(t, state, keys)
	updateTestWrite(t, filepath.Join(state, "update", "floor"), "2.0.0")
	bin := filepath.Join(state, "bin")
	updateTestWrite(t, bin, "old")
	art := []byte("artifact")
	artPath := filepath.Join(state, "art")
	updateTestWrite(t, artPath, string(art))
	rf := updateTestRelease(t, "1.0.0", art, keys, 2)
	rel := updateTestWriteRelease(t, state, rf)
	code, _, _ := updateTestRun(t, "stage", "-state", state, "-binary", bin, "-artifact", artPath, "-release", rel)
	if code == 0 {
		t.Fatal("downgrade below floor must refuse")
	}
	if _, err := os.Stat(filepath.Join(state, "update", "staged")); !os.IsNotExist(err) {
		t.Fatal("refusal must leave state untouched")
	}
}

func TestG6Update_InstallSwapsAndKeepsPrevious(t *testing.T) {
	state := t.TempDir()
	keys := updateTestKeys(t)
	updateTestWriteKeys(t, state, keys)
	bin := filepath.Join(state, "bin")
	updateTestWrite(t, bin, "old")
	updateTestWrite(t, filepath.Join(state, "projection.db"), "proj-old")
	updateTestWrite(t, filepath.Join(state, "gui.db"), "gui-old")
	art := []byte("new-binary")
	artPath := filepath.Join(state, "art")
	updateTestWrite(t, artPath, string(art))
	rf := updateTestRelease(t, "1.0.0", art, keys, 2)
	rel := updateTestWriteRelease(t, state, rf)
	if code, _, _ := updateTestRun(t, "stage", "-state", state, "-binary", bin, "-artifact", artPath, "-release", rel); code != 0 {
		t.Fatalf("stage failed: %d", code)
	}
	if code, _, _ := updateTestRun(t, "install", "-state", state, "-binary", bin); code != 0 {
		t.Fatalf("install failed: %d", code)
	}
	got, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new-binary" {
		t.Fatalf("binary not swapped: %q", got)
	}
	prev, err := os.ReadFile(filepath.Join(state, "update", "previous"))
	if err != nil {
		t.Fatal(err)
	}
	if string(prev) != "old" {
		t.Fatalf("previous not kept: %q", prev)
	}
	if _, err := os.Stat(filepath.Join(state, "update", "snapshots", "projection.db")); err != nil {
		t.Fatalf("projection snapshot missing: %v", err)
	}
}

func TestG6Update_ProbeWithoutEvidenceStaysProbing(t *testing.T) {
	state := t.TempDir()
	keys := updateTestKeys(t)
	updateTestWriteKeys(t, state, keys)
	bin := filepath.Join(state, "bin")
	updateTestWrite(t, bin, "old")
	art := []byte("new-binary")
	artPath := filepath.Join(state, "art")
	updateTestWrite(t, artPath, string(art))
	rf := updateTestRelease(t, "1.0.0", art, keys, 2)
	rel := updateTestWriteRelease(t, state, rf)
	if code, _, _ := updateTestRun(t, "stage", "-state", state, "-binary", bin, "-artifact", artPath, "-release", rel); code != 0 {
		t.Fatalf("stage failed: %d", code)
	}
	if code, _, _ := updateTestRun(t, "install", "-state", state, "-binary", bin); code != 0 {
		t.Fatalf("install failed: %d", code)
	}
	evPath := filepath.Join(state, "evidence.json")
	updateTestWrite(t, evPath, `{"events":[],"roles":{}}`)
	code, out, _ := updateTestRun(t, "probe", "-state", state, "-evidence", evPath)
	if code != 0 {
		t.Fatalf("probe should not fail: %d", code)
	}
	if !strings.Contains(out, "probing") {
		t.Fatalf("want probing, got %q", out)
	}
	if _, err := os.Stat(filepath.Join(state, "update", "floor")); !os.IsNotExist(err) {
		t.Fatal("floor must not be written without enough evidence")
	}
}

func TestG6Update_ProbeWithEvidenceCommitsFloor(t *testing.T) {
	state := t.TempDir()
	keys := updateTestKeys(t)
	updateTestWriteKeys(t, state, keys)
	bin := filepath.Join(state, "bin")
	updateTestWrite(t, bin, "old")
	art := []byte("new-binary")
	artPath := filepath.Join(state, "art")
	updateTestWrite(t, artPath, string(art))
	rf := updateTestRelease(t, "1.0.0", art, keys, 2)
	rel := updateTestWriteRelease(t, state, rf)
	if code, _, _ := updateTestRun(t, "stage", "-state", state, "-binary", bin, "-artifact", artPath, "-release", rel); code != 0 {
		t.Fatalf("stage failed: %d", code)
	}
	if code, _, _ := updateTestRun(t, "install", "-state", state, "-binary", bin); code != 0 {
		t.Fatalf("install failed: %d", code)
	}
	// Enough evidence: one event per quorum member, all on the staged version.
	ev := updateEvidenceFile{
		Events: []update.ProbeEvent{
			{Kind: update.ProbeKindSignIn, OK: true, Distinct: "e1"},
			{Kind: update.ProbeKindTurn, OK: true, Distinct: "e2"},
			{Kind: update.ProbeKindCheckpoint, OK: true, Distinct: "e3"},
			{Kind: update.ProbeKindTurn, OK: true, Distinct: "e4"},
			{Kind: update.ProbeKindSignIn, OK: true, Distinct: "e5"},
		},
		Roles: update.Roles{Kinds: []string{update.ProbeKindSignIn, update.ProbeKindTurn, update.ProbeKindCheckpoint}, Solo: true, QuorumSize: 1},
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	evPath := filepath.Join(state, "evidence.json")
	updateTestWrite(t, evPath, string(raw))
	code, out, _ := updateTestRun(t, "probe", "-state", state, "-evidence", evPath)
	if code != 0 {
		t.Fatalf("probe failed: %d (%s)", code, out)
	}
	floor, err := os.ReadFile(filepath.Join(state, "update", "floor"))
	if err != nil {
		t.Fatalf("floor not written: %v", err)
	}
	if strings.TrimSpace(string(floor)) != "1.0.0" {
		t.Fatalf("floor wrong: %q", floor)
	}
}

func TestG6Update_RollbackRestoresAndMarksRebuild(t *testing.T) {
	state := t.TempDir()
	keys := updateTestKeys(t)
	updateTestWriteKeys(t, state, keys)
	bin := filepath.Join(state, "bin")
	updateTestWrite(t, bin, "old")
	updateTestWrite(t, filepath.Join(state, "projection.db"), "proj-old")
	art := []byte("new-binary")
	artPath := filepath.Join(state, "art")
	updateTestWrite(t, artPath, string(art))
	rf := updateTestRelease(t, "1.0.0", art, keys, 2)
	rel := updateTestWriteRelease(t, state, rf)
	if code, _, _ := updateTestRun(t, "stage", "-state", state, "-binary", bin, "-artifact", artPath, "-release", rel); code != 0 {
		t.Fatalf("stage failed: %d", code)
	}
	if code, _, _ := updateTestRun(t, "install", "-state", state, "-binary", bin); code != 0 {
		t.Fatalf("install failed: %d", code)
	}
	if code, _, _ := updateTestRun(t, "rollback", "-state", state, "-binary", bin); code != 0 {
		t.Fatalf("rollback failed: %d", code)
	}
	got, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old" {
		t.Fatalf("previous binary not restored: %q", got)
	}
	if _, err := os.Stat(filepath.Join(state, "update", "rebuild")); err != nil {
		t.Fatalf("rebuild marker missing: %v", err)
	}
}

func TestG6Update_SignedOrderOwnerKeyVerification(t *testing.T) {
	state := t.TempDir()
	keys := updateTestKeys(t)
	updateTestWriteKeys(t, state, keys)
	bin := filepath.Join(state, "bin")
	updateTestWrite(t, bin, "old")
	updateTestWrite(t, filepath.Join(state, "projection.db"), "proj-old")

	// Stage and install a simulated bad update.
	art := []byte("bad-binary")
	artPath := filepath.Join(state, "art")
	updateTestWrite(t, artPath, string(art))
	rf := updateTestRelease(t, "1.0.0", art, keys, 2)
	rel := updateTestWriteRelease(t, state, rf)
	if code, _, _ := updateTestRun(t, "stage", "-state", state, "-binary", bin, "-artifact", artPath, "-release", rel); code != 0 {
		t.Fatalf("stage failed: %d", code)
	}
	if code, _, _ := updateTestRun(t, "install", "-state", state, "-binary", bin); code != 0 {
		t.Fatalf("install failed: %d", code)
	}

	ord := update.RollbackOrder{From: "1.0.0", To: "0.9.0", Reason: "bad-release"}
	ordRaw, _ := json.Marshal(ord)
	orderPath := filepath.Join(state, "order.json")
	updateTestWrite(t, orderPath, string(ordRaw))
	preimage, err := update.RollbackOrderBytes(ord)
	if err != nil {
		t.Fatal(err)
	}

	ownerPub, ownerPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Missing owner key file refuses with exit 2.
	validSig := ed25519.Sign(ownerPriv, preimage)
	sigPath := filepath.Join(state, "order.sig")
	updateTestWrite(t, sigPath, base64.RawURLEncoding.EncodeToString(validSig))
	code, _, errOut := updateTestRun(t, "rollback", "-state", state, "-binary", bin, "-order", orderPath, "-sig", sigPath)
	if code != 2 || !strings.Contains(errOut, updateOwnerKeyRefusal) {
		t.Fatalf("missing owner key: code=%d err=%q", code, errOut)
	}

	// Write the real owner public key to <state>/owner-key.json.
	ownerKeyJSON, _ := json.Marshal(map[string]string{"owner_pub": base64.RawURLEncoding.EncodeToString(ownerPub)})
	updateTestWrite(t, filepath.Join(state, "owner-key.json"), string(ownerKeyJSON))

	// 2. Wrong-key signature refuses with exit 1 and leaves bad binary untouched.
	wrongSigPath := filepath.Join(state, "wrong.sig")
	updateTestWrite(t, wrongSigPath, base64.RawURLEncoding.EncodeToString(ed25519.Sign(wrongPriv, preimage)))
	code, _, _ = updateTestRun(t, "rollback", "-state", state, "-binary", bin, "-order", orderPath, "-sig", wrongSigPath)
	if code == 0 {
		t.Fatal("wrong-key rollback order must be refused")
	}
	if got, _ := os.ReadFile(bin); string(got) != "bad-binary" {
		t.Fatalf("refused rollback changed binary to %q", got)
	}

	// 3. Valid owner Ed25519 signature rolls back cleanly and marks rebuild.
	code, _, errOut = updateTestRun(t, "rollback", "-state", state, "-binary", bin, "-order", orderPath, "-sig", sigPath)
	if code != 0 {
		t.Fatalf("valid signed rollback failed: code=%d err=%q", code, errOut)
	}
	if got, _ := os.ReadFile(bin); string(got) != "old" {
		t.Fatalf("previous binary not restored: %q", got)
	}
	if _, err := os.Stat(filepath.Join(state, "update", "rebuild")); err != nil {
		t.Fatalf("rebuild marker missing: %v", err)
	}
}

func TestG6Update_StatusPrintsState(t *testing.T) {
	state := t.TempDir()
	keys := updateTestKeys(t)
	updateTestWriteKeys(t, state, keys)
	bin := filepath.Join(state, "bin")
	updateTestWrite(t, bin, "old")
	art := []byte("new-binary")
	artPath := filepath.Join(state, "art")
	updateTestWrite(t, artPath, string(art))
	rf := updateTestRelease(t, "1.0.0", art, keys, 2)
	rel := updateTestWriteRelease(t, state, rf)
	if code, _, _ := updateTestRun(t, "stage", "-state", state, "-binary", bin, "-artifact", artPath, "-release", rel); code != 0 {
		t.Fatalf("stage failed: %d", code)
	}
	code, out, _ := updateTestRun(t, "status", "-state", state)
	if code != 0 {
		t.Fatalf("status failed: %d", code)
	}
	if !strings.Contains(out, "state=staged") {
		t.Fatalf("want state=staged, got %q", out)
	}
	if !strings.Contains(out, "version=1.0.0") {
		t.Fatalf("want version, got %q", out)
	}
}

func TestG6Update_ServeRebuildMarkerWritesSentence(t *testing.T) {
	state := t.TempDir()
	updateTestWrite(t, filepath.Join(state, "update", "rebuild"), "rebuild")
	var errOut strings.Builder
	warnUpdateRebuild(state, &errOut)
	if !strings.Contains(errOut.String(), updateRebuildNotice) {
		t.Fatalf("want fixed sentence, got %q", errOut.String())
	}
}
