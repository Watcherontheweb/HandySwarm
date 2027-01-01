// Package exittest9 is the Gate 9 exit sweep (G9-11). Each TestG9Exit_* test
// proves one Gate 9 app store claim by running the real packages together.
// Synthetic data only; no sleeps, no wall clock.
//
// The store is not yet mounted on the running node's HTTP server (no Gate 9
// slice did that), so TestG9Exit_RealNodeInstallUseRemove runs the real
// appstore and fold packages in process; a devnode HTTP version needs a
// separate mount slice.
package exittest9

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"skeinworks/shim/internal/node/appstore"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/genesis"
	"skeinworks/shim/internal/node/sheet"
	"skeinworks/shim/internal/node/update"
)

const (
	exHousehold = "0123456789abcdef0123456789abcdef"
	exOwnerCred = "cred-owner-genesis"
	exSHA       = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	exAppID     = "example.panel"
	exPub       = "publisher-a"
)

// ---- household and fold helpers (as in the Gate 8 exit sweep) ----

type detRand struct {
	tag byte
	ctr uint64
	buf []byte
}

func (r *detRand) Read(p []byte) (int, error) {
	for i := range p {
		if len(r.buf) == 0 {
			var b [9]byte
			b[0] = r.tag
			binary.BigEndian.PutUint64(b[1:], r.ctr)
			r.ctr++
			s := sha256.Sum256(b[:])
			r.buf = s[:]
		}
		p[i] = r.buf[0]
		r.buf = r.buf[1:]
	}
	return len(p), nil
}

func nodeKeyHex(tag byte) string {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize))
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

func genesisEntry(t *testing.T) entry.Entry {
	t.Helper()
	seed, err := sheet.NewSeed(&detRand{tag: 0x39})
	if err != nil {
		t.Fatal(err)
	}
	k, err := sheet.Derive(seed, exHousehold, 1)
	if err != nil {
		t.Fatal(err)
	}
	e, err := genesis.Build(genesis.Body{
		Household:       exHousehold,
		Owner:           genesis.Principal{ID: "owner-1"},
		OwnerCredential: genesis.Credential{ID: exOwnerCred, PubCOSE: bytes.Repeat([]byte{1}, 77), Alg: -7},
		FirstNode:       genesis.NodeRef{Key: nodeKeyHex(0x4e), Tier: genesis.TierTrusted},
		Quorum:          []string{nodeKeyHex(0x4e)},
		Policy:          genesis.DefaultPolicy(),
		Mode:            genesis.ModeSolo,
		Sheet:           genesis.SheetRef{Generation: 1, SignPub: k.SignPub, AgeRecipient: k.Recipient},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func hashOf(t *testing.T, e entry.Entry) string {
	t.Helper()
	h, err := entry.Hash(e)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// chain builds owner-signed entries, each the child of the one before.
type chain struct {
	t    *testing.T
	seq  uint64
	last entry.Entry
	all  []entry.Entry
}

func newChain(t *testing.T) *chain {
	g := genesisEntry(t)
	return &chain{t: t, last: g, all: []entry.Entry{g}}
}

func (c *chain) entry(kind string, body any) entry.Entry {
	c.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		c.t.Fatal(err)
	}
	c.seq++
	return entry.Entry{
		V: 1, Kind: kind, Household: exHousehold,
		Signer:    entry.Signer{Kind: entry.SignerCredential, ID: exOwnerCred},
		SignerSeq: c.seq, Parents: []string{hashOf(c.t, c.last)}, Body: raw,
	}
}

func (c *chain) add(kind string, body any) entry.Entry {
	e := c.entry(kind, body)
	c.last = e
	c.all = append(c.all, e)
	return e
}

// structural verifier: passkey assertions are not landed in the fold
// verifier, so credential-signed entries pass structurally (as in Gate 8).
type verifier struct{}

func (verifier) Authorize(*fold.State, entry.Entry) error { return nil }

func foldAll(t *testing.T, es ...entry.Entry) *fold.Folder {
	t.Helper()
	f := fold.NewFolder(verifier{})
	for _, e := range es {
		if _, err := f.Add(e); err != nil {
			t.Fatalf("fold %s: %v", e.Kind, err)
		}
	}
	if n := len(f.State().Rejected); n != 0 {
		t.Fatalf("fold rejected %d entries: %v", n, f.State().Rejected)
	}
	return f
}

func installBody(appID string, models ...string) fold.AppInstallBody {
	return fold.AppInstallBody{AppID: appID, Version: "1.0.0", PackageSHA256: exSHA, PublisherKey: exPub, Price: fold.AppPriceFree, Models: models}
}

// ---- appstore helpers ----

func manifest() appstore.Manifest {
	return appstore.Manifest{
		Format: appstore.FormatVersion, AppID: exAppID, Version: "1.0.0", Kind: appstore.KindUIPanel,
		ProductRange: "example-range", OS: "linux", Arch: "amd64",
		Files:       []appstore.File{{Path: "panel/main.js", SHA256: exSHA, Size: 16}},
		Permissions: []string{"ui.panel"},
		Licence:     "example-licence", Publisher: exPub, Price: appstore.PriceFree,
	}
}

func modelReq(name string) appstore.ModelRequest {
	return appstore.ModelRequest{Name: name, SourceURL: "https://models.example/" + name, Licence: "example-licence", SHA256: exSHA, SizeBytes: 4096}
}

// opener serves synthetic package bytes by path.
func opener(files map[string][]byte) func(string) (io.Reader, error) {
	return func(p string) (io.Reader, error) {
		b, ok := files[p]
		if !ok {
			return nil, os.ErrNotExist
		}
		return bytes.NewReader(b), nil
	}
}

func key(tag byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{tag}, ed25519.SeedSize))
}

var (
	ggufBytes        = append([]byte("GGUF"), make([]byte, 28)...)
	safetensorsBytes = func() []byte {
		hdr := []byte(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`)
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, uint64(len(hdr)))
		return append(append(b, hdr...), 0, 0, 0, 0)
	}()
	pickleBytes = []byte{0x80, 0x04, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7d, 0x94, 0x2e}
)

// signedIndex returns raw index bytes signed by n of the three project keys.
func signedIndex(t *testing.T, idx appstore.Index, n int) (appstore.FetchedIndex, map[string]ed25519.PublicKey) {
	t.Helper()
	raw, err := json.Marshal(idx)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{}
	var sigs []appstore.IndexSignature
	for i := 0; i < 3; i++ {
		k := key(byte(0x60 + i))
		id := "project-" + strconv.Itoa(i)
		keys[id] = k.Public().(ed25519.PublicKey)
		if i < n {
			sigs = append(sigs, appstore.IndexSignature{KeyID: id, Sig: ed25519.Sign(k, raw)})
		}
	}
	return appstore.FetchedIndex{Raw: raw, Sigs: sigs}, keys
}

type fetcher struct{ got appstore.FetchedIndex }

func (f fetcher) Fetch(context.Context, string) (appstore.FetchedIndex, error) { return f.got, nil }

func refreshed(t *testing.T, idx appstore.Index) *appstore.IndexStore {
	t.Helper()
	got, keys := signedIndex(t, idx, 2)
	s := appstore.NewIndexStore()
	if _, err := s.Refresh(context.Background(), fetcher{got}, appstore.RefreshRequest{URL: "https://index.example/apps", Keys: keys, Threshold: 2, AdminSigned: true}); err != nil {
		t.Fatalf("signed refresh: %v", err)
	}
	return s
}

func projectKeySet() (update.KeySet, []ed25519.PrivateKey) {
	var ks update.KeySet
	var privs []ed25519.PrivateKey
	for i := range ks.Keys {
		k := key(byte(0x70 + i))
		ks.Keys[i] = k.Public().(ed25519.PublicKey)
		privs = append(privs, k)
	}
	return ks, privs
}

func adminKeys(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	admin := key(0x41)
	appstore.SetAdminKeys(func(id string) (ed25519.PublicKey, bool) {
		if id == "admin-1" {
			return admin.Public().(ed25519.PublicKey), true
		}
		return nil, false
	})
	t.Cleanup(func() { appstore.SetAdminKeys(nil) })
	return admin
}

func cleanOpener(t *testing.T) {
	t.Helper()
	appstore.SetPackageOpener(opener(map[string][]byte{"panel/main.js": []byte("export {}"), "panel/community.js": []byte("export {}")}))
	t.Cleanup(func() { appstore.SetPackageOpener(nil) })
}

// ---- exit list ----

func TestG9Exit_WeightsInPackageRejected(t *testing.T) {
	for name, b := range map[string][]byte{"model.gguf": ggufBytes, "model.safetensors": safetensorsBytes, "model.pkl": pickleBytes, "data.bin": ggufBytes} {
		files := []appstore.File{{Path: "panel/main.js", SHA256: exSHA, Size: 9}, {Path: "assets/" + name, SHA256: exSHA, Size: int64(len(b))}}
		op := opener(map[string][]byte{"panel/main.js": []byte("export {}"), "assets/" + name: b})
		if err := appstore.CheckNoWeights(files, op); err == nil {
			t.Fatalf("review accepted a package carrying %s", name)
		}
		m := manifest()
		m.Version = "1.1.0"
		m.Files = files
		appstore.SetPackageOpener(op)
		_, err := appstore.PlanUpdate(appstore.Installed{AppID: exAppID, Version: "1.0.0", PriceKind: appstore.PriceFree}, m, appstore.SignatureCheck{Verified: true, Publisher: exPub})
		appstore.SetPackageOpener(nil)
		if err == nil {
			t.Fatalf("an update carrying %s was planned", name)
		}
	}
	if err := appstore.CheckNoWeights([]appstore.File{{Path: "panel/main.js", SHA256: exSHA, Size: 9}}, opener(map[string][]byte{"panel/main.js": []byte("export {}")})); err != nil {
		t.Fatalf("a clean package was refused: %v", err)
	}
}

func payload() appstore.SignedPayload {
	return appstore.SignedPayload{AppID: exAppID, Version: "1.1.0", OS: "linux", Arch: "amd64", PackageSHA256: exSHA, Price: appstore.PriceFree, Publisher: exPub}
}

func signAll(t *testing.T, p appstore.SignedPayload, pubPriv ed25519.PrivateKey, privs []ed25519.PrivateKey) (appstore.Signature, []appstore.Signature) {
	t.Helper()
	raw, err := appstore.SignedPayloadBytes(p)
	if err != nil {
		t.Fatal(err)
	}
	var ps []appstore.Signature
	for i, k := range privs[:2] {
		ps = append(ps, appstore.Signature{KeyID: strconv.Itoa(i), Sig: ed25519.Sign(k, raw)})
	}
	var s appstore.Signature
	if pubPriv != nil {
		s = appstore.Signature{KeyID: p.Publisher, Sig: ed25519.Sign(pubPriv, raw)}
	}
	return s, ps
}

func TestG9Exit_UnsignedOrBadSignatureRefused(t *testing.T) {
	ks, privs := projectKeySet()
	pub := key(0x50)
	keys := map[string]ed25519.PublicKey{exPub: pub.Public().(ed25519.PublicKey)}
	p := payload()
	good, proj := signAll(t, p, pub, privs)
	if err := appstore.VerifyApp(p, good, proj, keys, ks, "1.0.0"); err != nil {
		t.Fatalf("a correctly signed app was refused: %v", err)
	}
	if err := appstore.VerifyApp(p, appstore.Signature{}, proj, keys, ks, "1.0.0"); !errors.Is(err, appstore.ErrMissingPublisherSignature) {
		t.Fatalf("missing publisher signature: %v", err)
	}
	wrong, _ := signAll(t, p, key(0x51), privs)
	if err := appstore.VerifyApp(p, wrong, proj, keys, ks, "1.0.0"); !errors.Is(err, appstore.ErrBadPublisherSignature) {
		t.Fatalf("wrong publisher signature: %v", err)
	}
	short := map[string]ed25519.PublicKey{exPub: ed25519.PublicKey(bytes.Repeat([]byte{1}, 16))}
	if err := appstore.VerifyApp(p, good, proj, short, ks, "1.0.0"); !errors.Is(err, appstore.ErrBadKeyLength) {
		t.Fatalf("non-Ed25519 key length: %v", err)
	}
	if err := appstore.VerifyApp(p, good, proj[:1], keys, ks, "1.0.0"); !errors.Is(err, appstore.ErrTooFewProjectSignatures) {
		t.Fatalf("one project countersignature: %v", err)
	}
}

func TestG9Exit_DowngradeRefused(t *testing.T) {
	ks, privs := projectKeySet()
	pub := key(0x50)
	keys := map[string]ed25519.PublicKey{exPub: pub.Public().(ed25519.PublicKey)}
	p := payload()
	p.Version = "0.9.0"
	s, proj := signAll(t, p, pub, privs)
	if err := appstore.VerifyApp(p, s, proj, keys, ks, "1.0.0"); !errors.Is(err, appstore.ErrDowngrade) {
		t.Fatalf("signed older version: %v", err)
	}
	cleanOpener(t)
	m := manifest()
	m.Version = "0.9.0"
	if _, err := appstore.PlanUpdate(appstore.Installed{AppID: exAppID, Version: "1.0.0", PriceKind: appstore.PriceFree}, m, appstore.SignatureCheck{Verified: true}); !errors.Is(err, appstore.ErrDowngrade) {
		t.Fatalf("update to older version: %v", err)
	}
}

func TestG9Exit_DefaultDeny(t *testing.T) {
	if err := appstore.Check(appstore.Grants{}, exAppID, "net.fetch"); err == nil {
		t.Fatal("an app with no grants used a permission")
	}
	g := appstore.Grants{exAppID: appstore.Grant{"chat.read": true}}
	if err := appstore.Check(g, exAppID, "net.fetch"); err == nil {
		t.Fatal("an app used a permission it was not granted")
	}
	if err := appstore.Check(g, exAppID, "chat.read"); err != nil {
		t.Fatalf("a granted permission was refused: %v", err)
	}
	c := newChain(t)
	c.add(fold.KindAppInstall, installBody(exAppID))
	f := foldAll(t, c.all...)
	if got := fold.AppStoreGrants(f.State(), exAppID); len(got) != 0 {
		t.Fatalf("a fresh install holds grants: %v", got)
	}
	if fold.AppStoreEnabled(f.State(), exAppID) {
		t.Fatal("a fresh install is enabled")
	}
}

func TestG9Exit_InstallNeedsAdminPasskey(t *testing.T) {
	c := newChain(t)
	bad := c.entry(fold.KindAppInstall, installBody(exAppID))
	bad.Signer = entry.Signer{Kind: entry.SignerCredential, ID: "cred-not-enrolled"}
	f := fold.NewFolder(verifier{})
	for _, e := range []entry.Entry{c.all[0], bad} {
		_, _ = f.Add(e)
	}
	if _, rejected := f.State().Rejected[hashOf(t, bad)]; !rejected {
		t.Fatal("an install without an admin passkey was not refused")
	}
	if _, ok := fold.AppStoreApp(f.State(), exAppID); ok {
		t.Fatal("a refused install installed the app")
	}
	c.add(fold.KindAppInstall, installBody(exAppID))
	g := foldAll(t, c.all...)
	if st, ok := fold.AppStoreStateOf(g.State(), exAppID); !ok || st == fold.AppStateEnabled {
		t.Fatalf("admin install: state %q, %v", st, ok)
	}
}

func TestG9Exit_InstallDoesNotDownloadModels(t *testing.T) {
	c := newChain(t)
	c.add(fold.KindAppInstall, installBody(exAppID, "model-a"))
	f := foldAll(t, c.all...)
	rec, ok := fold.AppStoreApp(f.State(), exAppID)
	if !ok {
		t.Fatal("install not folded")
	}
	// The install record names the requested model; no other state changed:
	// the catalog holds no model and no download exists.
	if len(fold.CatalogTable(f.State()).Models()) != 0 {
		t.Fatalf("installing an app added catalog models: %+v", rec)
	}
	scr := appstore.BuildInstallScreen(appstore.InstallInput{AppID: exAppID, AppName: "Example panel", Permissions: []string{"ui.panel"},
		Models: []appstore.RequestedModelInput{{Name: "model-a", SizeBytes: 4096, SourceURL: "https://models.example/model-a", Licence: "example-licence", Hash: exSHA}}})
	if len(scr.Models) != 1 || scr.ModelDownload != appstore.ModelDownloadNotice {
		t.Fatalf("install screen does not hand the model to the passkey approval: %+v", scr)
	}
}

func TestG9Exit_UpdateWideningHeld(t *testing.T) {
	cleanOpener(t)
	admin := adminKeys(t)
	inst := appstore.Installed{AppID: exAppID, Version: "1.0.0", PriceKind: appstore.PriceFree, Grants: []string{"ui.panel"}}
	wider := manifest()
	wider.Version = "1.1.0"
	wider.Permissions = []string{"ui.panel", "inventory.read"}
	plan, err := appstore.PlanUpdate(inst, wider, appstore.SignatureCheck{Verified: true, Publisher: exPub})
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Held() || len(plan.Widened) != 1 {
		t.Fatalf("widening not held: %+v", plan)
	}
	if err := appstore.Apply(plan, appstore.Approval{}); !errors.Is(err, appstore.ErrUpdateApprovalMissing) {
		t.Fatalf("apply without approval: %v", err)
	}
	ok, err := appstore.SignApproval(admin, plan, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ok.Admin = "admin-1"
	if err := appstore.Apply(plan, ok); !errors.Is(err, appstore.ErrUpdatePermissionHeld) {
		t.Fatalf("approval without the widened permission: %v", err)
	}
	ok, _ = appstore.SignApproval(admin, plan, plan.Widened, nil)
	ok.Admin = "admin-1"
	if err := appstore.Apply(plan, ok); err != nil {
		t.Fatalf("approved widening refused: %v", err)
	}

	model := manifest()
	model.Version = "1.1.0"
	model.Models = []appstore.ModelRequest{modelReq("model-a")}
	mp, err := appstore.PlanUpdate(inst, model, appstore.SignatureCheck{Verified: true, Publisher: exPub})
	if err != nil {
		t.Fatal(err)
	}
	if !mp.Held() || len(mp.NewModels) != 1 {
		t.Fatalf("new model not held: %+v", mp)
	}
	ap, _ := appstore.SignApproval(admin, mp, nil, nil)
	ap.Admin = "admin-1"
	if err := appstore.Apply(mp, ap); !errors.Is(err, appstore.ErrUpdateModelHeld) {
		t.Fatalf("new model without approval: %v", err)
	}
	ap, _ = appstore.SignApproval(admin, mp, nil, mp.NewModels)
	ap.Admin = "admin-1"
	if err := appstore.Apply(mp, ap); err != nil {
		t.Fatalf("approved model refused: %v", err)
	}
}

func TestG9Exit_FreeStaysFree(t *testing.T) {
	if err := appstore.CheckPriceChange(appstore.PriceRecord{AppID: exAppID, Kind: appstore.PriceFree, FirstSeenKind: appstore.PriceFree},
		appstore.PriceRecord{AppID: exAppID, Kind: appstore.PricePaid, FirstSeenKind: appstore.PriceFree}); err == nil {
		t.Fatal("price record allowed free to paid")
	}
	if err := appstore.CheckPriceChange(appstore.PriceRecord{AppID: exAppID, Kind: appstore.PricePaid, FirstSeenKind: appstore.PricePaid},
		appstore.PriceRecord{AppID: exAppID, Kind: appstore.PriceFree, FirstSeenKind: appstore.PricePaid}); err != nil {
		t.Fatalf("paid to free refused: %v", err)
	}
	cleanOpener(t)
	paid := manifest()
	paid.Version = "1.1.0"
	paid.Price = appstore.PricePaid
	if _, err := appstore.PlanUpdate(appstore.Installed{AppID: exAppID, Version: "1.0.0", PriceKind: appstore.PriceFree}, paid, appstore.SignatureCheck{Verified: true}); !errors.Is(err, appstore.ErrUpdateFreeStaysFree) {
		t.Fatalf("update free to paid: %v", err)
	}
}

func TestG9Exit_AppCannotReachKeys(t *testing.T) {
	base := t.TempDir()
	sb, err := appstore.NewSandbox(base, exAppID, 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.KeyAccess(); !errors.Is(err, appstore.ErrNoKeyAccess) {
		t.Fatalf("key access: %v", err)
	}
	keyFile := filepath.Join(base, "node.key")
	if err := os.WriteFile(keyFile, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../node.key", "../../node.key", keyFile} {
		if f, err := sb.Open(name); err == nil {
			f.Close()
			t.Fatalf("sandbox opened %q outside its root", name)
		}
		if _, err := sb.Read(name); err == nil {
			t.Fatalf("sandbox read %q outside its root", name)
		}
	}
}

func TestG9Exit_RemovalRevokesPermissions(t *testing.T) {
	c := newChain(t)
	c.add(fold.KindAppInstall, installBody(exAppID))
	c.add(fold.KindAppEnable, fold.AppEnableBody{AppID: exAppID})
	c.add(fold.KindAppGrantSet, fold.AppGrantSetBody{AppID: exAppID, Permissions: []string{"net.fetch"}})
	f := foldAll(t, c.all...)
	if got := fold.AppStoreGrants(f.State(), exAppID); len(got) != 1 {
		t.Fatalf("grant not folded: %v", got)
	}
	c.add(fold.KindAppRemove, fold.AppRemoveBody{AppID: exAppID})
	f = foldAll(t, c.all...)
	if got := fold.AppStoreGrants(f.State(), exAppID); len(got) != 0 {
		t.Fatalf("removed app keeps grants: %v", got)
	}
	if fold.AppStoreEnabled(f.State(), exAppID) {
		t.Fatal("removed app still enabled")
	}
	if _, ok := fold.AppStoreApp(f.State(), exAppID); ok {
		t.Fatal("removed app still listed")
	}
}

func TestG9Exit_BlocklistDisables(t *testing.T) {
	entryA := appstore.IndexEntry{AppID: exAppID, Name: "Example panel", Publisher: exPub, Version: "1.0.0", Price: appstore.PriceFree}
	s := refreshed(t, appstore.Index{Version: appstore.IndexVersion, Serial: 1, Apps: []appstore.IndexEntry{entryA}})
	gate := appstore.NewGate(s)
	if err := gate.Install(exAppID, exPub, "1.0.0"); err != nil {
		t.Fatalf("listed app refused: %v", err)
	}
	got, keys := signedIndex(t, appstore.Index{Version: appstore.IndexVersion, Serial: 2, Apps: []appstore.IndexEntry{entryA},
		Blocklist: []appstore.BlockEntry{{AppID: exAppID, Reason: "example"}}}, 2)
	if _, err := s.Refresh(context.Background(), fetcher{got}, appstore.RefreshRequest{URL: "https://index.example/apps", Keys: keys, Threshold: 2}); !errors.Is(err, appstore.ErrUnsignedRefresh) {
		t.Fatalf("refresh without an admin signature: %v", err)
	}
	if _, err := s.Refresh(context.Background(), fetcher{got}, appstore.RefreshRequest{URL: "https://index.example/apps", Keys: keys, Threshold: 2, AdminSigned: true}); err != nil {
		t.Fatal(err)
	}
	if err := gate.Install(exAppID, exPub, "1.0.0"); !errors.Is(err, appstore.ErrBlocked) {
		t.Fatalf("blocked install: %v", err)
	}
	if err := gate.Enable(exAppID, exPub, "1.0.0"); !errors.Is(err, appstore.ErrBlocked) {
		t.Fatalf("blocked enable: %v", err)
	}
	one, k1 := signedIndex(t, appstore.Index{Version: appstore.IndexVersion, Serial: 3, Apps: []appstore.IndexEntry{entryA}}, 1)
	if _, err := s.Refresh(context.Background(), fetcher{one}, appstore.RefreshRequest{URL: "https://index.example/apps", Keys: k1, Threshold: 2, AdminSigned: true}); err == nil {
		t.Fatal("a one-of-three index lifted the block")
	}
}

func TestG9Exit_NoTimersInGate9Packages(t *testing.T) {
	forbidden := []string{"time." + "After", "time." + "Sleep", "time.New" + "Timer", "time.New" + "Ticker", "time." + "Tick"}
	var paths []string
	entries, err := os.ReadDir("../appstore")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			paths = append(paths, filepath.Join("../appstore", e.Name()))
		}
	}
	paths = append(paths, "../fold/appstore_g9.go")
	var hits []string
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			for _, f := range forbidden {
				if strings.Contains(line, f) {
					hits = append(hits, p+": "+strings.TrimSpace(line))
				}
			}
		}
	}
	if len(hits) > 0 {
		t.Fatalf("timer or sleep calls in Gate 9 packages:\n%s", strings.Join(hits, "\n"))
	}
}

// ---- end to end (in process) ----

func TestG9Exit_RealNodeInstallUseRemove(t *testing.T) {
	// 1. Refresh a 2-of-3 signed index that lists the community app.
	cm, err := appstore.CommunityManifest()
	if err != nil {
		t.Fatal(err)
	}
	s := refreshed(t, appstore.Index{Version: appstore.IndexVersion, Serial: 1, Apps: []appstore.IndexEntry{{
		AppID: cm.AppID, Name: "Community", Publisher: cm.Publisher, Version: cm.Version, Price: cm.Price}}})
	if err := appstore.NewGate(s).Install(cm.AppID, cm.Publisher, cm.Version); err != nil {
		t.Fatalf("index gate refused the community app: %v", err)
	}
	// The community app is a project app: project countersignatures only.
	ks, privs := projectKeySet()
	sha, err := appstore.PackageHash(cm)
	if err != nil {
		t.Fatal(err)
	}
	p := appstore.SignedPayload{AppID: cm.AppID, Version: cm.Version, OS: cm.OS, Arch: cm.Arch, PackageSHA256: sha, Price: cm.Price, Publisher: cm.Publisher}
	_, proj := signAll(t, p, nil, privs)
	if err := appstore.VerifyApp(p, appstore.Signature{}, proj, nil, ks, ""); err != nil {
		t.Fatalf("community app does not verify as a project app: %v", err)
	}

	// 2. Install with an admin-signed entry: disabled, no grants, no sharing.
	c := newChain(t)
	steps := []entry.Entry{c.add(fold.KindAppInstall, fold.AppInstallBody{AppID: cm.AppID, Version: cm.Version, PackageSHA256: sha, PublisherKey: cm.Publisher, Price: fold.AppPriceFree})}
	f := foldAll(t, c.all...)
	if st, ok := fold.AppStoreStateOf(f.State(), cm.AppID); !ok || st == fold.AppStateEnabled || fold.AppStoreEnabled(f.State(), cm.AppID) {
		t.Fatalf("install left state %q", st)
	}
	pre := appstore.PreinstallRecord()
	if pre.Enabled || pre.Sharing || len(pre.Grants) != 0 {
		t.Fatalf("preinstall record: %+v", pre)
	}

	// 3. Enable, grant, revoke.
	steps = append(steps, c.add(fold.KindAppEnable, fold.AppEnableBody{AppID: cm.AppID}))
	steps = append(steps, c.add(fold.KindAppGrantSet, fold.AppGrantSetBody{AppID: cm.AppID, Permissions: []string{"net.named"}}))
	f = foldAll(t, c.all...)
	if !fold.AppStoreEnabled(f.State(), cm.AppID) || len(fold.AppStoreGrants(f.State(), cm.AppID)) != 1 {
		t.Fatalf("enable and grant not folded: %v", fold.AppStoreGrants(f.State(), cm.AppID))
	}
	on, _ := pre.Enable(true)
	if on.Sharing {
		t.Fatal("enabling the community app started sharing")
	}
	steps = append(steps, c.add(fold.KindAppGrantSet, fold.AppGrantSetBody{AppID: cm.AppID, Permissions: []string{}}))
	f = foldAll(t, c.all...)
	if got := fold.AppStoreGrants(f.State(), cm.AppID); len(got) != 0 {
		t.Fatalf("revoke not folded: %v", got)
	}

	// 4. An update that widens permissions is held, then approved.
	cleanOpener(t)
	admin := adminKeys(t)
	next := cm
	next.Version = "0.2.0"
	next.Permissions = append(appstore.CommunityPermissions(), "inventory.read")
	plan, err := appstore.PlanUpdate(appstore.Installed{AppID: cm.AppID, Version: cm.Version, PriceKind: cm.Price, Grants: cm.Permissions}, next, appstore.SignatureCheck{Verified: true, Publisher: cm.Publisher})
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Held() {
		t.Fatal("widening update not held")
	}
	if err := appstore.Apply(plan, appstore.Approval{}); err == nil {
		t.Fatal("held update applied without approval")
	}
	ap, _ := appstore.SignApproval(admin, plan, plan.Widened, nil)
	ap.Admin = "admin-1"
	if err := appstore.Apply(plan, ap); err != nil {
		t.Fatalf("approved update refused: %v", err)
	}

	// 5. Remove, and check every step left its fold entry in order.
	steps = append(steps, c.add(fold.KindAppRemove, fold.AppRemoveBody{AppID: cm.AppID}))
	f = foldAll(t, c.all...)
	if _, ok := fold.AppStoreApp(f.State(), cm.AppID); ok {
		t.Fatal("removed app still installed")
	}
	if len(fold.AppStoreGrants(f.State(), cm.AppID)) != 0 {
		t.Fatal("removed app keeps grants")
	}
	want := []string{fold.KindAppInstall, fold.KindAppEnable, fold.KindAppGrantSet, fold.KindAppGrantSet, fold.KindAppRemove}
	for i, e := range steps {
		if e.Kind != want[i] {
			t.Fatalf("step %d kind %s, want %s", i, e.Kind, want[i])
		}
		if _, rejected := f.State().Rejected[hashOf(t, e)]; rejected {
			t.Fatalf("step %d (%s) was rejected", i, e.Kind)
		}
		if i > 0 && (len(e.Parents) != 1 || e.Parents[0] != hashOf(t, steps[i-1])) {
			t.Fatalf("step %d is not chained to step %d", i, i-1)
		}
	}
}
