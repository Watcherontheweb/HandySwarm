package appstore

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

const g9Threshold = 2

func g9TestKeys(t *testing.T) (map[string]ed25519.PrivateKey, map[string]ed25519.PublicKey) {
	t.Helper()
	privs := map[string]ed25519.PrivateKey{}
	pubs := map[string]ed25519.PublicKey{}
	for _, id := range []string{"project-a", "project-b", "project-c"} {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("key: %v", err)
		}
		privs[id] = priv
		pubs[id] = priv.Public().(ed25519.PublicKey)
	}
	return privs, pubs
}

func g9TestIndex(serial uint64) Index {
	return Index{
		Version: IndexVersion,
		Serial:  serial,
		Apps: []IndexEntry{
			{AppID: "app-one", Name: "Example One", Publisher: "publisher-1", Version: "1.0.0", Price: "free"},
			{AppID: "app-two", Name: "Example Two", Publisher: "publisher-2", Version: "2.0.0", Price: "paid"},
		},
		Blocklist: []BlockEntry{
			{AppID: "app-bad", Reason: BlockReasonApp},
			{Publisher: "publisher-bad", Reason: BlockReasonKey},
			{AppID: "app-two", Version: "2.0.0", Reason: BlockReasonVersion},
		},
	}
}

func g9Sign(t *testing.T, idx Index, privs map[string]ed25519.PrivateKey, ids ...string) ([]byte, []IndexSignature) {
	t.Helper()
	raw, err := IndexSigningBytes(idx)
	if err != nil {
		t.Fatalf("signing bytes: %v", err)
	}
	sigs := make([]IndexSignature, 0, len(ids))
	for _, id := range ids {
		priv, ok := privs[id]
		if !ok {
			t.Fatalf("no test key %q", id)
		}
		sigs = append(sigs, IndexSignature{KeyID: id, Sig: ed25519.Sign(priv, raw)})
	}
	return raw, sigs
}

func TestG9AppStore_IndexValidTwoOfThree(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	idx := g9TestIndex(7)
	raw, sigs := g9Sign(t, idx, privs, "project-a", "project-b")

	got, err := VerifyIndex(raw, sigs, pubs, g9Threshold)
	if err != nil {
		t.Fatalf("2-of-3 index refused: %v", err)
	}
	if got.Serial != 7 || len(got.Apps) != 2 || len(got.Blocklist) != 3 {
		t.Fatalf("index did not round trip: serial %d apps %d blocklist %d", got.Serial, len(got.Apps), len(got.Blocklist))
	}
}

func TestG9AppStore_IndexOneOfThreeRefused(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	idx := g9TestIndex(7)
	raw, sigs := g9Sign(t, idx, privs, "project-a")

	_, err := VerifyIndex(raw, sigs, pubs, g9Threshold)
	if !errors.Is(err, ErrTooFewProjectSignatures) {
		t.Fatalf("1-of-3 index: got %v, want %v", err, ErrTooFewProjectSignatures)
	}
}

func TestG9AppStore_IndexUnsignedRefused(t *testing.T) {
	_, pubs := g9TestKeys(t)
	idx := g9TestIndex(7)
	raw, err := IndexSigningBytes(idx)
	if err != nil {
		t.Fatalf("signing bytes: %v", err)
	}
	if _, err := VerifyIndex(raw, nil, pubs, g9Threshold); !errors.Is(err, ErrTooFewProjectSignatures) {
		t.Fatalf("unsigned index: got %v, want %v", err, ErrTooFewProjectSignatures)
	}
}

func TestG9AppStore_IndexOtherBytesRefused(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	signed := g9TestIndex(7)
	other := g9TestIndex(8)
	_, sigs := g9Sign(t, signed, privs, "project-a", "project-b")
	rawOther, err := IndexSigningBytes(other)
	if err != nil {
		t.Fatalf("signing bytes: %v", err)
	}

	if _, err := VerifyIndex(rawOther, sigs, pubs, g9Threshold); !errors.Is(err, ErrBadProjectSignature) {
		t.Fatalf("countersignatures over other bytes: got %v, want %v", err, ErrBadProjectSignature)
	}
}

func TestG9AppStore_IndexUnknownProjectKeyRefused(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	// project-x signs with a key the caller does not trust.
	_, stray, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	privs["project-x"] = stray
	idx := g9TestIndex(7)
	raw, sigs := g9Sign(t, idx, privs, "project-a", "project-x")

	if _, err := VerifyIndex(raw, sigs, pubs, g9Threshold); !errors.Is(err, ErrUnknownProjectKey) {
		t.Fatalf("unknown key: got %v, want %v", err, ErrUnknownProjectKey)
	}
}

func TestG9AppStore_IndexBadThresholdRefused(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	idx := g9TestIndex(7)
	raw, sigs := g9Sign(t, idx, privs, "project-a", "project-b")

	if _, err := VerifyIndex(raw, sigs, pubs, 1); !errors.Is(err, ErrBadThreshold) {
		t.Fatalf("threshold below the project minimum: got %v, want %v", err, ErrBadThreshold)
	}
	if _, err := VerifyIndex(raw, sigs, pubs, len(pubs)+1); !errors.Is(err, ErrBadThreshold) {
		t.Fatalf("threshold above the key count: got %v, want %v", err, ErrBadThreshold)
	}
}

func TestG9AppStore_IndexNoProjectKeysRefused(t *testing.T) {
	idx := g9TestIndex(7)
	raw, err := IndexSigningBytes(idx)
	if err != nil {
		t.Fatalf("signing bytes: %v", err)
	}
	if _, err := VerifyIndex(raw, nil, nil, g9Threshold); !errors.Is(err, ErrUnknownProjectKey) {
		t.Fatalf("no project keys held: got %v, want %v", err, ErrUnknownProjectKey)
	}
}

func TestG9AppStore_IndexMalformedRefused(t *testing.T) {
	_, pubs := g9TestKeys(t)
	if _, err := VerifyIndex(nil, nil, pubs, g9Threshold); !errors.Is(err, ErrBadIndex) {
		t.Fatalf("empty index: got %v, want %v", err, ErrBadIndex)
	}
	if _, err := VerifyIndex([]byte("not json"), nil, pubs, g9Threshold); !errors.Is(err, ErrBadIndex) {
		t.Fatalf("unparsable index: got %v, want %v", err, ErrBadIndex)
	}
}

func TestG9AppStore_IndexVersionRefused(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	idx := g9TestIndex(7)
	idx.Version = IndexVersion + 1
	raw, sigs := g9Sign(t, idx, privs, "project-a", "project-b")

	if _, err := VerifyIndex(raw, sigs, pubs, g9Threshold); !errors.Is(err, ErrBadIndexVersion) {
		t.Fatalf("wrong index version: got %v, want %v", err, ErrBadIndexVersion)
	}
}

func TestG9AppStore_IndexEntryIncompleteRefused(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	idx := g9TestIndex(7)
	idx.Apps[1].Version = ""
	raw, sigs := g9Sign(t, idx, privs, "project-a", "project-b")

	if _, err := VerifyIndex(raw, sigs, pubs, g9Threshold); !errors.Is(err, ErrBadIndexEntry) {
		t.Fatalf("incomplete entry: got %v, want %v", err, ErrBadIndexEntry)
	}
}

func TestG9AppStore_IndexDuplicateAppRefused(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	idx := g9TestIndex(7)
	idx.Apps[1].AppID = idx.Apps[0].AppID
	raw, sigs := g9Sign(t, idx, privs, "project-a", "project-b")

	if _, err := VerifyIndex(raw, sigs, pubs, g9Threshold); !errors.Is(err, ErrDuplicateApp) {
		t.Fatalf("duplicate app: got %v, want %v", err, ErrDuplicateApp)
	}
}

func TestG9AppStore_BlockEntryEmptyRefused(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	idx := g9TestIndex(7)
	idx.Blocklist = append(idx.Blocklist, BlockEntry{Reason: BlockReasonApp})
	raw, sigs := g9Sign(t, idx, privs, "project-a", "project-b")

	if _, err := VerifyIndex(raw, sigs, pubs, g9Threshold); !errors.Is(err, ErrBadBlockEntry) {
		t.Fatalf("empty block entry: got %v, want %v", err, ErrBadBlockEntry)
	}
}

func TestG9AppStore_OlderSerialRefused(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	store := NewIndexStore()

	first := g9TestIndex(9)
	raw, sigs := g9Sign(t, first, privs, "project-a", "project-b")
	if _, err := store.VerifyAccept(raw, sigs, pubs, g9Threshold); err != nil {
		t.Fatalf("first index refused: %v", err)
	}

	older := g9TestIndex(8)
	rawOld, sigsOld := g9Sign(t, older, privs, "project-a", "project-b")
	if _, err := store.VerifyAccept(rawOld, sigsOld, pubs, g9Threshold); !errors.Is(err, ErrStaleSerial) {
		t.Fatalf("older index: got %v, want %v", err, ErrStaleSerial)
	}

	replay := g9TestIndex(9)
	rawReplay, sigsReplay := g9Sign(t, replay, privs, "project-a", "project-b")
	if _, err := store.VerifyAccept(rawReplay, sigsReplay, pubs, g9Threshold); !errors.Is(err, ErrStaleSerial) {
		t.Fatalf("replayed index: got %v, want %v", err, ErrStaleSerial)
	}

	if store.Serial() != 9 {
		t.Fatalf("serial moved: %d", store.Serial())
	}
}

func TestG9AppStore_FirstSerialZeroRefused(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	store := NewIndexStore()
	idx := g9TestIndex(0)
	raw, sigs := g9Sign(t, idx, privs, "project-a", "project-b")

	if _, err := store.VerifyAccept(raw, sigs, pubs, g9Threshold); !errors.Is(err, ErrStaleSerial) {
		t.Fatalf("zero serial: got %v, want %v", err, ErrStaleSerial)
	}
}

func TestG9AppStore_RefreshUnsignedRefused(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	idx := g9TestIndex(3)
	raw, sigs := g9Sign(t, idx, privs, "project-a", "project-b")
	f := &g9FakeFetcher{got: FetchedIndex{Raw: raw, Sigs: sigs}}
	store := NewIndexStore()

	_, err := store.Refresh(context.Background(), f, RefreshRequest{
		URL:       "https://index.example/index.json",
		Keys:      pubs,
		Threshold: g9Threshold,
	})
	if !errors.Is(err, ErrUnsignedRefresh) {
		t.Fatalf("unsigned refresh: got %v, want %v", err, ErrUnsignedRefresh)
	}
	if f.calls != 0 {
		t.Fatalf("unsigned refresh fetched %d time(s)", f.calls)
	}
}

func TestG9AppStore_RefreshSignedAccepts(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	idx := g9TestIndex(4)
	raw, sigs := g9Sign(t, idx, privs, "project-a", "project-c")
	f := &g9FakeFetcher{got: FetchedIndex{Raw: raw, Sigs: sigs}}
	store := NewIndexStore()

	got, err := store.Refresh(context.Background(), f, RefreshRequest{
		URL:         "https://index.example/index.json",
		Keys:        pubs,
		Threshold:   g9Threshold,
		AdminSigned: true,
	})
	if err != nil {
		t.Fatalf("signed refresh refused: %v", err)
	}
	if got.Serial != 4 || f.calls != 1 || f.url != "https://index.example/index.json" {
		t.Fatalf("refresh did not land: serial %d calls %d", got.Serial, f.calls)
	}
}

func TestG9AppStore_RefreshNoFetcherRefused(t *testing.T) {
	_, pubs := g9TestKeys(t)
	store := NewIndexStore()

	_, err := store.Refresh(context.Background(), nil, RefreshRequest{
		URL:         "https://index.example/index.json",
		Keys:        pubs,
		Threshold:   g9Threshold,
		AdminSigned: true,
	})
	if !errors.Is(err, ErrNoFetcher) {
		t.Fatalf("missing fetcher: got %v, want %v", err, ErrNoFetcher)
	}
}

func TestG9AppStore_RefreshNoURLRefused(t *testing.T) {
	privs, pubs := g9TestKeys(t)
	idx := g9TestIndex(5)
	raw, sigs := g9Sign(t, idx, privs, "project-a", "project-b")
	f := &g9FakeFetcher{got: FetchedIndex{Raw: raw, Sigs: sigs}}
	store := NewIndexStore()

	_, err := store.Refresh(context.Background(), f, RefreshRequest{
		Keys:        pubs,
		Threshold:   g9Threshold,
		AdminSigned: true,
	})
	if !errors.Is(err, ErrBadURL) {
		t.Fatalf("missing url: got %v, want %v", err, ErrBadURL)
	}
	if f.calls != 0 {
		t.Fatalf("refresh without a url fetched %d time(s)", f.calls)
	}
}

func TestG9AppStore_RefreshFetchErrorRefused(t *testing.T) {
	_, pubs := g9TestKeys(t)
	fetchFail := errors.New("egress refused")
	f := &g9FakeFetcher{err: fetchFail}
	store := NewIndexStore()

	_, err := store.Refresh(context.Background(), f, RefreshRequest{
		URL:         "https://index.example/index.json",
		Keys:        pubs,
		Threshold:   g9Threshold,
		AdminSigned: true,
	})
	if !errors.Is(err, fetchFail) {
		t.Fatalf("fetch error: got %v, want %v", err, fetchFail)
	}
	if _, ok := store.Accepted(); ok {
		t.Fatalf("a failed refresh accepted an index")
	}
}

func TestG9AppStore_BlockedByApp(t *testing.T) {
	store := NewIndexStore()
	if err := store.Accept(g9TestIndex(1)); err != nil {
		t.Fatalf("accept: %v", err)
	}
	hit, ok := store.Blocked("app-bad", "publisher-1", "1.0.0")
	if !ok || hit.Reason != BlockReasonApp {
		t.Fatalf("app block missed: %v %v", hit, ok)
	}
}

func TestG9AppStore_BlockedByKey(t *testing.T) {
	store := NewIndexStore()
	if err := store.Accept(g9TestIndex(1)); err != nil {
		t.Fatalf("accept: %v", err)
	}
	hit, ok := store.Blocked("app-new", "publisher-bad", "9.9.9")
	if !ok || hit.Reason != BlockReasonKey {
		t.Fatalf("key block missed: %v %v", hit, ok)
	}
}

func TestG9AppStore_BlockedByVersion(t *testing.T) {
	store := NewIndexStore()
	if err := store.Accept(g9TestIndex(1)); err != nil {
		t.Fatalf("accept: %v", err)
	}
	hit, ok := store.Blocked("app-two", "publisher-2", "2.0.0")
	if !ok || hit.Reason != BlockReasonVersion {
		t.Fatalf("version block missed: %v %v", hit, ok)
	}
	if _, ok := store.Blocked("app-two", "publisher-2", "2.1.0"); ok {
		t.Fatalf("version block hit a version it does not name")
	}
}

func TestG9AppStore_NotBlockedPasses(t *testing.T) {
	store := NewIndexStore()
	if err := store.Accept(g9TestIndex(1)); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if _, ok := store.Blocked("app-one", "publisher-1", "1.0.0"); ok {
		t.Fatalf("an unlisted app was reported blocked")
	}
}

func TestG9AppStore_GateBlocksInstallAndEnable(t *testing.T) {
	store := NewIndexStore()
	if err := store.Accept(g9TestIndex(1)); err != nil {
		t.Fatalf("accept: %v", err)
	}
	g := NewGate(store)

	if err := g.Install("app-one", "publisher-1", "1.0.0"); err != nil {
		t.Fatalf("clean install refused: %v", err)
	}
	if err := g.Enable("app-one", "publisher-1", "1.0.0"); err != nil {
		t.Fatalf("clean enable refused: %v", err)
	}
	if err := g.Install("app-two", "publisher-2", "2.0.0"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("blocked install: got %v, want %v", err, ErrBlocked)
	}
	if err := g.Enable("app-two", "publisher-2", "2.0.0"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("blocked enable: got %v, want %v", err, ErrBlocked)
	}
	if err := g.Enable("app-new", "publisher-bad", "1.0.0"); !errors.Is(err, ErrUnknownApp) {
		t.Fatalf("unlisted enable: got %v, want %v", err, ErrUnknownApp)
	}
}

func TestG9AppStore_GateDefaultDenyWithoutIndex(t *testing.T) {
	g := NewGate(NewIndexStore())
	if err := g.Install("app-one", "publisher-1", "1.0.0"); !errors.Is(err, ErrNoIndex) {
		t.Fatalf("install with no index: got %v, want %v", err, ErrNoIndex)
	}
	if err := g.Enable("app-one", "publisher-1", "1.0.0"); !errors.Is(err, ErrNoIndex) {
		t.Fatalf("enable with no index: got %v, want %v", err, ErrNoIndex)
	}
	var nilGate *Gate
	if err := nilGate.Install("app-one", "publisher-1", "1.0.0"); !errors.Is(err, ErrNoIndex) {
		t.Fatalf("install with no gate: got %v, want %v", err, ErrNoIndex)
	}
}

type g9FakeFetcher struct {
	got   FetchedIndex
	err   error
	calls int
	url   string
}

func (f *g9FakeFetcher) Fetch(_ context.Context, url string) (FetchedIndex, error) {
	f.calls++
	f.url = url
	if f.err != nil {
		return FetchedIndex{}, f.err
	}
	return f.got, nil
}
