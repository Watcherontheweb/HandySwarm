package community

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math"
	"testing"
)

func TestG3BuyCases_ValuePerDollarMath(t *testing.T) {
	raw := mustRec(t, RecFile{
		Version: RecFormatVersion,
		Items: []RecItem{
			{ID: "item-a", Class: "laptop", Category: "chat", Value: 2},
			{ID: "item-b", Class: "laptop", Category: "code", Value: 4},
			{ID: "item-c", Class: "desktop", Category: "code", Value: 3},
		},
	})
	prices := PriceSource{Entered: map[string]float64{
		"item-a": 100,
		"item-b": 200,
		"item-c": 300,
	}}
	got, err := BuyCases(raw, prices, 2)
	if err != nil {
		t.Fatalf("BuyCases: %v", err)
	}
	if len(got.Dropped) != 0 {
		t.Fatalf("dropped = %v, want none", got.Dropped)
	}
	classes := rowByKey(t, got.ByClass)
	if len(classes) != 2 {
		t.Fatalf("classes = %d, want 2", len(classes))
	}
	laptop := classes["laptop"]
	if laptop.Count != 2 {
		t.Errorf("laptop count = %d, want 2", laptop.Count)
	}
	if laptop.Value != 12 {
		t.Errorf("laptop value = %v, want 12", laptop.Value)
	}
	if laptop.Cost != 300 {
		t.Errorf("laptop cost = %v, want 300", laptop.Cost)
	}
	if !near(laptop.PerDollar, 12.0/300.0) {
		t.Errorf("laptop per dollar = %v, want %v", laptop.PerDollar, 12.0/300.0)
	}
	if !near(laptop.BestPerDollar, 8.0/200.0) {
		t.Errorf("laptop best per dollar = %v, want %v", laptop.BestPerDollar, 8.0/200.0)
	}
	desktop := classes["desktop"]
	if !near(desktop.PerDollar, 6.0/300.0) {
		t.Errorf("desktop per dollar = %v, want %v", desktop.PerDollar, 6.0/300.0)
	}
	cats := rowByKey(t, got.ByCategory)
	if len(cats) != 2 {
		t.Fatalf("categories = %d, want 2", len(cats))
	}
	if !near(cats["code"].Value, 14) {
		t.Errorf("code value = %v, want 14", cats["code"].Value)
	}
	if !near(cats["chat"].PerDollar, 4.0/100.0) {
		t.Errorf("chat per dollar = %v, want %v", cats["chat"].PerDollar, 4.0/100.0)
	}
}

func TestG3BuyCases_RateScalesValue(t *testing.T) {
	raw := mustRec(t, RecFile{
		Version: RecFormatVersion,
		Items:   []RecItem{{ID: "item-a", Class: "laptop", Category: "chat", Value: 1}},
	})
	got, err := BuyCases(raw, PriceSource{Entered: map[string]float64{"item-a": 50}}, 3)
	if err != nil {
		t.Fatalf("BuyCases: %v", err)
	}
	row := rowByKey(t, got.ByClass)["laptop"]
	if !near(row.Value, 3) {
		t.Errorf("value = %v, want 3", row.Value)
	}
	if !near(row.PerDollar, 3.0/50.0) {
		t.Errorf("per dollar = %v, want %v", row.PerDollar, 3.0/50.0)
	}
}

func TestG3BuyCases_RateNotPositiveRefused(t *testing.T) {
	raw := mustRec(t, RecFile{Version: RecFormatVersion, Items: []RecItem{{ID: "item-a", Value: 1}}})
	for _, rate := range []float64{0, -1} {
		_, err := BuyCases(raw, PriceSource{}, rate)
		if !errors.Is(err, ErrRateNotPositive) {
			t.Errorf("rate %v: err = %v, want %v", rate, err, ErrRateNotPositive)
		}
	}
}

func TestG3BuyCases_EmptyRecFileRefused(t *testing.T) {
	_, err := BuyCases(nil, PriceSource{}, 1)
	if !errors.Is(err, ErrEmptyRecFile) {
		t.Errorf("err = %v, want %v", err, ErrEmptyRecFile)
	}
}

func TestG3BuyCases_BadRecFileRefused(t *testing.T) {
	_, err := BuyCases([]byte("{not json"), PriceSource{}, 1)
	if !errors.Is(err, ErrBadRecFile) {
		t.Errorf("err = %v, want %v", err, ErrBadRecFile)
	}
}

func TestG3BuyCases_BadVersionRefused(t *testing.T) {
	raw := mustRec(t, RecFile{Version: "99", Items: []RecItem{{ID: "item-a", Value: 1}}})
	_, err := BuyCases(raw, PriceSource{}, 1)
	if !errors.Is(err, ErrBadVersion) {
		t.Errorf("err = %v, want %v", err, ErrBadVersion)
	}
}

func TestG3BuyCases_NoItemsRefused(t *testing.T) {
	raw := mustRec(t, RecFile{Version: RecFormatVersion})
	_, err := BuyCases(raw, PriceSource{}, 1)
	if !errors.Is(err, ErrNoItems) {
		t.Errorf("err = %v, want %v", err, ErrNoItems)
	}
}

func TestG3BuyCases_URLItemDropped(t *testing.T) {
	raw := mustRec(t, RecFile{
		Version: RecFormatVersion,
		Items: []RecItem{
			{ID: "item-a", Class: "laptop", Category: "chat", Value: 2},
			{ID: "item-b", Class: "laptop", Category: "chat", Value: 5, Link: "https://example.invalid/buy"},
		},
	})
	got, err := BuyCases(raw, PriceSource{Entered: map[string]float64{"item-a": 100, "item-b": 100}}, 1)
	if err != nil {
		t.Fatalf("BuyCases: %v", err)
	}
	if len(got.Dropped) != 1 {
		t.Fatalf("dropped = %v, want one", got.Dropped)
	}
	if got.Dropped[0].ID != "item-b" || got.Dropped[0].Reason != DropReasonURL {
		t.Errorf("dropped = %+v, want item-b with %q", got.Dropped[0], DropReasonURL)
	}
	row := rowByKey(t, got.ByClass)["laptop"]
	if row.Count != 1 {
		t.Errorf("laptop count = %d, want 1", row.Count)
	}
	if !near(row.Value, 2) {
		t.Errorf("laptop value = %v, want 2", row.Value)
	}
}

func TestG3BuyCases_NoPriceDropped(t *testing.T) {
	raw := mustRec(t, RecFile{
		Version: RecFormatVersion,
		Items:   []RecItem{{ID: "item-a", Class: "laptop", Category: "chat", Value: 2}},
	})
	got, err := BuyCases(raw, PriceSource{}, 1)
	if err != nil {
		t.Fatalf("BuyCases: %v", err)
	}
	if len(got.Dropped) != 1 || got.Dropped[0].Reason != DropReasonNoPrice {
		t.Fatalf("dropped = %v, want %q", got.Dropped, DropReasonNoPrice)
	}
	if len(got.ByClass) != 0 {
		t.Errorf("classes = %v, want none", got.ByClass)
	}
}

func TestG3BuyCases_NonPositivePriceDropped(t *testing.T) {
	raw := mustRec(t, RecFile{
		Version: RecFormatVersion,
		Items:   []RecItem{{ID: "item-a", Class: "laptop", Category: "chat", Value: 2}},
	})
	got, err := BuyCases(raw, PriceSource{Entered: map[string]float64{"item-a": 0}}, 1)
	if err != nil {
		t.Fatalf("BuyCases: %v", err)
	}
	if len(got.Dropped) != 1 || got.Dropped[0].Reason != DropReasonBadPrice {
		t.Fatalf("dropped = %v, want %q", got.Dropped, DropReasonBadPrice)
	}
}

func TestG3BuyCases_NonPositiveValueDropped(t *testing.T) {
	raw := mustRec(t, RecFile{
		Version: RecFormatVersion,
		Items:   []RecItem{{ID: "item-a", Class: "laptop", Category: "chat", Value: 0}},
	})
	got, err := BuyCases(raw, PriceSource{Entered: map[string]float64{"item-a": 100}}, 1)
	if err != nil {
		t.Fatalf("BuyCases: %v", err)
	}
	if len(got.Dropped) != 1 || got.Dropped[0].Reason != DropReasonBadValue {
		t.Fatalf("dropped = %v, want %q", got.Dropped, DropReasonBadValue)
	}
}

func TestG3BuyCases_ItemWithoutIDDropped(t *testing.T) {
	raw := mustRec(t, RecFile{
		Version: RecFormatVersion,
		Items:   []RecItem{{Class: "laptop", Category: "chat", Value: 2}},
	})
	got, err := BuyCases(raw, PriceSource{}, 1)
	if err != nil {
		t.Fatalf("BuyCases: %v", err)
	}
	if len(got.Dropped) != 1 || got.Dropped[0].Reason != DropReasonNoID {
		t.Fatalf("dropped = %v, want %q", got.Dropped, DropReasonNoID)
	}
}

func TestG3BuyCases_SignedPriceFileUsed(t *testing.T) {
	keyA, keyB := newTestKey(t), newTestKey(t)
	raw := mustPrice(t, PriceFile{
		Version: RecFormatVersion,
		Prices:  []PriceEntry{{ID: "item-a", Price: 250}},
	})
	signed := signPrice(t, raw, []ed25519.PrivateKey{keyA, keyB})
	got, err := BuyCases(
		mustRec(t, RecFile{Version: RecFormatVersion, Items: []RecItem{{ID: "item-a", Class: "laptop", Category: "chat", Value: 5}}}),
		PriceSource{Signed: &signed, Keys: testKeys(keyA, keyB)},
		1,
	)
	if err != nil {
		t.Fatalf("BuyCases: %v", err)
	}
	row := rowByKey(t, got.ByClass)["laptop"]
	if !near(row.Cost, 250) {
		t.Errorf("cost = %v, want 250", row.Cost)
	}
	if !near(row.PerDollar, 5.0/250.0) {
		t.Errorf("per dollar = %v, want %v", row.PerDollar, 5.0/250.0)
	}
}

func TestG3BuyCases_EnteredPriceOverridesSignedFile(t *testing.T) {
	keyA, keyB := newTestKey(t), newTestKey(t)
	raw := mustPrice(t, PriceFile{
		Version: RecFormatVersion,
		Prices:  []PriceEntry{{ID: "item-a", Price: 250}},
	})
	signed := signPrice(t, raw, []ed25519.PrivateKey{keyA, keyB})
	got, err := BuyCases(
		mustRec(t, RecFile{Version: RecFormatVersion, Items: []RecItem{{ID: "item-a", Class: "laptop", Category: "chat", Value: 5}}}),
		PriceSource{
			Signed:  &signed,
			Keys:    testKeys(keyA, keyB),
			Entered: map[string]float64{"item-a": 500},
		},
		1,
	)
	if err != nil {
		t.Fatalf("BuyCases: %v", err)
	}
	row := rowByKey(t, got.ByClass)["laptop"]
	if !near(row.Cost, 500) {
		t.Errorf("cost = %v, want 500", row.Cost)
	}
}

func TestG3BuyCases_UnsignedPriceFileRefused(t *testing.T) {
	keyA, keyB := newTestKey(t), newTestKey(t)
	raw := mustPrice(t, PriceFile{
		Version: RecFormatVersion,
		Prices:  []PriceEntry{{ID: "item-a", Price: 250}},
	})
	_, err := BuyCases(
		mustRec(t, RecFile{Version: RecFormatVersion, Items: []RecItem{{ID: "item-a", Value: 5}}}),
		PriceSource{Signed: &SignedPriceFile{Raw: raw}, Keys: testKeys(keyA, keyB)},
		1,
	)
	if !errors.Is(err, ErrUnsignedPriceFile) {
		t.Errorf("err = %v, want %v", err, ErrUnsignedPriceFile)
	}
}

func TestG3BuyCases_BadPriceFileSignatureRefused(t *testing.T) {
	keyA, keyB := newTestKey(t), newTestKey(t)
	other := newTestKey(t)
	raw := mustPrice(t, PriceFile{
		Version: RecFormatVersion,
		Prices:  []PriceEntry{{ID: "item-a", Price: 250}},
	})
	signed := signPrice(t, raw, []ed25519.PrivateKey{other, other})
	_, err := BuyCases(
		mustRec(t, RecFile{Version: RecFormatVersion, Items: []RecItem{{ID: "item-a", Value: 5}}}),
		PriceSource{Signed: &signed, Keys: testKeys(keyA, keyB)},
		1,
	)
	if !errors.Is(err, ErrPriceFileBadSignature) {
		t.Errorf("err = %v, want %v", err, ErrPriceFileBadSignature)
	}
}

func TestG3BuyCases_PriceFileBelowThresholdRefused(t *testing.T) {
	keyA, keyB := newTestKey(t), newTestKey(t)
	raw := mustPrice(t, PriceFile{
		Version: RecFormatVersion,
		Prices:  []PriceEntry{{ID: "item-a", Price: 250}},
	})
	signed := signPrice(t, raw, []ed25519.PrivateKey{keyA})
	_, err := BuyCases(
		mustRec(t, RecFile{Version: RecFormatVersion, Items: []RecItem{{ID: "item-a", Value: 5}}}),
		PriceSource{Signed: &signed, Keys: testKeys(keyA, keyB)},
		1,
	)
	if !errors.Is(err, ErrPriceFileThreshold) {
		t.Errorf("err = %v, want %v", err, ErrPriceFileThreshold)
	}
}

func TestG3BuyCases_DuplicatePriceEntryRefused(t *testing.T) {
	keyA, keyB := newTestKey(t), newTestKey(t)
	raw := mustPrice(t, PriceFile{
		Version: RecFormatVersion,
		Prices: []PriceEntry{
			{ID: "item-a", Price: 250},
			{ID: "item-a", Price: 300},
		},
	})
	signed := signPrice(t, raw, []ed25519.PrivateKey{keyA, keyB})
	_, err := BuyCases(
		mustRec(t, RecFile{Version: RecFormatVersion, Items: []RecItem{{ID: "item-a", Value: 5}}}),
		PriceSource{Signed: &signed, Keys: testKeys(keyA, keyB)},
		1,
	)
	if !errors.Is(err, ErrBadPriceFile) {
		t.Errorf("err = %v, want %v", err, ErrBadPriceFile)
	}
}

func TestG3BuyCases_PriceFileBadVersionRefused(t *testing.T) {
	keyA, keyB := newTestKey(t), newTestKey(t)
	raw := mustPrice(t, PriceFile{Version: "99", Prices: []PriceEntry{{ID: "item-a", Price: 250}}})
	signed := signPrice(t, raw, []ed25519.PrivateKey{keyA, keyB})
	_, err := BuyCases(
		mustRec(t, RecFile{Version: RecFormatVersion, Items: []RecItem{{ID: "item-a", Value: 5}}}),
		PriceSource{Signed: &signed, Keys: testKeys(keyA, keyB)},
		1,
	)
	if !errors.Is(err, ErrBadVersion) {
		t.Errorf("err = %v, want %v", err, ErrBadVersion)
	}
}

func TestG3BuyCases_UnclassifiedBucket(t *testing.T) {
	raw := mustRec(t, RecFile{
		Version: RecFormatVersion,
		Items:   []RecItem{{ID: "item-a", Value: 2}},
	})
	got, err := BuyCases(raw, PriceSource{Entered: map[string]float64{"item-a": 100}}, 1)
	if err != nil {
		t.Fatalf("BuyCases: %v", err)
	}
	if len(got.ByClass) != 1 || got.ByClass[0].Key != Unclassified {
		t.Fatalf("classes = %v, want one %q row", got.ByClass, Unclassified)
	}
	if len(got.ByCategory) != 1 || got.ByCategory[0].Key != Unclassified {
		t.Fatalf("categories = %v, want one %q row", got.ByCategory, Unclassified)
	}
}

func mustRec(t *testing.T, f RecFile) []byte {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("marshal rec file: %v", err)
	}
	return raw
}

func mustPrice(t *testing.T, f PriceFile) []byte {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("marshal price file: %v", err)
	}
	return raw
}

func newTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return priv
}

func testKeys(privs ...ed25519.PrivateKey) map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	for i, priv := range privs {
		out[string(rune('a'+i))] = priv.Public().(ed25519.PublicKey)
	}
	return out
}

func signPrice(t *testing.T, raw []byte, privs []ed25519.PrivateKey) SignedPriceFile {
	t.Helper()
	preimage := priceSigningBytes(raw)
	out := SignedPriceFile{Raw: raw}
	for i, priv := range privs {
		out.Sigs = append(out.Sigs, PriceSignature{
			KeyID: string(rune('a' + i)),
			Sig:   ed25519.Sign(priv, preimage),
		})
	}
	return out
}

func rowByKey(t *testing.T, rows []CaseRow) map[string]CaseRow {
	t.Helper()
	out := map[string]CaseRow{}
	for _, r := range rows {
		out[r.Key] = r
	}
	return out
}

func near(got, want float64) bool {
	return math.Abs(got-want) <= 1e-9
}
