package appstore

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestG3AppStore_FreeStaysFree(t *testing.T) {
	prev := PriceRecord{AppID: "app-1", Kind: PriceFree, FirstSeenKind: PriceFree}
	next := PriceRecord{AppID: "app-1", Kind: PricePaid, FirstSeenKind: PriceFree}
	err := CheckPriceChange(prev, next)
	if !errors.Is(err, ErrFreeStaysFree) {
		t.Fatalf("free to paid: got %v, want ErrFreeStaysFree", err)
	}
}

func TestG3AppStore_FreeStaysFreeSameKind(t *testing.T) {
	prev := PriceRecord{AppID: "app-1", Kind: PriceFree, FirstSeenKind: PriceFree}
	next := PriceRecord{AppID: "app-1", Kind: PriceFree, FirstSeenKind: PriceFree}
	if err := CheckPriceChange(prev, next); err != nil {
		t.Fatalf("free to free: got %v, want nil", err)
	}
}

func TestG3AppStore_PaidToFreeOK(t *testing.T) {
	prev := PriceRecord{AppID: "app-1", Kind: PricePaid, FirstSeenKind: PricePaid}
	next := PriceRecord{AppID: "app-1", Kind: PriceFree, FirstSeenKind: PricePaid}
	if err := CheckPriceChange(prev, next); err != nil {
		t.Fatalf("paid to free: got %v, want nil", err)
	}
}

func TestG3AppStore_PaidToPaidOK(t *testing.T) {
	prev := PriceRecord{AppID: "app-1", Kind: PricePaid, FirstSeenKind: PricePaid}
	next := PriceRecord{AppID: "app-1", Kind: PricePaid, FirstSeenKind: PricePaid}
	if err := CheckPriceChange(prev, next); err != nil {
		t.Fatalf("paid to paid: got %v, want nil", err)
	}
}

func TestG3AppStore_UnknownKindPrevRefused(t *testing.T) {
	prev := PriceRecord{AppID: "app-1", Kind: "subscription", FirstSeenKind: PriceFree}
	next := PriceRecord{AppID: "app-1", Kind: PriceFree, FirstSeenKind: PriceFree}
	err := CheckPriceChange(prev, next)
	if !errors.Is(err, ErrUnknownPriceKind) {
		t.Fatalf("unknown prev kind: got %v, want ErrUnknownPriceKind", err)
	}
}

func TestG3AppStore_UnknownKindNextRefused(t *testing.T) {
	prev := PriceRecord{AppID: "app-1", Kind: PriceFree, FirstSeenKind: PriceFree}
	next := PriceRecord{AppID: "app-1", Kind: "one_time", FirstSeenKind: PriceFree}
	err := CheckPriceChange(prev, next)
	if !errors.Is(err, ErrUnknownPriceKind) {
		t.Fatalf("unknown next kind: got %v, want ErrUnknownPriceKind", err)
	}
}

func TestG3AppStore_NoPaymentFields(t *testing.T) {
	typ := reflect.TypeOf(PriceRecord{})
	want := map[string]bool{"AppID": true, "Kind": true, "FirstSeenKind": true}
	if typ.NumField() != len(want) {
		t.Fatalf("PriceRecord has %d fields, want %d", typ.NumField(), len(want))
	}
	bad := []string{"pay", "card", "checkout", "url", "revenue", "amount", "currency", "token", "secret", "price"}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if !want[f.Name] {
			t.Fatalf("PriceRecord has unexpected field %s", f.Name)
		}
		lower := strings.ToLower(f.Name)
		for _, b := range bad {
			if strings.Contains(lower, b) {
				t.Fatalf("PriceRecord field %s looks like payment data", f.Name)
			}
		}
	}
}
