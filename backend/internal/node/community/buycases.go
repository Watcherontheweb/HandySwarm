package community

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// RecFormatVersion is the version string a recommendation or price file must
// carry. It matches the recommendation file format the node already reads.
const RecFormatVersion = "1"

// RecMaxBytes caps the size of a recommendation or price file.
const RecMaxBytes = 1 << 20

// DefaultPriceThreshold is the number of distinct recommendation keys a signed
// price file needs before its prices are used (proposed default O27).
const DefaultPriceThreshold = 2

// Unclassified is the bucket key used for an item that names no hardware class
// or no category.
const Unclassified = "unclassified"

// Refusal reasons. Every refusal rule in this file has its own error or drop
// reason, and every one of them has a negative test.
var (
	// ErrEmptyRecFile is returned for a recommendation file with no bytes.
	ErrEmptyRecFile = errors.New("community: the recommendation file is empty")
	// ErrBadRecFile is returned when a recommendation file is not well formed.
	ErrBadRecFile = errors.New("community: the recommendation file is not well formed")
	// ErrBadVersion is returned when a file names an unsupported format version.
	ErrBadVersion = errors.New("community: the file names an unsupported format version")
	// ErrNoItems is returned when a recommendation file carries no items.
	ErrNoItems = errors.New("community: the recommendation file carries no items")
	// ErrUnsignedPriceFile is returned when a price file carries no signature.
	ErrUnsignedPriceFile = errors.New("community: the price file is unsigned")
	// ErrPriceFileBadSignature is returned when no price file signature verifies.
	ErrPriceFileBadSignature = errors.New("community: no price file signature verifies")
	// ErrPriceFileThreshold is returned when too few distinct keys signed a price file.
	ErrPriceFileThreshold = errors.New("community: the price file is not signed often enough")
	// ErrRateNotPositive is returned when the value rate is not positive.
	ErrRateNotPositive = errors.New("community: the value rate must be positive")
	// ErrBadPriceFile is returned when a price file is not well formed.
	ErrBadPriceFile = errors.New("community: the price file is not well formed")
)

// Drop reasons. An item that is not considered is reported with one of these.
const (
	DropReasonURL       = "carries a link: affiliate and sponsored links are not allowed"
	DropReasonNoPrice   = "no price is known for this item"
	DropReasonBadPrice  = "the price of this item is not positive"
	DropReasonBadValue  = "the value of this item is not positive"
	DropReasonNoID      = "the item names no id"
	DropReasonDupPrice  = "the price file names this item more than once"
	DropReasonBadPriceF = "the price file names an item that is not in the recommendation file"
)

// RecItem is one recommendation as BuyCases reads it.
type RecItem struct {
	// ID names the item. It is the key prices are looked up by.
	ID string `json:"id"`
	// Class is the hardware class the item belongs to.
	Class string `json:"class"`
	// Category is the category the item belongs to.
	Category string `json:"category"`
	// Value is the item's value before the rate is applied.
	Value float64 `json:"value"`
	// Link is any URL the item carries. An item carrying a link is dropped.
	Link string `json:"link"`
}

// RecFile is a recommendation file as BuyCases reads it.
type RecFile struct {
	Version string    `json:"version"`
	Items   []RecItem `json:"items"`
}

// PriceEntry is one price in a price file.
type PriceEntry struct {
	ID    string  `json:"id"`
	Price float64 `json:"price"`
}

// PriceFile is a price file. Prices are user-entered or come from a price file
// that is signed and verified like a recommendation file. Nothing is scraped.
type PriceFile struct {
	Version string       `json:"version"`
	Prices  []PriceEntry `json:"prices"`
}

// PriceSignature is one Ed25519 signature over a price file.
type PriceSignature struct {
	KeyID string `json:"key_id"`
	Sig   []byte `json:"sig"`
}

// SignedPriceFile is a price file carried as raw bytes with its signatures.
type SignedPriceFile struct {
	Raw  []byte
	Sigs []PriceSignature
}

// PriceSource holds the prices BuyCases uses. Entered prices are typed in by
// the user. A signed price file is verified before any of its prices are used;
// an unsigned price file is refused.
type PriceSource struct {
	// Entered maps an item id to a user-entered dollar price.
	Entered map[string]float64
	// Signed is an optional signed price file.
	Signed *SignedPriceFile
	// Keys holds the Ed25519 recommendation keys a price file may be signed
	// with, by key id.
	Keys map[string]ed25519.PublicKey
	// Threshold is the number of distinct keys required. Zero means
	// DefaultPriceThreshold.
	Threshold int
}

// CaseAgg accumulates value and cost for one hardware class or category.
type CaseAgg struct {
	Count         int
	Value         float64
	Cost          float64
	BestPerDollar float64
}

// CaseRow is the value-per-dollar aggregate for one hardware class or category.
type CaseRow struct {
	Key           string
	Count         int
	Value         float64
	Cost          float64
	PerDollar     float64
	BestPerDollar float64
}

// Dropped records an item that was not considered and the reason.
type Dropped struct {
	ID     string
	Reason string
}

// Cases is the buy-case advice: value-per-dollar aggregates by hardware class
// and by category, plus the items dropped and why. Advice only: nothing is
// bought, ordered, approved or sent anywhere.
type Cases struct {
	ByClass    []CaseRow
	ByCategory []CaseRow
	Dropped    []Dropped
}

// ParseRec parses recommendation file bytes. It does not verify signatures;
// the caller verifies the file the same way it verifies a price file.
func ParseRec(raw []byte) (RecFile, error) {
	if len(raw) == 0 {
		return RecFile{}, ErrEmptyRecFile
	}
	if len(raw) > RecMaxBytes {
		return RecFile{}, fmt.Errorf("%w: the file is too large", ErrBadRecFile)
	}
	var f RecFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&f); err != nil {
		return RecFile{}, fmt.Errorf("%w: %v", ErrBadRecFile, err)
	}
	if f.Version != RecFormatVersion {
		return RecFile{}, fmt.Errorf("%w: %q", ErrBadVersion, f.Version)
	}
	return f, nil
}

// BuyCases turns a recommendation file into value-per-dollar advice.
//
// Prices are user-entered or come from an optional signed price file that is
// verified like a recommendation file (Ed25519, default threshold O27). Items
// carrying a URL are dropped with a reason: no affiliate or sponsored links
// (O26). This is advice only; nothing is bought, approved or sent anywhere.
func BuyCases(raw []byte, prices PriceSource, rate float64) (Cases, error) {
	if rate <= 0 {
		return Cases{}, ErrRateNotPositive
	}
	file, err := ParseRec(raw)
	if err != nil {
		return Cases{}, err
	}
	if len(file.Items) == 0 {
		return Cases{}, ErrNoItems
	}
	resolved, err := prices.resolve()
	if err != nil {
		return Cases{}, err
	}

	var out Cases
	byClass := map[string]*CaseAgg{}
	byCategory := map[string]*CaseAgg{}

	for _, item := range file.Items {
		if item.ID == "" {
			out.Dropped = append(out.Dropped, Dropped{Reason: DropReasonNoID})
			continue
		}
		if item.Link != "" {
			out.Dropped = append(out.Dropped, Dropped{ID: item.ID, Reason: DropReasonURL})
			continue
		}
		if item.Value <= 0 {
			out.Dropped = append(out.Dropped, Dropped{ID: item.ID, Reason: DropReasonBadValue})
			continue
		}
		price, ok := resolved[item.ID]
		if !ok {
			out.Dropped = append(out.Dropped, Dropped{ID: item.ID, Reason: DropReasonNoPrice})
			continue
		}
		if price <= 0 {
			out.Dropped = append(out.Dropped, Dropped{ID: item.ID, Reason: DropReasonBadPrice})
			continue
		}
		value := item.Value * rate
		addAgg(byClass, item.Class, value, price)
		addAgg(byCategory, item.Category, value, price)
	}

	out.ByClass = rowsFrom(byClass)
	out.ByCategory = rowsFrom(byCategory)
	return out, nil
}

func addAgg(m map[string]*CaseAgg, key string, value, price float64) {
	if key == "" {
		key = Unclassified
	}
	agg, ok := m[key]
	if !ok {
		agg = &CaseAgg{}
		m[key] = agg
	}
	agg.Count++
	agg.Value += value
	agg.Cost += price
	if per := value / price; per > agg.BestPerDollar {
		agg.BestPerDollar = per
	}
}

func rowsFrom(m map[string]*CaseAgg) []CaseRow {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]CaseRow, 0, len(keys))
	for _, k := range keys {
		agg := m[k]
		perDollar := 0.0
		if agg.Cost > 0 {
			perDollar = agg.Value / agg.Cost
		}
		rows = append(rows, CaseRow{
			Key:           k,
			Count:         agg.Count,
			Value:         agg.Value,
			Cost:          agg.Cost,
			PerDollar:     perDollar,
			BestPerDollar: agg.BestPerDollar,
		})
	}
	return rows
}

// resolve returns the prices BuyCases uses. A signed price file is verified
// first; user-entered prices then override it.
func (p PriceSource) resolve() (map[string]float64, error) {
	out := map[string]float64{}
	if p.Signed != nil {
		file, err := verifyPriceFile(*p.Signed, p.Keys, thresholdOr(p.Threshold))
		if err != nil {
			return nil, err
		}
		for _, entry := range file.Prices {
			if entry.ID == "" {
				continue
			}
			if _, dup := out[entry.ID]; dup {
				return nil, fmt.Errorf("%w: %q", ErrBadPriceFile, entry.ID)
			}
			out[entry.ID] = entry.Price
		}
	}
	for id, price := range p.Entered {
		out[id] = price
	}
	return out, nil
}

func thresholdOr(n int) int {
	if n <= 0 {
		return DefaultPriceThreshold
	}
	return n
}

// verifyPriceFile checks the signatures over the raw price file bytes and
// parses it. Unsigned files are refused; so are files signed by too few
// distinct keys or by no key at all.
func verifyPriceFile(signed SignedPriceFile, keys map[string]ed25519.PublicKey, threshold int) (PriceFile, error) {
	if len(signed.Raw) == 0 {
		return PriceFile{}, ErrEmptyRecFile
	}
	if len(signed.Sigs) == 0 {
		return PriceFile{}, ErrUnsignedPriceFile
	}
	preimage := priceSigningBytes(signed.Raw)
	seen := map[string]bool{}
	valid := 0
	for _, sig := range signed.Sigs {
		pub, ok := keys[sig.KeyID]
		if !ok || len(pub) != ed25519.PublicKeySize {
			continue
		}
		if len(sig.Sig) != ed25519.SignatureSize {
			continue
		}
		if !ed25519.Verify(pub, preimage, sig.Sig) {
			continue
		}
		if seen[sig.KeyID] {
			continue
		}
		seen[sig.KeyID] = true
		valid++
	}
	if valid == 0 {
		return PriceFile{}, ErrPriceFileBadSignature
	}
	if valid < threshold {
		return PriceFile{}, fmt.Errorf("%w: %d of %d", ErrPriceFileThreshold, valid, threshold)
	}
	if len(signed.Raw) > RecMaxBytes {
		return PriceFile{}, fmt.Errorf("%w: the file is too large", ErrBadPriceFile)
	}
	var file PriceFile
	dec := json.NewDecoder(bytes.NewReader(signed.Raw))
	if err := dec.Decode(&file); err != nil {
		return PriceFile{}, fmt.Errorf("%w: %v", ErrBadPriceFile, err)
	}
	if file.Version != RecFormatVersion {
		return PriceFile{}, fmt.Errorf("%w: %q", ErrBadVersion, file.Version)
	}
	return file, nil
}

// priceSigningBytes is the domain-separated preimage a price file is signed
// over. It keeps price files in their own domain so a recommendation file
// signature can never be replayed as a price file signature.
func priceSigningBytes(raw []byte) []byte {
	const domain = "skein-community-prices-v1"
	out := make([]byte, 0, len(domain)+1+len(raw))
	out = append(out, domain...)
	out = append(out, 0x00)
	out = append(out, raw...)
	return out
}
