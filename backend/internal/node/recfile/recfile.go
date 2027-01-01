// Package recfile reads, verifies and renders the daily recommendations file.
//
// A recommendations file is a suggestion list, never an approval: nothing in
// this package takes power away from a user, nothing is accepted on a timer and
// nothing here calls the clock. The file is signed with the recommendation key
// set only (proposal O9): a separate key, or a 2-of-3 set that never shares a
// key with the release keys. Signatures are domain separated so a release
// signature can never be replayed as a recommendation signature.
//
// The node wiring that fetches and displays the file lands in the next slice;
// this package is the file format and its checks.
package recfile

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// FormatVersion is the only recommendations file format this build reads.
const FormatVersion = "1"

// Domain separates recommendation signatures from every other signed payload.
const Domain = "skein-recommendations-v1"

// DefaultThreshold is the proposed default (O9): a 2-of-3 recommendation set.
const DefaultThreshold = 2

// MinThreshold is the smallest threshold this build accepts. A single key is
// never enough: a recommendation set is either a separate key held by two of
// the three signers, or a 2-of-3 set.
const MinThreshold = 2

// MaxBytes is the largest recommendations file this build reads.
const MaxBytes = 1 << 20

// Item kinds.
const (
	KindModel   = "model"
	KindSetting = "setting"
	KindBuy     = "buy"
)

var kinds = []string{KindModel, KindSetting, KindBuy}

// Kinds returns the known item kinds.
func Kinds() []string { return append([]string(nil), kinds...) }

// KnownKind reports whether k is a known item kind.
func KnownKind(k string) bool {
	for _, known := range kinds {
		if known == k {
			return true
		}
	}
	return false
}

// Refusals.
var (
	ErrEmptyFile         = errors.New("recfile: the file is empty")
	ErrTooLarge          = errors.New("recfile: the file is larger than this build reads")
	ErrBadJSON           = errors.New("recfile: the file is not valid JSON")
	ErrTrailingData      = errors.New("recfile: the file carries data after the document")
	ErrBadFormatVersion  = errors.New("recfile: the file format version is not supported")
	ErrEmptySuiteVersion = errors.New("recfile: the suite version is empty")
	ErrEmptyCategoryList = errors.New("recfile: the category list version is empty")
	ErrBadIssue          = errors.New("recfile: the issue number is not positive")
	ErrUnknownKind       = errors.New("recfile: the item kind is unknown")
	ErrEmptyCategory     = errors.New("recfile: the item category is empty")
	ErrEmptyTitle        = errors.New("recfile: the item title is empty")
	ErrMissingModel      = errors.New("recfile: a model item carries no model reference")
	ErrUnexpectedModel   = errors.New("recfile: only a model item carries a model reference")
	ErrEmptyModelName    = errors.New("recfile: the model name is empty")
	ErrBadSize           = errors.New("recfile: the model size is negative")
	ErrEmptyLicence      = errors.New("recfile: the model licence is empty")
	ErrBadSHA256         = errors.New("recfile: the model sha-256 is malformed")
	ErrBadSourceURL      = errors.New("recfile: the model source is not an https URL")
	ErrNoKeys            = errors.New("recfile: no recommendation key is held")
	ErrWeakThreshold     = errors.New("recfile: the threshold is below the minimum recommendation threshold")
	ErrBadThreshold      = errors.New("recfile: the threshold is above the number of keys held")
	ErrNoSignatures      = errors.New("recfile: the file carries no signature")
	ErrUnknownKey        = errors.New("recfile: the signature names a key that is not a recommendation key")
	ErrBadKeyLength      = errors.New("recfile: a recommendation key is not ed25519")
	ErrBadSignature      = errors.New("recfile: a signature does not verify")
	ErrTooFewSignatures  = errors.New("recfile: not enough recommendation signatures")
	ErrNotComparable     = errors.New("recfile: the files are not comparable")
)

// ModelRef points at a model a recommendation names.
type ModelRef struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Source  string `json:"source"`
	Licence string `json:"licence"`
	SHA256  string `json:"sha256"`
}

// Item is one recommendation.
type Item struct {
	Kind     string    `json:"kind"`
	Category string    `json:"category"`
	Subtype  string    `json:"subtype"`
	Title    string    `json:"title"`
	Body     string    `json:"body"`
	Model    *ModelRef `json:"model,omitempty"`
}

// File is the daily recommendations file.
type File struct {
	FormatVersion       string `json:"format_version"`
	SuiteVersion        string `json:"suite_version"`
	CategoryListVersion string `json:"category_list_version"`
	Issue               uint64 `json:"issue"`
	Items               []Item `json:"items"`
}

// Signature is one recommendation key's signature over the raw file bytes.
type Signature struct {
	KeyID string `json:"key_id"`
	Sig   []byte `json:"sig"`
}

// SigningBytes is the domain separated preimage signed for a recommendations
// file. The domain prefix means a signature made for another payload, even with
// a key that is also held here, does not verify.
func SigningBytes(raw []byte) []byte {
	out := make([]byte, 0, len(Domain)+1+len(raw))
	out = append(out, Domain...)
	out = append(out, 0x00)
	out = append(out, raw...)
	return out
}

// Parse reads a recommendations file. Known fields are checked strictly; fields
// this build does not know are ignored and never change the parsed file.
func Parse(raw []byte) (File, error) {
	if len(raw) == 0 {
		return File{}, ErrEmptyFile
	}
	if len(raw) > MaxBytes {
		return File{}, ErrTooLarge
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var f File
	if err := dec.Decode(&f); err != nil {
		return File{}, ErrBadJSON
	}
	if dec.More() {
		return File{}, ErrTrailingData
	}
	if err := Validate(f); err != nil {
		return File{}, err
	}
	return f, nil
}

// Validate checks a parsed file.
func Validate(f File) error {
	if f.FormatVersion != FormatVersion {
		return ErrBadFormatVersion
	}
	if strings.TrimSpace(f.SuiteVersion) == "" {
		return ErrEmptySuiteVersion
	}
	if strings.TrimSpace(f.CategoryListVersion) == "" {
		return ErrEmptyCategoryList
	}
	if f.Issue == 0 {
		return ErrBadIssue
	}
	for i, it := range f.Items {
		if err := validateItem(i, it); err != nil {
			return err
		}
	}
	return nil
}

func validateItem(i int, it Item) error {
	if !KnownKind(it.Kind) {
		return fmt.Errorf("%w at item %d", ErrUnknownKind, i)
	}
	if strings.TrimSpace(it.Category) == "" {
		return fmt.Errorf("%w at item %d", ErrEmptyCategory, i)
	}
	if strings.TrimSpace(it.Title) == "" {
		return fmt.Errorf("%w at item %d", ErrEmptyTitle, i)
	}
	switch it.Kind {
	case KindModel:
		if it.Model == nil {
			return fmt.Errorf("%w at item %d", ErrMissingModel, i)
		}
		if err := validateModel(*it.Model); err != nil {
			return fmt.Errorf("%w at item %d", err, i)
		}
	default:
		if it.Model != nil {
			return fmt.Errorf("%w at item %d", ErrUnexpectedModel, i)
		}
	}
	return nil
}

func validateModel(m ModelRef) error {
	if strings.TrimSpace(m.Name) == "" {
		return ErrEmptyModelName
	}
	if m.Size < 0 {
		return ErrBadSize
	}
	if strings.TrimSpace(m.Licence) == "" {
		return ErrEmptyLicence
	}
	if !validSHA256(m.SHA256) {
		return ErrBadSHA256
	}
	return validSource(m.Source)
}

func validSource(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ErrBadSourceURL
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return ErrBadSourceURL
	}
	return nil
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return false
	}
	return hex.EncodeToString(b) == s
}

// Verify parses raw and checks that at least threshold distinct recommendation
// keys signed exactly these bytes. It returns the parsed file only when the
// signature check passes; default deny.
func Verify(raw []byte, sigs []Signature, recKeys map[string]ed25519.PublicKey, threshold int) (File, error) {
	f, err := Parse(raw)
	if err != nil {
		return File{}, err
	}
	if err := VerifySignatures(raw, sigs, recKeys, threshold); err != nil {
		return File{}, err
	}
	return f, nil
}

// VerifySignatures checks the signature set over raw bytes.
func VerifySignatures(raw []byte, sigs []Signature, recKeys map[string]ed25519.PublicKey, threshold int) error {
	if len(recKeys) == 0 {
		return ErrNoKeys
	}
	if threshold < MinThreshold {
		return ErrWeakThreshold
	}
	if threshold > len(recKeys) {
		return ErrBadThreshold
	}
	if len(sigs) == 0 {
		return ErrNoSignatures
	}
	pre := SigningBytes(raw)
	counted := map[string]bool{}
	verified := 0
	for _, s := range sigs {
		if s.KeyID == "" || len(s.Sig) == 0 {
			return ErrBadSignature
		}
		pub, ok := recKeys[s.KeyID]
		if !ok {
			return ErrUnknownKey
		}
		if len(pub) != ed25519.PublicKeySize {
			return ErrBadKeyLength
		}
		if counted[s.KeyID] {
			continue
		}
		if !ed25519.Verify(pub, pre, s.Sig) {
			return ErrBadSignature
		}
		counted[s.KeyID] = true
		verified++
	}
	if verified < threshold {
		return ErrTooFewSignatures
	}
	return nil
}

// Comparable reports whether two files were produced against the same suite and
// the same category list, which is the only case where comparing them means
// anything.
func Comparable(a, b File) bool {
	if a.SuiteVersion == "" || b.SuiteVersion == "" {
		return false
	}
	if a.CategoryListVersion == "" || b.CategoryListVersion == "" {
		return false
	}
	return a.SuiteVersion == b.SuiteVersion && a.CategoryListVersion == b.CategoryListVersion
}

// Render writes a file as deterministic plain text. Items are sorted by a fixed
// key, so the same set of items always renders to the same bytes whatever order
// they arrived in.
func Render(f File) string {
	items := append([]Item(nil), f.Items...)
	sort.SliceStable(items, func(i, j int) bool { return itemLess(items[i], items[j]) })
	var b strings.Builder
	b.WriteString("skein recommendations\n")
	b.WriteString("format: " + oneLine(f.FormatVersion) + "\n")
	b.WriteString("suite: " + oneLine(f.SuiteVersion) + "\n")
	b.WriteString("category list: " + oneLine(f.CategoryListVersion) + "\n")
	b.WriteString("issue: " + fmt.Sprintf("%d", f.Issue) + "\n")
	b.WriteString("items: " + fmt.Sprintf("%d", len(items)) + "\n")
	for i, it := range items {
		b.WriteString("\n-- item ")
		b.WriteString(fmt.Sprintf("%d", i+1))
		b.WriteString("\n")
		b.WriteString("kind: " + oneLine(it.Kind) + "\n")
		b.WriteString("category: " + oneLine(it.Category) + "\n")
		b.WriteString("subtype: " + oneLine(it.Subtype) + "\n")
		b.WriteString("title: " + oneLine(it.Title) + "\n")
		b.WriteString("body: " + oneLine(it.Body) + "\n")
		if it.Model != nil {
			b.WriteString("model name: " + oneLine(it.Model.Name) + "\n")
			b.WriteString("model size: " + fmt.Sprintf("%d", it.Model.Size) + "\n")
			b.WriteString("model source: " + oneLine(it.Model.Source) + "\n")
			b.WriteString("model licence: " + oneLine(it.Model.Licence) + "\n")
			b.WriteString("model sha256: " + oneLine(it.Model.SHA256) + "\n")
		}
	}
	return b.String()
}

func itemLess(a, b Item) bool {
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.Category != b.Category {
		return a.Category < b.Category
	}
	if a.Subtype != b.Subtype {
		return a.Subtype < b.Subtype
	}
	if a.Title != b.Title {
		return a.Title < b.Title
	}
	if a.Body != b.Body {
		return a.Body < b.Body
	}
	return modelLess(a.Model, b.Model)
}

func modelLess(a, b *ModelRef) bool {
	if a == nil {
		return false
	}
	if b == nil {
		return true
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	if a.Size != b.Size {
		return a.Size < b.Size
	}
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	if a.Licence != b.Licence {
		return a.Licence < b.Licence
	}
	return a.SHA256 < b.SHA256
}

func oneLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\x%02x`, r)
				continue
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}
