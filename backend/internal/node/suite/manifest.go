// Package suite describes the versioned standard benchmark suite that ships
// inside a signed update.
//
// The package parses and validates a SuiteManifest and checks suite content
// against the digest the manifest names. It does not check the signature of
// the update that carries the manifest; that stays with internal/node/update.
// Nothing in this package is mounted in the node yet: the next slice calls
// Parse and VerifyContent from the update path.
package suite

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// Version is the only manifest version this package accepts.
const Version = 1

// digestLen is the length of a lowercase hex SHA-256 digest.
const digestLen = 64

var ErrVersion = errors.New("suite: unsupported manifest version")
var ErrEmptyVersion = errors.New("suite: a version field is empty")
var ErrEmptyCategories = errors.New("suite: the category list is empty")
var ErrDuplicateCategory = errors.New("suite: duplicate category")
var ErrUnknownCategory = errors.New("suite: subtype listed under an unknown category")
var ErrDuplicateSubtype = errors.New("suite: duplicate subtype")
var ErrBadSHA256 = errors.New("suite: malformed sha-256")
var ErrContentMismatch = errors.New("suite: content digest does not match the manifest")

// SuiteManifest is a versioned standard benchmark suite delivered inside a
// signed update. Categories is ordered and the order is significant: it is the
// order benchmarks are offered in and it is part of the canonical encoding.
// Subtypes maps a category to its subtype list; the same subtype name may
// appear under two different categories, but not twice under one category.
// RetiredItems is rotation metadata and is recorded only: nothing here acts on
// it and it is not validated.
type SuiteManifest struct {
	V                   int                 `json:"v"`
	SuiteVersion        string              `json:"suite_version"`
	CategoryListVersion string              `json:"category_list_version"`
	Categories          []string            `json:"categories"`
	Subtypes            map[string][]string `json:"subtypes"`
	SHA256              string              `json:"sha256"`
	RetiredItems        []string            `json:"retired_items,omitempty"`
}

// Parse decodes a manifest and validates it. The returned manifest owns its
// slices and map: later changes to the decoded value or to the source bytes do
// not reach it.
func Parse(raw []byte) (SuiteManifest, error) {
	var m SuiteManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return SuiteManifest{}, fmt.Errorf("suite: manifest is not readable: %w", err)
	}
	m = m.clone()
	if err := Validate(m); err != nil {
		return SuiteManifest{}, err
	}
	return m, nil
}

// Validate refuses a manifest whose version is not Version, whose version
// strings are empty, whose category list is empty or holds a duplicate
// category, whose subtypes name an unknown category or repeat inside one
// category, or whose SHA-256 is not 64 lowercase hex characters.
func Validate(m SuiteManifest) error {
	if m.V != Version {
		return fmt.Errorf("%w: got %d, want %d", ErrVersion, m.V, Version)
	}
	if m.SuiteVersion == "" {
		return fmt.Errorf("%w: suite version", ErrEmptyVersion)
	}
	if m.CategoryListVersion == "" {
		return fmt.Errorf("%w: category list version", ErrEmptyVersion)
	}
	if len(m.Categories) == 0 {
		return ErrEmptyCategories
	}
	known := make(map[string]bool, len(m.Categories))
	for i, cat := range m.Categories {
		if known[cat] {
			return fmt.Errorf("%w: %q at position %d", ErrDuplicateCategory, cat, i)
		}
		known[cat] = true
	}
	unknown := make([]string, 0, len(m.Subtypes))
	for cat := range m.Subtypes {
		if !known[cat] {
			unknown = append(unknown, cat)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("%w: %q", ErrUnknownCategory, unknown[0])
	}
	for _, cat := range m.Categories {
		subs := m.Subtypes[cat]
		seen := make(map[string]bool, len(subs))
		for i, sub := range subs {
			if seen[sub] {
				return fmt.Errorf("%w: %q under %q at position %d", ErrDuplicateSubtype, sub, cat, i)
			}
			seen[sub] = true
		}
	}
	return validDigest(m.SHA256)
}

// VerifyContent checks that the suite content hashes to the digest the
// manifest names. It validates the manifest first, so a malformed digest is
// reported as ErrBadSHA256 rather than as a mismatch.
func VerifyContent(m SuiteManifest, content []byte) error {
	if err := Validate(m); err != nil {
		return err
	}
	got := ContentHash(content)
	if got != m.SHA256 {
		return fmt.Errorf("%w: content hashes to %s, manifest names %s", ErrContentMismatch, got, m.SHA256)
	}
	return nil
}

// ContentHash returns the lowercase hex SHA-256 of the suite content.
func ContentHash(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// Canonical returns the canonical encoding of a manifest. Map keys are sorted
// and slice order is kept, so the encoding is stable for the same manifest and
// changes when the category order changes.
func Canonical(m SuiteManifest) ([]byte, error) {
	return json.Marshal(m)
}

func (m SuiteManifest) clone() SuiteManifest {
	out := m
	if m.Categories != nil {
		out.Categories = append([]string(nil), m.Categories...)
	}
	if m.RetiredItems != nil {
		out.RetiredItems = append([]string(nil), m.RetiredItems...)
	}
	if m.Subtypes != nil {
		out.Subtypes = make(map[string][]string, len(m.Subtypes))
		for cat, subs := range m.Subtypes {
			out.Subtypes[cat] = append([]string(nil), subs...)
		}
	}
	return out
}

func validDigest(s string) error {
	if len(s) != digestLen {
		return fmt.Errorf("%w: want %d hex characters, got %d", ErrBadSHA256, digestLen, len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			continue
		}
		if c >= 'a' && c <= 'f' {
			continue
		}
		return fmt.Errorf("%w: position %d is not lowercase hex", ErrBadSHA256, i)
	}
	return nil
}
