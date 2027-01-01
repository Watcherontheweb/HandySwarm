// Package appstore: the signed app index and the blocklist (Gate 9, G9-07).
//
// The index is one document that the project countersigns with its 2-of-3
// Ed25519 release keys. A node accepts an index only after the countersignatures
// verify over the exact bytes it was handed, and only when the serial is newer
// than the last accepted serial. Nothing here opens a socket, reads the wall
// clock or waits for a timer: a refresh happens only when an explicit, signed
// admin action calls Refresh with a Fetcher the caller supplies.
package appstore

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/canon"
)

// IndexVersion is the format version of the signed app index.
const IndexVersion = 1

// Block reasons. A blocklist entry names at least one of them.
const (
	BlockReasonApp     = "app"
	BlockReasonKey     = "publisher"
	BlockReasonVersion = "version"
)

// IndexEntry is one app listed by the index.
type IndexEntry struct {
	AppID     string   `json:"app_id"`
	Name      string   `json:"name"`
	Publisher string   `json:"publisher"`
	Version   string   `json:"version"`
	Price     string   `json:"price"`
	Kinds     []string `json:"kinds,omitempty"`
}

// BlockEntry blocks an app, a developer key or a version of an app. Empty
// selector fields do not block anything; an entry with no selector at all is
// refused by ValidateIndex.
type BlockEntry struct {
	AppID     string `json:"app_id,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	Version   string `json:"version,omitempty"`
	Reason    string `json:"reason"`
}

// Index is the signed app index: a serial, the app list and the blocklist.
type Index struct {
	Version   int          `json:"version"`
	Serial    uint64       `json:"serial"`
	Apps      []IndexEntry `json:"apps"`
	Blocklist []BlockEntry `json:"blocklist,omitempty"`
}

// IndexSignature is one project countersignature over the index bytes.
type IndexSignature struct {
	KeyID string `json:"key_id"`
	Sig   []byte `json:"sig"`
}

// FetchedIndex is what a Fetcher hands back: the exact index bytes and the
// countersignatures that belong to them.
type FetchedIndex struct {
	Raw  []byte
	Sigs []IndexSignature
}

// Fetcher is the egress boundary. The caller supplies the implementation (the
// node's egress client under the outbound rule); this package never dials.
type Fetcher interface {
	Fetch(ctx context.Context, url string) (FetchedIndex, error)
}

// RefreshRequest is one explicit admin refresh. AdminSigned must be set by a
// signed admin action; no timer, agent or server may set it.
type RefreshRequest struct {
	URL         string
	Keys        map[string]ed25519.PublicKey
	Threshold   int
	AdminSigned bool
}

var (
	ErrBadIndex            = errors.New("appstore: the app index is malformed")
	ErrBadIndexVersion     = errors.New("appstore: the app index version is not supported")
	ErrBadIndexEntry       = errors.New("appstore: an index entry is incomplete")
	ErrDuplicateApp        = errors.New("appstore: the index lists the same app twice")
	ErrBadBlockEntry       = errors.New("appstore: a blocklist entry names nothing to block")
	ErrBadProjectSignature = errors.New("appstore: a project countersignature does not verify")
	ErrBadThreshold        = errors.New("appstore: the countersignature threshold is out of range")
	ErrStaleSerial         = errors.New("appstore: the app index is not newer than the one accepted")
	ErrUnsignedRefresh     = errors.New("appstore: an index refresh needs a signed admin action")
	ErrNoFetcher           = errors.New("appstore: no fetcher was supplied for the refresh")
	ErrBadURL              = errors.New("appstore: the refresh names no index url")
	ErrNoIndex             = errors.New("appstore: no signed app index has been accepted yet")
	ErrUnknownApp          = errors.New("appstore: the app is not in the accepted index")
	ErrBlocked             = errors.New("appstore: the app is on the blocklist")
)

// IndexSigningBytes returns the exact bytes a project key signs.
func IndexSigningBytes(idx Index) ([]byte, error) { return canon.Marshal(idx) }

// ParseIndex decodes raw and applies the structural rules.
func ParseIndex(raw []byte) (Index, error) {
	if len(raw) == 0 {
		return Index{}, ErrBadIndex
	}
	var idx Index
	if err := json.Unmarshal(raw, &idx); err != nil {
		return Index{}, ErrBadIndex
	}
	if err := ValidateIndex(idx); err != nil {
		return Index{}, err
	}
	return idx, nil
}

// ValidateIndex refuses an index of the wrong version, an incomplete app entry,
// a repeated app id and a blocklist entry that blocks nothing.
func ValidateIndex(idx Index) error {
	if idx.Version != IndexVersion {
		return ErrBadIndexVersion
	}
	seen := map[string]bool{}
	for _, a := range idx.Apps {
		if strings.TrimSpace(a.AppID) == "" || strings.TrimSpace(a.Publisher) == "" || strings.TrimSpace(a.Version) == "" {
			return ErrBadIndexEntry
		}
		if seen[a.AppID] {
			return ErrDuplicateApp
		}
		seen[a.AppID] = true
	}
	for _, b := range idx.Blocklist {
		if strings.TrimSpace(b.AppID) == "" && strings.TrimSpace(b.Publisher) == "" && strings.TrimSpace(b.Version) == "" {
			return ErrBadBlockEntry
		}
	}
	return nil
}

// VerifyIndex checks the project 2-of-3 Ed25519 countersignatures over the exact
// bytes raw and parses the index they cover. Every signature must come from a
// held project key and must verify; at least threshold distinct keys must sign.
func VerifyIndex(raw []byte, sigs []IndexSignature, projectKeys map[string]ed25519.PublicKey, threshold int) (Index, error) {
	if len(projectKeys) == 0 {
		return Index{}, ErrUnknownProjectKey
	}
	if threshold < MinProjectSignatures || threshold > len(projectKeys) {
		return Index{}, ErrBadThreshold
	}
	idx, err := ParseIndex(raw)
	if err != nil {
		return Index{}, err
	}
	signed := map[string]bool{}
	good := 0
	for _, s := range sigs {
		pub, ok := projectKeys[s.KeyID]
		if !ok {
			return Index{}, ErrUnknownProjectKey
		}
		if signed[s.KeyID] {
			continue
		}
		if !ed25519.Verify(pub, raw, s.Sig) {
			return Index{}, ErrBadProjectSignature
		}
		signed[s.KeyID] = true
		good++
	}
	if good < threshold {
		return Index{}, ErrTooFewProjectSignatures
	}
	return idx, nil
}

// CheckSerial refuses a serial that is not greater than the last accepted one,
// which covers both an older index and a replayed one.
func CheckSerial(last uint64, idx Index) error {
	if idx.Serial == 0 || idx.Serial <= last {
		return ErrStaleSerial
	}
	return nil
}

// IndexStore holds the last accepted index and its serial.
type IndexStore struct {
	mu   sync.Mutex
	last uint64
	idx  Index
	have bool
}

// NewIndexStore returns an empty store: nothing accepted, so every install and
// enable is refused until a signed index lands.
func NewIndexStore() *IndexStore { return &IndexStore{} }

// Serial returns the last accepted serial, or 0 when nothing was accepted.
func (s *IndexStore) Serial() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// Accepted returns the last accepted index.
func (s *IndexStore) Accepted() (Index, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.have {
		return Index{}, false
	}
	return s.idx.clone(), true
}

// Apps returns the app list of the accepted index.
func (s *IndexStore) Apps() []IndexEntry {
	idx, ok := s.Accepted()
	if !ok {
		return nil
	}
	return idx.Apps
}

// Blocklist returns a copy of the accepted blocklist.
func (s *IndexStore) Blocklist() []BlockEntry {
	idx, ok := s.Accepted()
	if !ok {
		return nil
	}
	return append([]BlockEntry(nil), idx.Blocklist...)
}

// Accept stores idx after the structural rules and the serial rule pass.
func (s *IndexStore) Accept(idx Index) error {
	if err := ValidateIndex(idx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := CheckSerial(s.last, idx); err != nil {
		return err
	}
	s.idx = idx.clone()
	s.last = idx.Serial
	s.have = true
	return nil
}

// VerifyAccept verifies the countersignatures and then accepts the index.
func (s *IndexStore) VerifyAccept(raw []byte, sigs []IndexSignature, projectKeys map[string]ed25519.PublicKey, threshold int) (Index, error) {
	idx, err := VerifyIndex(raw, sigs, projectKeys, threshold)
	if err != nil {
		return Index{}, err
	}
	if err := s.Accept(idx); err != nil {
		return Index{}, err
	}
	return idx, nil
}

// Refresh performs one explicit admin refresh. It refuses without a signed admin
// action, without a fetcher and without a url, and never fetches on its own.
func (s *IndexStore) Refresh(ctx context.Context, f Fetcher, req RefreshRequest) (Index, error) {
	if !req.AdminSigned {
		return Index{}, ErrUnsignedRefresh
	}
	if f == nil {
		return Index{}, ErrNoFetcher
	}
	if strings.TrimSpace(req.URL) == "" {
		return Index{}, ErrBadURL
	}
	got, err := f.Fetch(ctx, req.URL)
	if err != nil {
		return Index{}, err
	}
	return s.VerifyAccept(got.Raw, got.Sigs, req.Keys, req.Threshold)
}

// Blocked reports the first blocklist hit for an app, by app id, by revoked
// developer key or by version.
func (s *IndexStore) Blocked(appID, publisherKey, version string) (BlockEntry, bool) {
	idx, ok := s.Accepted()
	if !ok {
		return BlockEntry{}, false
	}
	return Blocked(idx, appID, publisherKey, version)
}

// Blocked is the pure form of IndexStore.Blocked.
func Blocked(idx Index, appID, publisherKey, version string) (BlockEntry, bool) {
	for _, b := range idx.Blocklist {
		if blockHit(b, appID, publisherKey, version) {
			return b, true
		}
	}
	return BlockEntry{}, false
}

// blockHit reports whether one entry blocks the app. An entry that names a
// version blocks only that version (of the named app or publisher, when it
// names one); otherwise it blocks the whole app id or every app signed by the
// revoked developer key.
func blockHit(b BlockEntry, appID, publisherKey, version string) bool {
	if b.Version != "" {
		return b.Version == version &&
			(b.AppID == "" || b.AppID == appID) &&
			(b.Publisher == "" || b.Publisher == publisherKey)
	}
	if b.AppID != "" && b.AppID == appID {
		return true
	}
	return b.Publisher != "" && b.Publisher == publisherKey
}

// Gate is the install and enable gate. Default deny: with no accepted index, or
// with an app the index does not list, or with a blocklist hit, nothing runs.
type Gate struct {
	store *IndexStore
}

// NewGate returns a gate over a store.
func NewGate(store *IndexStore) *Gate { return &Gate{store: store} }

// Install refuses an app that is not listed, is blocked, or when no index was
// ever accepted.
func (g *Gate) Install(appID, publisherKey, version string) error {
	return g.check(appID, publisherKey, version)
}

// Enable refuses the same apps Install refuses.
func (g *Gate) Enable(appID, publisherKey, version string) error {
	return g.check(appID, publisherKey, version)
}

func (g *Gate) check(appID, publisherKey, version string) error {
	if g == nil || g.store == nil {
		return ErrNoIndex
	}
	idx, ok := g.store.Accepted()
	if !ok {
		return ErrNoIndex
	}
	if !listsApp(idx, appID) {
		return ErrUnknownApp
	}
	if _, hit := Blocked(idx, appID, publisherKey, version); hit {
		return ErrBlocked
	}
	return nil
}

func listsApp(idx Index, appID string) bool {
	if strings.TrimSpace(appID) == "" {
		return false
	}
	for _, a := range idx.Apps {
		if a.AppID == appID {
			return true
		}
	}
	return false
}

func (idx Index) clone() Index {
	out := Index{Version: idx.Version, Serial: idx.Serial}
	if idx.Apps != nil {
		out.Apps = append([]IndexEntry(nil), idx.Apps...)
	}
	if idx.Blocklist != nil {
		out.Blocklist = append([]BlockEntry(nil), idx.Blocklist...)
	}
	return out
}
