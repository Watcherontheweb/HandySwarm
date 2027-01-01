// catalog_g8.go — Gate 8 model catalog fold kinds.
//
// Three admin-signed kinds live here and nowhere else:
//
//	catalog.model_add
//	catalog.model_settings_set
//	catalog.model_retire
//
// Nothing in this file fetches, downloads or applies a model. The source URL is
// recorded as text only. Nothing here is decided by a timestamp: no field of a
// catalog record is a clock reading and no rule below reads one.
//
// Reachability: the three kinds are mounted by the init() at the bottom of this
// file, which calls registerKind (fold.go) for each kind. The fold dispatches
// catalog.* entries through catalogAddRule / catalogSettingsSetRule /
// catalogRetireRule below. The catalog table itself is process-local for this
// slice; the slice that wires the catalog projection into State.Hash and the
// node's model picker is the next one and will read it through CatalogTable(st).
package fold

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"skeinworks/shim/internal/node/entry"
)

// Kinds registered by this file.
const (
	KindCatalogModelAdd         = "catalog.model_add"
	KindCatalogModelSettingsSet = "catalog.model_settings_set"
	KindCatalogModelRetire      = "catalog.model_retire"
)

// Events emitted by the kinds above.
const (
	EventCatalogModelAdded       = "catalog.model_added"
	EventCatalogModelSettingsSet = "catalog.model_settings_set"
	EventCatalogModelRetired     = "catalog.model_retired"
)

// Catalog entry status.
const (
	CatalogStatusApproved    = "approved"
	CatalogStatusRetired     = "retired"
	CatalogStatusQuarantined = "quarantined"
)

// Cheat-audit status.
const (
	CatalogAuditClear            = "clear"
	CatalogAuditFlagged          = "flagged"
	CatalogAuditClearedByAdmin   = "cleared_by_admin"
	CatalogAuditConfirmedByAdmin = "confirmed_by_admin"
)

// Settings-change sources. Anything else is refused.
const (
	CatalogSourceUser         = "user"
	CatalogSourceOptimization = "optimization_pick"
	CatalogSourceMaximumAuto  = "maximum_optimization_auto_apply"
)

// Ranks that may sign a catalog kind, and the rank that is refused outright.
const (
	CatalogRankOwner   = "owner"
	CatalogRankCoowner = "coowner"
	CatalogRankMinor   = "minor"
)

// Refusals. Every rule in this file has its own sentinel so a caller (and a
// test) can tell them apart without matching on prose.
var (
	ErrCatalogBadEntry      = errors.New("fold: catalog entry is malformed")
	ErrCatalogBadHash       = errors.New("fold: weight file sha-256 must be 64 lowercase hex characters")
	ErrCatalogEmptyModelID  = errors.New("fold: catalog model id is empty")
	ErrCatalogEmptyFamily   = errors.New("fold: catalog family is empty")
	ErrCatalogBadStatus     = errors.New("fold: catalog status is not one of approved, retired, quarantined")
	ErrCatalogBadAudit      = errors.New("fold: catalog cheat-audit status is not recognised")
	ErrCatalogBadSize       = errors.New("fold: catalog memory and context figures must be positive")
	ErrCatalogBadList       = errors.New("fold: catalog category or subtype list is malformed")
	ErrCatalogBadSourceURL  = errors.New("fold: catalog source url must be an absolute http or https url, recorded as text only")
	ErrCatalogDuplicate     = fmt.Errorf("%w: the model is already in the catalog", ErrConflict)
	ErrCatalogUnknownModel  = fmt.Errorf("%w: no such model in the catalog", ErrConflict)
	ErrCatalogRetired       = fmt.Errorf("%w: the model is retired and takes no further changes", ErrConflict)
	ErrCatalogBadSource     = errors.New("fold: unknown settings source")
	ErrCatalogBadField      = errors.New("fold: catalog body has an unknown or malformed field")
	ErrCatalogUnknownSigner = fmt.Errorf("%w: catalog signer is not a known principal", ErrNotAuthorized)
	ErrCatalogMinor         = fmt.Errorf("%w: a minor may not change the model catalog", ErrNotAuthorized)
	ErrCatalogNotAdmin      = fmt.Errorf("%w: catalog kinds need an owner or co-owner signature", ErrNotAuthorized)
)

var (
	catalogStatuses  = map[string]bool{CatalogStatusApproved: true, CatalogStatusRetired: true, CatalogStatusQuarantined: true}
	catalogAudits    = map[string]bool{CatalogAuditClear: true, CatalogAuditFlagged: true, CatalogAuditClearedByAdmin: true, CatalogAuditConfirmedByAdmin: true}
	catalogSources   = map[string]bool{CatalogSourceUser: true, CatalogSourceOptimization: true, CatalogSourceMaximumAuto: true}
	catalogAdminRank = map[string]bool{CatalogRankOwner: true, CatalogRankCoowner: true}
)

// CatalogSettings is the known-good settings block for one model. It is a map
// so that encoding/json gives a stable, key-sorted canonical form for digests.
type CatalogSettings map[string]string

func (s CatalogSettings) clone() CatalogSettings {
	if s == nil {
		return nil
	}
	out := make(CatalogSettings, len(s))
	for k, v := range s {
		out[k] = v
	}
	return out
}

// CatalogEntry is one row of the model catalog.
type CatalogEntry struct {
	ModelID       string          `json:"model_id"`
	WeightSHA256  string          `json:"weight_sha256"`
	Family        string          `json:"family"`
	Quantization  string          `json:"quantization"`
	MinVRAMBytes  uint64          `json:"min_vram_bytes"`
	MinRAMBytes   uint64          `json:"min_ram_bytes"`
	ContextWindow uint64          `json:"context_window"`
	Licence       string          `json:"licence"`
	Categories    []string        `json:"categories"`
	Subtypes      []string        `json:"subtypes"`
	CheatAudit    string          `json:"cheat_audit"`
	Settings      CatalogSettings `json:"settings"`
	SourceURL     string          `json:"source_url"`
	Status        string          `json:"status"`
}

// CatalogModelAddBody is the body of catalog.model_add.
type CatalogModelAddBody struct {
	Model CatalogEntry `json:"model"`
}

// CatalogModelSettingsSetBody is the body of catalog.model_settings_set. The
// source is required and the previous value is recorded by the fold, never by
// the signer.
type CatalogModelSettingsSetBody struct {
	ModelID  string          `json:"model_id"`
	Settings CatalogSettings `json:"settings"`
	Source   string          `json:"source"`
}

// CatalogModelRetireBody is the body of catalog.model_retire.
type CatalogModelRetireBody struct {
	ModelID string `json:"model_id"`
}

// CatalogActor is the signer of a catalog entry, resolved through the existing
// rank rules. Known is false when the principal is not in the household at all.
type CatalogActor struct {
	Principal string
	Rank      string
	Known     bool
}

// AdminError applies the signer rule: owner or co-owner only, never a minor,
// never an unknown principal.
func (a CatalogActor) AdminError() error {
	if !a.Known || strings.TrimSpace(a.Principal) == "" {
		return ErrCatalogUnknownSigner
	}
	if a.Rank == CatalogRankMinor {
		return ErrCatalogMinor
	}
	if catalogAdminRank[a.Rank] {
		return nil
	}
	return ErrCatalogNotAdmin
}

// CatalogRecord is the stored row plus the single revert point.
type CatalogRecord struct {
	Entry          CatalogEntry    `json:"entry"`
	AddedBy        string          `json:"added_by"`
	Previous       CatalogSettings `json:"previous,omitempty"`
	HasPrevious    bool            `json:"has_previous"`
	PreviousSource string          `json:"previous_source,omitempty"`
}

// Catalog is the model catalog table. It is safe for concurrent use.
type Catalog struct {
	mu    sync.RWMutex
	order []string
	byID  map[string]CatalogRecord
}

// NewCatalog returns an empty catalog.
func NewCatalog() *Catalog {
	return &Catalog{byID: map[string]CatalogRecord{}}
}

// CatalogTable returns a copy of the catalog folded into st. Changing the copy
// never changes st; the fold kinds store a changed copy with storeCatalog.
func CatalogTable(st *State) *Catalog {
	c := NewCatalog()
	if st == nil {
		return c
	}
	ids := make([]string, 0, len(st.CatalogModels))
	for id := range st.CatalogModels {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rec := st.CatalogModels[id]
		rec.Entry = rec.Entry.clone()
		rec.Previous = rec.Previous.clone()
		c.byID[id] = rec
		c.order = append(c.order, id)
	}
	return c
}

// storeCatalog replaces st's catalog with a fresh map built from c, so a state
// copy that shares the old map is never changed (copy on write).
func (st *State) storeCatalog(c *Catalog) {
	m := make(map[string]CatalogRecord, len(c.byID))
	for k, v := range c.byID {
		m[k] = v
	}
	st.CatalogModels = m
}

// Add records a new model. A duplicate model id is refused.
func (c *Catalog) Add(actor CatalogActor, e CatalogEntry) error {
	if err := actor.AdminError(); err != nil {
		return err
	}
	if err := e.validate(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.byID[e.ModelID]; ok {
		return fmt.Errorf("%w: %s", ErrCatalogDuplicate, e.ModelID)
	}
	c.byID[e.ModelID] = CatalogRecord{Entry: e.clone(), AddedBy: actor.Principal}
	c.order = append(c.order, e.ModelID)
	return nil
}

// SetSettings replaces the known-good settings of a live model, recording the
// source and the previous value so that exactly one Revert can restore it.
func (c *Catalog) SetSettings(actor CatalogActor, modelID string, s CatalogSettings, source string) error {
	if err := actor.AdminError(); err != nil {
		return err
	}
	if !catalogSources[source] {
		return fmt.Errorf("%w: %q", ErrCatalogBadSource, source)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.byID[modelID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrCatalogUnknownModel, modelID)
	}
	if rec.Entry.Status == CatalogStatusRetired {
		return fmt.Errorf("%w: %s", ErrCatalogRetired, modelID)
	}
	rec.Previous = rec.Entry.Settings.clone()
	rec.HasPrevious = true
	rec.PreviousSource = source
	rec.Entry.Settings = s.clone()
	c.byID[modelID] = rec
	return nil
}

// Retire marks a model retired. A retired model takes no further changes.
func (c *Catalog) Retire(actor CatalogActor, modelID string) error {
	if err := actor.AdminError(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.byID[modelID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrCatalogUnknownModel, modelID)
	}
	if rec.Entry.Status == CatalogStatusRetired {
		return fmt.Errorf("%w: %s", ErrCatalogRetired, modelID)
	}
	rec.Entry.Status = CatalogStatusRetired
	c.byID[modelID] = rec
	return nil
}

// Revert restores the previous known-good settings of a model, once. It is the
// only way back and it consumes the recorded previous value.
func (c *Catalog) Revert(actor CatalogActor, modelID string) (CatalogSettings, bool) {
	if err := actor.AdminError(); err != nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.byID[modelID]
	if !ok || !rec.HasPrevious {
		return nil, false
	}
	prev := rec.Previous.clone()
	rec.Entry.Settings = prev
	rec.Previous = nil
	rec.HasPrevious = false
	rec.PreviousSource = ""
	c.byID[modelID] = rec
	return prev, true
}

// Model returns one record.
func (c *Catalog) Model(modelID string) (CatalogRecord, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	rec, ok := c.byID[modelID]
	return rec, ok
}

// Models returns every record in add order.
func (c *Catalog) Models() []CatalogRecord {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]CatalogRecord, 0, len(c.order))
	for _, id := range c.order {
		out = append(out, c.byID[id])
	}
	return out
}

// Hash is a stable digest of the whole table, used by the replay tests.
func (c *Catalog) Hash() (string, error) {
	c.mu.RLock()
	rows := make([]CatalogRecord, 0, len(c.order))
	for _, id := range c.order {
		rows = append(rows, c.byID[id])
	}
	c.mu.RUnlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].Entry.ModelID < rows[j].Entry.ModelID })
	b, err := json.Marshal(rows)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func (e CatalogEntry) clone() CatalogEntry {
	out := e
	if e.Categories != nil {
		out.Categories = append([]string(nil), e.Categories...)
	}
	if e.Subtypes != nil {
		out.Subtypes = append([]string(nil), e.Subtypes...)
	}
	out.Settings = e.Settings.clone()
	return out
}

func (e CatalogEntry) validate() error {
	if strings.TrimSpace(e.ModelID) == "" {
		return ErrCatalogEmptyModelID
	}
	if strings.TrimSpace(e.Family) == "" {
		return ErrCatalogEmptyFamily
	}
	if !ValidCatalogHash(e.WeightSHA256) {
		return fmt.Errorf("%w: %s", ErrCatalogBadHash, e.ModelID)
	}
	if !catalogStatuses[e.Status] {
		return ErrCatalogBadStatus
	}
	if !catalogAudits[e.CheatAudit] {
		return ErrCatalogBadAudit
	}
	if e.MinVRAMBytes == 0 || e.MinRAMBytes == 0 || e.ContextWindow == 0 {
		return ErrCatalogBadSize
	}
	if err := validCatalogList(e.Categories); err != nil {
		return err
	}
	if err := validCatalogList(e.Subtypes); err != nil {
		return err
	}
	if e.SourceURL != "" && !validCatalogURL(e.SourceURL) {
		return ErrCatalogBadSourceURL
	}
	return nil
}

func validCatalogList(in []string) error {
	seen := map[string]bool{}
	for _, s := range in {
		if strings.TrimSpace(s) == "" || seen[s] {
			return ErrCatalogBadList
		}
		seen[s] = true
	}
	return nil
}

// ValidCatalogHash reports whether s is a sha-256 in lowercase hex, 64 chars.
func ValidCatalogHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

// validCatalogURL accepts an absolute http or https url. The url is stored as
// text and is never fetched by anything in this package.
func validCatalogURL(s string) bool {
	lower := strings.ToLower(s)
	if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
		return false
	}
	rest := s
	if strings.HasPrefix(lower, "https://") {
		rest = s[len("https:"):]
	} else {
		rest = s[len("http:"):]
	}
	rest = strings.TrimPrefix(rest, "//")
	if rest == "" || strings.ContainsAny(rest, " \t\n") {
		return false
	}
	return strings.Contains(rest, ".")
}

// decodeCatalogBody decodes one JSON object and refuses unknown fields and
// trailing data.
func decodeCatalogBody(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrCatalogBadField, err)
	}
	if dec.More() {
		return fmt.Errorf("%w: trailing data", ErrCatalogBadField)
	}
	return nil
}

// catalogSignerPrincipal returns the principal behind an entry signed by an
// active passkey credential, or "" for any other signer.
func catalogSignerPrincipal(st *State, s entry.Signer) string {
	if st == nil || s.Kind != entry.SignerCredential {
		return ""
	}
	cred := st.Credentials[s.ID]
	if cred == nil || cred.Status != CredActive {
		return ""
	}
	return cred.Principal
}

// catalogActor resolves the signer of a catalog entry through the rank rules.
func catalogActor(st *State, principal string) (CatalogActor, error) {
	a := CatalogActor{Principal: principal}
	if st != nil && principal != "" {
		// RankOf reads the rank fact and falls back to the principal record at
		// the view: the genesis owner has a principal record but no separate
		// rank fact, so reading the rank fact alone refused every admin.
		if rank := RankOf(CurrentView(st), principal); rank != "" {
			a.Known = true
			a.Rank = rank
		}
	}
	if err := a.AdminError(); err != nil {
		return a, err
	}
	return a, nil
}

func catalogAddRule(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b CatalogModelAddBody
	if err := decodeCatalogBody(e.Body, &b); err != nil {
		return nil, err
	}
	actor, err := catalogActor(st, catalogSignerPrincipal(st, e.Signer))
	if err != nil {
		return nil, err
	}
	cat := CatalogTable(st)
	if err := cat.Add(actor, b.Model); err != nil {
		return nil, err
	}
	st.storeCatalog(cat)
	return []Event{{Kind: EventCatalogModelAdded}}, nil
}

func catalogSettingsSetRule(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b CatalogModelSettingsSetBody
	if err := decodeCatalogBody(e.Body, &b); err != nil {
		return nil, err
	}
	actor, err := catalogActor(st, catalogSignerPrincipal(st, e.Signer))
	if err != nil {
		return nil, err
	}
	cat := CatalogTable(st)
	if err := cat.SetSettings(actor, b.ModelID, b.Settings, b.Source); err != nil {
		return nil, err
	}
	st.storeCatalog(cat)
	return []Event{{Kind: EventCatalogModelSettingsSet}}, nil
}

func catalogRetireRule(st *State, e entry.Entry, hash string) ([]Event, error) {
	var b CatalogModelRetireBody
	if err := decodeCatalogBody(e.Body, &b); err != nil {
		return nil, err
	}
	actor, err := catalogActor(st, catalogSignerPrincipal(st, e.Signer))
	if err != nil {
		return nil, err
	}
	cat := CatalogTable(st)
	if err := cat.Retire(actor, b.ModelID); err != nil {
		return nil, err
	}
	st.storeCatalog(cat)
	return []Event{{Kind: EventCatalogModelRetired}}, nil
}

// CatalogKinds lists the kinds this file registers, for the projection and for
// the tests.
func CatalogKinds() []string {
	return []string{KindCatalogModelAdd, KindCatalogModelSettingsSet, KindCatalogModelRetire}
}

func init() {
	registerKind(KindCatalogModelAdd, catalogAddRule)
	registerKind(KindCatalogModelSettingsSet, catalogSettingsSetRule)
	registerKind(KindCatalogModelRetire, catalogRetireRule)
}
