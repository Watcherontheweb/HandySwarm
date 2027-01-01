// Package modelsrc user-added sources: a source a user adds by hand, read
// through a caller supplied fetcher, never bundled, never removed without a
// signed action.
package modelsrc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
)

// UserBuiltinSourceID is the id of the only source the node bundles.
const UserBuiltinSourceID = "huggingface"

// BundledModelSources lists every source that ships with the node. Nothing
// else is bundled: every other source is added by a user, must be signed for,
// and is removed only by a signed action.
func BundledModelSources() []string { return []string{UserBuiltinSourceID} }

// IsBundledModelSource reports whether id names a source the node ships with.
func IsBundledModelSource(id string) bool {
	for _, b := range BundledModelSources() {
		if b == id {
			return true
		}
	}
	return false
}

// UserSourceConfig is the record a user adds by hand.
type UserSourceConfig struct {
	ID      string
	Name    string
	ListURL string
	AddedBy string
	Signed  bool
}

// UserAction is a user action presented to the registry. Signed reports
// whether the action carries a valid Ed25519 signature from Principal. Nothing
// is approved by a timer, an agent or the server.
type UserAction struct {
	Principal string
	Signed    bool
}

// ListFetcher reads a list URL. The node never dials a list URL on its own: the
// caller supplies the transport, so tests use an in-process fake.
type ListFetcher interface {
	Fetch(ctx context.Context, listURL string) ([]byte, error)
}

// Refusals of the user-source rules. Default deny: anything not listed here as
// allowed is refused.
var (
	ErrUserNoRegistry     = errors.New("modelsrc: no registry")
	ErrUserNoFetcher      = errors.New("modelsrc: no fetcher")
	ErrUserFieldEmpty     = errors.New("modelsrc: a user source field is empty")
	ErrUserUnsigned       = errors.New("modelsrc: a user source must be added by a signed action")
	ErrUserBuiltinID      = errors.New("modelsrc: the id belongs to a bundled source")
	ErrUserListNotHTTPS   = errors.New("modelsrc: the list url must be https")
	ErrUserDuplicateID    = errors.New("modelsrc: a source with that id is already registered")
	ErrUserRemoveUnsigned = errors.New("modelsrc: removing a user source needs a signed action")
	ErrUserUnknownSource  = errors.New("modelsrc: no such user source")
	ErrUserBadList        = errors.New("modelsrc: the list is not a model list")
	ErrUserBadFileURL     = errors.New("modelsrc: a file url is not https or magnet")
	ErrUserMagnetRefused  = errors.New("modelsrc: magnet links need the decentralized setting")
	ErrUserNoSuchModel    = errors.New("modelsrc: the list has no such model")
	ErrUserNoSuchFile     = errors.New("modelsrc: the model has no such file")
)

// Length caps applied to untrusted list output.
const (
	userIDMaxRunes   = 128
	userNameMaxRunes = 128
	userCardMaxRunes = 2048
	userURLMaxRunes  = 2048
	userFilesMax     = 64
	sha256HexLen     = 64
)

// ValidateUserSource applies every refusal rule to a config a user wants to
// add. An unsigned config is refused before anything else is looked at.
func ValidateUserSource(cfg UserSourceConfig) error {
	if cfg.ID == "" || cfg.Name == "" || cfg.ListURL == "" || cfg.AddedBy == "" {
		return fmt.Errorf("%w: id, name, list url and added-by are all required", ErrUserFieldEmpty)
	}
	if !cfg.Signed {
		return fmt.Errorf("%w: the config for %q was not signed", ErrUserUnsigned, cfg.ID)
	}
	if IsBundledModelSource(cfg.ID) {
		return fmt.Errorf("%w: %q", ErrUserBuiltinID, cfg.ID)
	}
	return CheckUserListURL(cfg.ListURL)
}

// CheckUserListURL refuses anything that is not an https list URL. Only the
// scheme is echoed back: a list URL may carry a query string.
func CheckUserListURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: the list url does not parse", ErrUserListNotHTTPS)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: the scheme is %q", ErrUserListNotHTTPS, u.Scheme)
	}
	return nil
}

// UserFile is one downloadable file in a user list.
type UserFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	URL    string `json:"url"`
}

// UserModel is one model in a user list. It is what Search and Details answer
// with; the fields are untrusted until SanitizeUserModel has seen them.
type UserModel struct {
	ID      string     `json:"id"`
	Card    string     `json:"card"`
	Licence string     `json:"licence"`
	Files   []UserFile `json:"files"`
}

// UserPlan is the download plan for one file of a user source. Only https and
// magnet urls are planned.
type UserPlan struct {
	ModelID string `json:"model_id"`
	File    string `json:"file"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Magnet  bool   `json:"magnet"`
}

// UserSource is a source a user added by hand. Its output is untrusted: every
// value that leaves it passes SanitizeUserModel or NormalizeUserPlan.
type UserSource struct {
	cfg    UserSourceConfig
	fetch  ListFetcher
	decent bool

	mu   sync.Mutex
	seen []UserModel
}

// NewUserSource builds a source from an already validated config.
func NewUserSource(cfg UserSourceConfig, f ListFetcher) (*UserSource, error) {
	if err := ValidateUserSource(cfg); err != nil {
		return nil, err
	}
	if f == nil {
		return nil, ErrUserNoFetcher
	}
	return &UserSource{cfg: cfg, fetch: f}, nil
}

// ID is the id the user gave the source.
func (s *UserSource) ID() string { return s.cfg.ID }

// Name is the label the user gave the source.
func (s *UserSource) Name() string { return s.cfg.Name }

// Config returns the config the source was added with.
func (s *UserSource) Config() UserSourceConfig { return s.cfg }

// SetDecentralized turns the decentralized setting on or off. It defaults to
// off, so magnet plans are refused until a user turns it on.
func (s *UserSource) SetDecentralized(on bool) {
	s.mu.Lock()
	s.decent = on
	s.mu.Unlock()
}

// Decentralized reports the decentralized setting.
func (s *UserSource) Decentralized() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.decent
}

// Search returns the models whose id contains the query text, compared
// case-insensitively as a substring. An empty query matches every model.
func (s *UserSource) Search(ctx context.Context, text string) ([]UserModel, error) {
	models, err := s.models(ctx)
	if err != nil {
		return nil, err
	}
	needle := strings.ToLower(strings.TrimSpace(text))
	out := make([]UserModel, 0, len(models))
	for _, m := range models {
		if needle != "" && !strings.Contains(strings.ToLower(m.ID), needle) {
			continue
		}
		out = append(out, SanitizeUserModel(m))
	}
	return out, nil
}

// Details returns one model from the list, sanitized.
func (s *UserSource) Details(ctx context.Context, modelID string) (UserModel, error) {
	models, err := s.models(ctx)
	if err != nil {
		return UserModel{}, err
	}
	for _, m := range models {
		if m.ID == modelID {
			return SanitizeUserModel(m), nil
		}
	}
	return UserModel{}, fmt.Errorf("%w: %q", ErrUserNoSuchModel, modelID)
}

// Plan returns the download plan for one file. Only https and magnet urls are
// planned; a magnet plan is refused unless the decentralized setting is on.
func (s *UserSource) Plan(ctx context.Context, modelID, file string) (UserPlan, error) {
	models, err := s.models(ctx)
	if err != nil {
		return UserPlan{}, err
	}
	for _, m := range models {
		if m.ID != modelID {
			continue
		}
		for _, f := range m.Files {
			if f.Name != file {
				continue
			}
			if err := checkUserFileURL(f.URL); err != nil {
				return UserPlan{}, err
			}
			if isUserMagnetURL(f.URL) && !s.Decentralized() {
				return UserPlan{}, fmt.Errorf("%w: %q", ErrUserMagnetRefused, modelID)
			}
			return NormalizeUserPlan(UserPlan{
				ModelID: m.ID,
				File:    f.Name,
				URL:     f.URL,
				SHA256:  f.SHA256,
				Size:    f.Size,
				Magnet:  isUserMagnetURL(f.URL),
			}), nil
		}
		return UserPlan{}, fmt.Errorf("%w: %q in %q", ErrUserNoSuchFile, file, modelID)
	}
	return UserPlan{}, fmt.Errorf("%w: %q", ErrUserNoSuchModel, modelID)
}

// models reads and caches the list through the fetcher.
func (s *UserSource) models(ctx context.Context) ([]UserModel, error) {
	s.mu.Lock()
	cached := s.seen
	s.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	if s.fetch == nil {
		return nil, ErrUserNoFetcher
	}
	raw, err := s.fetch.Fetch(ctx, s.cfg.ListURL)
	if err != nil {
		return nil, err
	}
	models, err := ParseUserList(raw)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.seen = models
	s.mu.Unlock()
	return models, nil
}

// ParseUserList reads a user list of the shape
// {"models":[{"id":..,"card":..,"licence":..,"files":[{"name":..,"size":..,
// "sha256":..,"url":..}]}]} and refuses anything malformed.
func ParseUserList(raw []byte) ([]UserModel, error) {
	var body struct {
		Models []UserModel `json:"models"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("%w: the body is not json", ErrUserBadList)
	}
	if len(body.Models) == 0 {
		return nil, fmt.Errorf("%w: the list holds no models", ErrUserBadList)
	}
	seen := map[string]bool{}
	for _, m := range body.Models {
		if m.ID == "" {
			return nil, fmt.Errorf("%w: a model has no id", ErrUserBadList)
		}
		if seen[m.ID] {
			return nil, fmt.Errorf("%w: %q is listed twice", ErrUserBadList, m.ID)
		}
		seen[m.ID] = true
		for _, f := range m.Files {
			if f.Name == "" || f.SHA256 == "" {
				return nil, fmt.Errorf("%w: a file of %q is incomplete", ErrUserBadList, m.ID)
			}
			if err := checkUserFileURL(f.URL); err != nil {
				return nil, err
			}
		}
	}
	return body.Models, nil
}

// isUserMagnetURL reports whether a url is a magnet link.
func isUserMagnetURL(raw string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), "magnet:")
}

// checkUserFileURL refuses a file url that is neither https nor magnet.
func checkUserFileURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("%w: the url does not parse", ErrUserBadFileURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Host == "" {
			return fmt.Errorf("%w: the url has no host", ErrUserBadFileURL)
		}
		return nil
	case "magnet":
		if u.Opaque == "" && u.RawQuery == "" {
			return fmt.Errorf("%w: the magnet link is empty", ErrUserBadFileURL)
		}
		return nil
	}
	return fmt.Errorf("%w: the scheme is %q", ErrUserBadFileURL, u.Scheme)
}

// sanitizeUserText drops control characters, trims the ends and caps the
// length. Untrusted list output never carries a control character forward.
func sanitizeUserText(s string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if runes := []rune(out); len(runes) > maxRunes {
		out = string(runes[:maxRunes])
	}
	return out
}

// normalizeUserSHA lowercases a sha-256 and refuses anything that is not 64
// hex digits, which becomes the empty string.
func normalizeUserSHA(s string) string {
	out := strings.ToLower(strings.TrimSpace(s))
	if len(out) != sha256HexLen {
		return ""
	}
	for _, r := range out {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return ""
		}
	}
	return out
}

// SanitizeUserModel is the sanitizer for untrusted list output: control
// characters and over-long text are dropped, digests are normalized and files
// that are incomplete or do not point at https or magnet are removed.
func SanitizeUserModel(m UserModel) UserModel {
	out := UserModel{
		ID:      sanitizeUserText(m.ID, userIDMaxRunes),
		Card:    sanitizeUserText(m.Card, userCardMaxRunes),
		Licence: sanitizeUserText(m.Licence, userNameMaxRunes),
	}
	files := m.Files
	if len(files) > userFilesMax {
		files = files[:userFilesMax]
	}
	for _, f := range files {
		sf := UserFile{
			Name:   sanitizeUserText(f.Name, userNameMaxRunes),
			Size:   f.Size,
			SHA256: normalizeUserSHA(f.SHA256),
			URL:    sanitizeUserText(f.URL, userURLMaxRunes),
		}
		if sf.Size < 0 {
			sf.Size = 0
		}
		if sf.Name == "" || sf.SHA256 == "" {
			continue
		}
		if checkUserFileURL(sf.URL) != nil {
			continue
		}
		out.Files = append(out.Files, sf)
	}
	return out
}

// SanitizeUserModels sanitizes a whole search answer.
func SanitizeUserModels(in []UserModel) []UserModel {
	if in == nil {
		return nil
	}
	out := make([]UserModel, 0, len(in))
	for _, m := range in {
		out = append(out, SanitizeUserModel(m))
	}
	return out
}

// NormalizeUserPlan trims a plan, normalizes its digest, clamps a negative
// size and derives the magnet flag from the url scheme.
func NormalizeUserPlan(p UserPlan) UserPlan {
	out := UserPlan{
		ModelID: sanitizeUserText(p.ModelID, userIDMaxRunes),
		File:    sanitizeUserText(p.File, userNameMaxRunes),
		URL:     sanitizeUserText(p.URL, userURLMaxRunes),
		SHA256:  normalizeUserSHA(p.SHA256),
		Size:    p.Size,
	}
	if out.Size < 0 {
		out.Size = 0
	}
	out.Magnet = isUserMagnetURL(out.URL)
	return out
}

// userSourceTable holds the user sources a registry carries, in add order.
var userSourceTable = struct {
	mu       sync.Mutex
	byRegist map[*Registry][]*UserSource
}{byRegist: map[*Registry][]*UserSource{}}

// AddedUserSources lists the user sources held by a registry, in add order.
func AddedUserSources(reg *Registry) []UserSourceConfig {
	if reg == nil {
		return nil
	}
	userSourceTable.mu.Lock()
	defer userSourceTable.mu.Unlock()
	list := userSourceTable.byRegist[reg]
	out := make([]UserSourceConfig, 0, len(list))
	for _, s := range list {
		out = append(out, s.cfg)
	}
	return out
}

// AddUserSource validates a config and registers the source it describes. An
// unsigned config, a non-https list url, an empty field and an id that
// collides with a bundled source are all refused.
func AddUserSource(reg *Registry, cfg UserSourceConfig, f ListFetcher) (*UserSource, error) {
	if reg == nil {
		return nil, ErrUserNoRegistry
	}
	if f == nil {
		return nil, ErrUserNoFetcher
	}
	if err := ValidateUserSource(cfg); err != nil {
		return nil, err
	}
	s := &UserSource{cfg: cfg, fetch: f}
	userSourceTable.mu.Lock()
	for _, existing := range userSourceTable.byRegist[reg] {
		if existing.cfg.ID == cfg.ID {
			userSourceTable.mu.Unlock()
			return nil, fmt.Errorf("%w: %q", ErrUserDuplicateID, cfg.ID)
		}
	}
	userSourceTable.byRegist[reg] = append(userSourceTable.byRegist[reg], s)
	userSourceTable.mu.Unlock()
	return s, nil
}

// RemoveUserSource drops a user source. It needs a signed action; a bundled
// source can never be removed.
func RemoveUserSource(reg *Registry, id string, a UserAction) error {
	if reg == nil {
		return ErrUserNoRegistry
	}
	if !a.Signed {
		return fmt.Errorf("%w: removing %q needs a signed action", ErrUserRemoveUnsigned, id)
	}
	if IsBundledModelSource(id) {
		return fmt.Errorf("%w: %q is bundled", ErrUserBuiltinID, id)
	}
	userSourceTable.mu.Lock()
	defer userSourceTable.mu.Unlock()
	list := userSourceTable.byRegist[reg]
	for i, s := range list {
		if s.cfg.ID == id {
			userSourceTable.byRegist[reg] = append(list[:i:i], list[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("%w: %q", ErrUserUnknownSource, id)
}
