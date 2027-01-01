package modelsrc

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// userSrcFetcher serves a canned list in process; no network is touched.
type userSrcFetcher struct {
	body []byte
	err  error
	got  []string
}

func (f *userSrcFetcher) Fetch(_ context.Context, listURL string) ([]byte, error) {
	f.got = append(f.got, listURL)
	if f.err != nil {
		return nil, f.err
	}
	return f.body, nil
}

// userSrcList is a synthetic model list. It is a var, not a const, because the
// digests are built with strings.Repeat.
var userSrcList = `{"models":[
 {"id":"example-1b","card":"a small example model","licence":"apache-2.0",
  "files":[{"name":"example-1b.safetensors","size":2048,"sha256":"` +
	strings.Repeat("a", 64) + `","url":"https://mirror.example/models/example-1b.safetensors"}]},
 {"id":"Example-7B","card":"a larger example model","licence":"mit",
  "files":[{"name":"example-7b.safetensors","size":4096,"sha256":"` +
	strings.Repeat("b", 64) + `","url":"https://mirror.example/models/example-7b.safetensors"}]}
]}`

func userSrcConfig(id string) UserSourceConfig {
	return UserSourceConfig{
		ID:      id,
		Name:    "example mirror",
		ListURL: "https://mirror.example/list.json",
		AddedBy: "owner-1",
		Signed:  true,
	}
}

func userSrcNew(t *testing.T, body string) (*UserSource, *userSrcFetcher) {
	t.Helper()
	f := &userSrcFetcher{body: []byte(body)}
	s, err := NewUserSource(userSrcConfig("example-mirror"), f)
	if err != nil {
		t.Fatalf("the source was refused: %v", err)
	}
	return s, f
}

func TestG3UserSrc_UnsignedAddRefused(t *testing.T) {
	cfg := userSrcConfig("example-mirror")
	cfg.Signed = false
	if _, err := NewUserSource(cfg, &userSrcFetcher{body: []byte(userSrcList)}); !errors.Is(err, ErrUserUnsigned) {
		t.Fatalf("an unsigned config was accepted: %v", err)
	}
	reg := NewRegistry()
	if _, err := AddUserSource(reg, cfg, &userSrcFetcher{body: []byte(userSrcList)}); !errors.Is(err, ErrUserUnsigned) {
		t.Fatalf("an unsigned add was accepted: %v", err)
	}
	if len(AddedUserSources(reg)) != 0 {
		t.Fatalf("an unsigned add left a source behind")
	}
}

func TestG3UserSrc_HTTPListRefused(t *testing.T) {
	cfg := userSrcConfig("example-mirror")
	cfg.ListURL = "http://mirror.example/list.json"
	if err := ValidateUserSource(cfg); !errors.Is(err, ErrUserListNotHTTPS) {
		t.Fatalf("an http list url was accepted: %v", err)
	}
	cfg.ListURL = "ftp://mirror.example/list.json"
	if err := ValidateUserSource(cfg); !errors.Is(err, ErrUserListNotHTTPS) {
		t.Fatalf("a non-https list url was accepted: %v", err)
	}
	reg := NewRegistry()
	if _, err := AddUserSource(reg, cfg, &userSrcFetcher{}); !errors.Is(err, ErrUserListNotHTTPS) {
		t.Fatalf("an http add was accepted: %v", err)
	}
	if len(AddedUserSources(reg)) != 0 {
		t.Fatalf("a refused add left a source behind")
	}
}

func TestG3UserSrc_BuiltinCollisionRefused(t *testing.T) {
	cfg := userSrcConfig(UserBuiltinSourceID)
	if err := ValidateUserSource(cfg); !errors.Is(err, ErrUserBuiltinID) {
		t.Fatalf("a built-in id was accepted: %v", err)
	}
	reg := NewRegistry()
	if _, err := AddUserSource(reg, cfg, &userSrcFetcher{}); !errors.Is(err, ErrUserBuiltinID) {
		t.Fatalf("a built-in collision was accepted: %v", err)
	}
	if err := RemoveUserSource(reg, UserBuiltinSourceID, UserAction{Principal: "owner-1", Signed: true}); !errors.Is(err, ErrUserBuiltinID) {
		t.Fatalf("a bundled source was removable: %v", err)
	}
}

func TestG3UserSrc_EmptyFieldsRefused(t *testing.T) {
	cases := []struct {
		name string
		cfg  UserSourceConfig
	}{
		{"no id", func() UserSourceConfig { c := userSrcConfig("x"); c.ID = ""; return c }()},
		{"no name", func() UserSourceConfig { c := userSrcConfig("x"); c.Name = ""; return c }()},
		{"no list url", func() UserSourceConfig { c := userSrcConfig("x"); c.ListURL = ""; return c }()},
		{"no added by", func() UserSourceConfig { c := userSrcConfig("x"); c.AddedBy = ""; return c }()},
	}
	for _, tc := range cases {
		if err := ValidateUserSource(tc.cfg); !errors.Is(err, ErrUserFieldEmpty) {
			t.Fatalf("%s was accepted: %v", tc.name, err)
		}
		reg := NewRegistry()
		if _, err := AddUserSource(reg, tc.cfg, &userSrcFetcher{}); !errors.Is(err, ErrUserFieldEmpty) {
			t.Fatalf("%s was accepted by the registry: %v", tc.name, err)
		}
	}
}

func TestG3UserSrc_DuplicateIDRefused(t *testing.T) {
	reg := NewRegistry()
	f := &userSrcFetcher{body: []byte(userSrcList)}
	if _, err := AddUserSource(reg, userSrcConfig("example-mirror"), f); err != nil {
		t.Fatalf("the first add was refused: %v", err)
	}
	if _, err := AddUserSource(reg, userSrcConfig("example-mirror"), f); !errors.Is(err, ErrUserDuplicateID) {
		t.Fatalf("a duplicate id was accepted: %v", err)
	}
	if len(AddedUserSources(reg)) != 1 {
		t.Fatalf("a duplicate add changed the table")
	}
}

func TestG3UserSrc_SearchMatchesCaseInsensitively(t *testing.T) {
	s, f := userSrcNew(t, userSrcList)
	got, err := s.Search(context.Background(), "EXAMPLE")
	if err != nil {
		t.Fatalf("search failed: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 matches, got %d", len(got))
	}
	if got[0].ID != "example-1b" || got[1].ID != "Example-7B" {
		t.Fatalf("unexpected matches: %q %q", got[0].ID, got[1].ID)
	}
	none, err := s.Search(context.Background(), "nothing-matches")
	if err != nil {
		t.Fatalf("search failed: %v", err)
	}
	if len(none) != 0 {
		t.Fatalf("want no matches, got %d", len(none))
	}
	if len(f.got) != 1 || f.got[0] != "https://mirror.example/list.json" {
		t.Fatalf("the list was not fetched once from the configured url: %v", f.got)
	}
}

func TestG3UserSrc_DetailsOverSyntheticList(t *testing.T) {
	s, _ := userSrcNew(t, userSrcList)
	got, err := s.Details(context.Background(), "Example-7B")
	if err != nil {
		t.Fatalf("details failed: %v", err)
	}
	want := UserModel{
		ID:      "Example-7B",
		Card:    "a larger example model",
		Licence: "mit",
		Files: []UserFile{{
			Name:   "example-7b.safetensors",
			Size:   4096,
			SHA256: strings.Repeat("b", 64),
			URL:    "https://mirror.example/models/example-7b.safetensors",
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("details differ:\n got %+v\nwant %+v", got, want)
	}
	if _, err := s.Details(context.Background(), "no-such-model"); !errors.Is(err, ErrUserNoSuchModel) {
		t.Fatalf("an unknown model was answered: %v", err)
	}
}

func TestG3UserSrc_PlanOverSyntheticList(t *testing.T) {
	s, _ := userSrcNew(t, userSrcList)
	got, err := s.Plan(context.Background(), "example-1b", "example-1b.safetensors")
	if err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	want := UserPlan{
		ModelID: "example-1b",
		File:    "example-1b.safetensors",
		URL:     "https://mirror.example/models/example-1b.safetensors",
		SHA256:  strings.Repeat("a", 64),
		Size:    2048,
	}
	if got != want {
		t.Fatalf("plan differs:\n got %+v\nwant %+v", got, want)
	}
	if _, err := s.Plan(context.Background(), "example-1b", "no-such-file"); !errors.Is(err, ErrUserNoSuchFile) {
		t.Fatalf("an unknown file was planned: %v", err)
	}
	if _, err := s.Plan(context.Background(), "no-such-model", "example-1b.safetensors"); !errors.Is(err, ErrUserNoSuchModel) {
		t.Fatalf("an unknown model was planned: %v", err)
	}
}

func TestG3UserSrc_MagnetRefusedWhenSettingOff(t *testing.T) {
	body := `{"models":[{"id":"example-1b","card":"c","licence":"mit","files":[
 {"name":"example-1b.safetensors","size":8,"sha256":"` + strings.Repeat("c", 64) + `","url":"magnet:?xt=urn:btih:example"}]}]}`
	s, _ := userSrcNew(t, body)
	if s.Decentralized() {
		t.Fatalf("the decentralized setting defaults to on")
	}
	if _, err := s.Plan(context.Background(), "example-1b", "example-1b.safetensors"); !errors.Is(err, ErrUserMagnetRefused) {
		t.Fatalf("a magnet plan was allowed with the setting off: %v", err)
	}
}

func TestG3UserSrc_MagnetAllowedWhenSettingOn(t *testing.T) {
	body := `{"models":[{"id":"example-1b","card":"c","licence":"mit","files":[
 {"name":"example-1b.safetensors","size":8,"sha256":"` + strings.Repeat("c", 64) + `","url":"magnet:?xt=urn:btih:example"}]}]}`
	s, _ := userSrcNew(t, body)
	s.SetDecentralized(true)
	got, err := s.Plan(context.Background(), "example-1b", "example-1b.safetensors")
	if err != nil {
		t.Fatalf("a magnet plan was refused with the setting on: %v", err)
	}
	if !got.Magnet || !strings.HasPrefix(got.URL, "magnet:") {
		t.Fatalf("the plan lost its magnet url: %+v", got)
	}
}

func TestG3UserSrc_ListingRefused(t *testing.T) {
	cases := []struct {
		name string
		body string
		want error
	}{
		{"not json", `{"models":`, ErrUserBadList},
		{"empty list", `{"models":[]}`, ErrUserBadList},
		{"model without id", `{"models":[{"id":"","card":"c","licence":"mit","files":[]}]}`, ErrUserBadList},
		{"model listed twice", `{"models":[{"id":"example-1b","card":"c","licence":"mit","files":[]},{"id":"example-1b","card":"c","licence":"mit","files":[]}]}`, ErrUserBadList},
		{"file without sha", `{"models":[{"id":"example-1b","card":"c","licence":"mit","files":[{"name":"f","size":1,"url":"https://mirror.example/f"}]}]}`, ErrUserBadList},
		{"file over plain http", `{"models":[{"id":"example-1b","card":"c","licence":"mit","files":[{"name":"f","size":1,"sha256":"` + strings.Repeat("d", 64) + `","url":"http://mirror.example/f"}]}]}`, ErrUserBadFileURL},
	}
	for _, tc := range cases {
		s, _ := userSrcNew(t, tc.body)
		if _, err := s.Search(context.Background(), ""); !errors.Is(err, tc.want) {
			t.Fatalf("%s: want %v, got %v", tc.name, tc.want, err)
		}
	}
}

func TestG3UserSrc_UntrustedOutputSanitized(t *testing.T) {
	dirty := UserModel{
		ID:      "example-1b",
		Card:    "line one\x00 and two",
		Licence: "mit",
		Files: []UserFile{
			{Name: "ok.safetensors", Size: 8, SHA256: strings.ToUpper(strings.Repeat("e", 64)), URL: "https://mirror.example/ok.safetensors"},
			{Name: "bad.safetensors", Size: 8, SHA256: "not-a-digest", URL: "https://mirror.example/bad.safetensors"},
			{Name: "plain.safetensors", Size: -1, SHA256: strings.Repeat("f", 64), URL: "http://mirror.example/plain.safetensors"},
		},
	}
	got := SanitizeUserModel(dirty)
	if got.Card != "line one and two" {
		t.Fatalf("a control character survived sanitizing: %q", got.Card)
	}
	if len(got.Files) != 1 || got.Files[0].Name != "ok.safetensors" {
		t.Fatalf("an incomplete or unsafe file survived sanitizing: %+v", got.Files)
	}
	if got.Files[0].SHA256 != strings.Repeat("e", 64) {
		t.Fatalf("the digest was not normalized: %q", got.Files[0].SHA256)
	}
}

func TestG3UserSrc_ListOutputSanitized(t *testing.T) {
	body := `{"models":[{"id":"example-1b","card":"a small example model","licence":"mit","files":[
 {"name":"ok.safetensors","size":8,"sha256":"` + strings.ToUpper(strings.Repeat("e", 64)) + `","url":"https://mirror.example/ok.safetensors"}]}]}`
	s, _ := userSrcNew(t, body)
	got, err := s.Details(context.Background(), "example-1b")
	if err != nil {
		t.Fatalf("details failed: %v", err)
	}
	if len(got.Files) != 1 || got.Files[0].SHA256 != strings.Repeat("e", 64) {
		t.Fatalf("the list output was not sanitized: %+v", got.Files)
	}
}

func TestG3UserSrc_UnsignedRemoveRefused(t *testing.T) {
	reg := NewRegistry()
	f := &userSrcFetcher{body: []byte(userSrcList)}
	if _, err := AddUserSource(reg, userSrcConfig("example-mirror"), f); err != nil {
		t.Fatalf("the add was refused: %v", err)
	}
	if err := RemoveUserSource(reg, "example-mirror", UserAction{Principal: "owner-1", Signed: false}); !errors.Is(err, ErrUserRemoveUnsigned) {
		t.Fatalf("an unsigned remove was accepted: %v", err)
	}
	if len(AddedUserSources(reg)) != 1 {
		t.Fatalf("an unsigned remove dropped the source")
	}
	if err := RemoveUserSource(reg, "no-such-source", UserAction{Principal: "owner-1", Signed: true}); !errors.Is(err, ErrUserUnknownSource) {
		t.Fatalf("removing an unknown source was accepted: %v", err)
	}
	if err := RemoveUserSource(reg, "example-mirror", UserAction{Principal: "owner-1", Signed: true}); err != nil {
		t.Fatalf("the signed remove was refused: %v", err)
	}
	if len(AddedUserSources(reg)) != 0 {
		t.Fatalf("the signed remove left the source behind")
	}
}

func TestG3UserSrc_NothingBundledBeyondHuggingFace(t *testing.T) {
	bundled := BundledModelSources()
	if len(bundled) != 1 || bundled[0] != "huggingface" {
		t.Fatalf("unexpected bundled sources: %v", bundled)
	}
	if !IsBundledModelSource("huggingface") {
		t.Fatalf("the bundled source is not recognised")
	}
	if IsBundledModelSource("example-mirror") {
		t.Fatalf("a user source was reported as bundled")
	}
	reg := NewRegistry()
	if _, ok := reg.Get("example-mirror"); ok {
		t.Fatalf("a user source leaked into a fresh registry")
	}
}
