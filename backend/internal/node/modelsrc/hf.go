package modelsrc

// Hugging Face source (G8-08f): the one built-in model source (routing spec
// section 2.5). It never opens a socket: every request goes through the
// Fetcher the caller supplies (the skein-egress client). The optional user
// token is sent only as an Authorization header to the Hugging Face host and
// never appears in errors, plans or results.

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// hfBase is the only host this source talks to.
const hfBase = "https://huggingface.co"

// hfSearchLimit caps one search page.
const hfSearchLimit = "50"

// Fetcher performs one GET through the egress client.
type Fetcher interface {
	Get(ctx context.Context, url string, header map[string]string) ([]byte, error)
}

var (
	// ErrHFModelID refuses a model id outside the allowed shape.
	ErrHFModelID = errors.New("modelsrc: hugging face model id refused")
	// ErrHFFileName refuses a file name that could leave the model's tree.
	ErrHFFileName = errors.New("modelsrc: hugging face file name refused")
	// ErrHFNoFetcher is returned when no egress fetcher was supplied.
	ErrHFNoFetcher = errors.New("modelsrc: hugging face source has no fetcher")
	// ErrHFFetch wraps a fetch failure without repeating the URL or header.
	ErrHFFetch = errors.New("modelsrc: hugging face fetch failed")
	// ErrHFReply is returned for a reply that is not the expected JSON.
	ErrHFReply = errors.New("modelsrc: hugging face reply is not valid")
	// ErrHFNoFile is returned when a plan names a file the model does not list.
	ErrHFNoFile = errors.New("modelsrc: hugging face model has no such file")
)

var hfIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9._-]+)?$`)

func validHFID(id string) bool {
	return hfIDPattern.MatchString(id) && !strings.Contains(id, "..")
}

func validHFFile(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "..") || strings.Contains(name, "\\") {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// HFSource implements Source for Hugging Face.
type HFSource struct {
	fetcher Fetcher
	token   string
}

// NewHFSource returns the Hugging Face source. token may be empty.
func NewHFSource(f Fetcher, token string) *HFSource {
	return &HFSource{fetcher: f, token: token}
}

// ID implements Source.
func (h *HFSource) ID() string { return "huggingface" }

func (h *HFSource) get(ctx context.Context, rawURL string) ([]byte, error) {
	if h.fetcher == nil {
		return nil, ErrHFNoFetcher
	}
	hdr := map[string]string{}
	if h.token != "" && strings.HasPrefix(rawURL, hfBase+"/") {
		hdr["Authorization"] = "Bearer " + h.token
	}
	body, err := h.fetcher.Get(ctx, rawURL, hdr)
	if err != nil {
		return nil, ErrHFFetch
	}
	return body, nil
}

type hfSearchItem struct {
	ID string `json:"id"`
}

// Search implements Source.
func (h *HFSource) Search(ctx context.Context, q Query) ([]Result, error) {
	body, err := h.get(ctx, hfBase+"/api/models?search="+url.QueryEscape(q.Text)+"&limit="+hfSearchLimit)
	if err != nil {
		return nil, err
	}
	var items []hfSearchItem
	if err := json.Unmarshal(body, &items); err != nil {
		return nil, ErrHFReply
	}
	out := make([]Result, 0, len(items))
	for _, it := range items {
		if !validHFID(it.ID) {
			continue
		}
		out = append(out, Result{ModelID: it.ID, Name: it.ID})
	}
	return SanitizeResults(out), nil
}

type hfLFS struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type hfSibling struct {
	Name string `json:"rfilename"`
	Size int64  `json:"size"`
	LFS  *hfLFS `json:"lfs"`
}

type hfCardData struct {
	License string `json:"license"`
}

type hfModel struct {
	ID       string      `json:"id"`
	CardData *hfCardData `json:"cardData"`
	Siblings []hfSibling `json:"siblings"`
}

func (h *HFSource) model(ctx context.Context, modelID string) (hfModel, error) {
	if !validHFID(modelID) {
		return hfModel{}, ErrHFModelID
	}
	body, err := h.get(ctx, hfBase+"/api/models/"+modelID+"?blobs=true")
	if err != nil {
		return hfModel{}, err
	}
	var m hfModel
	if err := json.Unmarshal(body, &m); err != nil {
		return hfModel{}, ErrHFReply
	}
	return m, nil
}

func (s hfSibling) file() File {
	f := File{Name: s.Name, SizeBytes: s.Size}
	if s.LFS != nil {
		f.SHA256 = strings.ToLower(s.LFS.SHA256)
		if s.LFS.Size > 0 {
			f.SizeBytes = s.LFS.Size
		}
	}
	if !validSHA256(f.SHA256) {
		f.SHA256 = ""
	}
	return f
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Details implements Source. Files with unsafe names are left out.
func (h *HFSource) Details(ctx context.Context, modelID string) (Details, error) {
	m, err := h.model(ctx, modelID)
	if err != nil {
		return Details{}, err
	}
	d := Details{ModelID: modelID, Licence: "unknown"}
	if m.CardData != nil && m.CardData.License != "" {
		d.Licence = m.CardData.License
	}
	for _, s := range m.Siblings {
		if validHFFile(s.Name) {
			d.Files = append(d.Files, s.file())
		}
	}
	return Sanitize(d), nil
}

// Plan implements Source. The plan carries the publisher hash when the model
// lists one; otherwise it is marked Unverified.
func (h *HFSource) Plan(ctx context.Context, modelID, file string) (Plan, error) {
	if !validHFID(modelID) {
		return Plan{}, ErrHFModelID
	}
	if !validHFFile(file) {
		return Plan{}, ErrHFFileName
	}
	m, err := h.model(ctx, modelID)
	if err != nil {
		return Plan{}, err
	}
	for _, s := range m.Siblings {
		if s.Name != file {
			continue
		}
		f := s.file()
		return NormalizePlan(Plan{
			URL:            hfBase + "/" + modelID + "/resolve/main/" + escapePath(file),
			SizeBytes:      f.SizeBytes,
			ExpectedSHA256: f.SHA256,
		}), nil
	}
	return Plan{}, ErrHFNoFile
}

func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	return strings.Join(parts, "/")
}
