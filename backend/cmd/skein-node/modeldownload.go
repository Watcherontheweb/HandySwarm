package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"skeinworks/shim/internal/node/fold"
	"skeinworks/shim/internal/node/modelsrc"
	"skeinworks/shim/internal/node/swarmdecomp"
)

type modelDownload struct {
	LocalOriginalPath string `json:"local_original_path,omitempty"`
	LocalPath   string `json:"local_path,omitempty"`
	Format      string `json:"format,omitempty"`
	ID          string `json:"id"`
	ModelID     string `json:"model_id"`
	Name        string `json:"name"`
	Source      string `json:"source"`
	SourceModel string `json:"source_model"`
	File        string `json:"file"`
	URL         string `json:"url"`
	Size        int64  `json:"size_bytes"`
	Received    int64  `json:"received_bytes"`
	SHA256      string `json:"sha256"`
	License     string `json:"license"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
	Notice      string `json:"notice,omitempty"`
	Route       string `json:"route"`
	ApprovedBy  string `json:"approved_by"`
	Updated     int64  `json:"updated_ms"`
}

type modelDownloadFile struct {
	Name    string             `json:"name"`
	Size    int64              `json:"size_bytes"`
	SHA256  string             `json:"sha256"`
	URL     string             `json:"-"`
	Problem string             `json:"problem,omitempty"`
	Fit     []modelsrc.FitHint `json:"fit"`
}

type modelDownloadPreview struct {
	ID             string              `json:"id"`
	ModelID        string              `json:"model_id"`
	Name           string              `json:"name"`
	Source         string              `json:"source"`
	SourceModel    string              `json:"source_model"`
	SourceURL      string              `json:"source_url"`
	License        string              `json:"license"`
	CatalogLicense string              `json:"catalog_license"`
	Route          string              `json:"route"`
	FreeDisk       int64               `json:"free_disk_bytes"`
	Files          []modelDownloadFile `json:"files"`
	Selected       string              `json:"selected_file"`
	Problems       []string            `json:"problems"`
	Warnings       []string            `json:"warnings"`

	principal string
	guiUser   string
	expires   time.Time
}

type modelDownloadTicket struct {
	preview   *modelDownloadPreview
	file      modelDownloadFile
	challenge []byte
	expires   time.Time
}

type modelVerifier interface {
	VerifyUnlock(ctx context.Context, principal string, challenge, assertion []byte) error
}

type modelActiveDownload struct {
	cancel context.CancelFunc
	done   chan struct{}
	want   string
	reason string
}

type modelFlow struct {
	m          *modelWiring
	p          *nodeProc
	mu         sync.Mutex
	dir        string
	jobs       map[string]*modelDownload
	active     map[string]*modelActiveDownload
	previews   map[string]*modelDownloadPreview
	tickets    map[string]*modelDownloadTicket
	verify     modelVerifier
	dbPath     string
	client     func(route string) (*http.Client, error)
	metadata   modelsrc.EgressFetcher
	loadErr    error
	closed     bool
	extraClose func()
	serverSet  *localModelServers
}

var (
	modelSplitFile    = regexp.MustCompile("(?i)-[0-9]{5}-of-[0-9]{5}[.]gguf$")
	modelHex64        = regexp.MustCompile("^[0-9a-f]{64}$")
	modelHex16        = regexp.MustCompile("^[0-9a-f]{32}$")
	modelQuantPattern = regexp.MustCompile("(?:iq|q)[0-9](?:_[a-z0-9]+)*|bf16|f16|f32")
	modelFlowInit     sync.Mutex
)

func modelRandomID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

func (m *modelWiring) flow() *modelFlow {
	modelFlowInit.Lock()
	defer modelFlowInit.Unlock()
	if m.modelFlow != nil {
		return m.modelFlow
	}
	f := &modelFlow{
		m: m, jobs: map[string]*modelDownload{}, active: map[string]*modelActiveDownload{},
		previews: map[string]*modelDownloadPreview{}, tickets: map[string]*modelDownloadTicket{},
		client: modelHTTPClient,
	}
	m.modelFlow = f
	if m.dir == "" {
		f.loadErr = errors.New("This node has no storage for models.")
		return f
	}
	f.dir = filepath.Join(m.dir, "downloads")
	f.loadErr = os.MkdirAll(f.dir, 0o700)
	if f.loadErr != nil {
		return f
	}
	raw, err := os.ReadFile(filepath.Join(f.dir, "index.json"))
	if err == nil {
		f.loadErr = json.Unmarshal(raw, &f.jobs)
	} else if !errors.Is(err, os.ErrNotExist) {
		f.loadErr = err
	}
	if f.jobs == nil {
		f.jobs = map[string]*modelDownload{}
	}
	for id, j := range f.jobs {
		if j == nil || !modelHex16.MatchString(id) || j.ID != id {
			f.loadErr = errors.New("The saved download list is invalid.")
			delete(f.jobs, id)
			continue
		}
		if j.Status == "downloading" || j.Status == "verifying" {
			j.Status = "paused"
			j.Notice = "The app stopped during this download. Resume to continue."
		}
		if j.Status != "verified" && j.Status != "cancelled" {
			if st, err := os.Lstat(f.partial(j)); err == nil && st.Mode().IsRegular() {
				j.Received = st.Size()
			}
		}
	}
	return f
}

func (f *modelFlow) partial(j *modelDownload) string {
	return filepath.Join(f.dir, j.ID, "model.gguf.part")
}
func (f *modelFlow) final(j *modelDownload) string {
	if j.LocalPath != "" {
		return j.LocalPath
	}
	return filepath.Join(f.dir, j.ID, "model.gguf")
}

func modelSaveJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return benchWriteAtomic(path, append(raw, '\n'))
}

func (f *modelFlow) saveLocked() error {
	if f.loadErr != nil {
		return f.loadErr
	}
	return modelSaveJSON(filepath.Join(f.dir, "index.json"), f.jobs)
}

func (f *modelFlow) route() string {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	return modelsrc.Route(f.m.fetchPolicy)
}

func (f *modelFlow) adult(principal, uid string, viaGUI bool) bool {
	st := f.m.stateOf()
	if st == nil || !f.m.isAdmin(principal) || rankOf(st, principal) == fold.RankMinor || len(st.GuardianLinks[principal]) > 0 {
		return false
	}
	if viaGUI {
		return f.p != nil && f.p.gui != nil && f.p.gui.srv != nil && f.p.gui.srv.ModelFlowAdult(uid)
	}
	return true
}

// authorize permits only adult owners and co-owners.
func (f *modelFlow) authorize(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	var principal string
	var raw []byte
	var ok bool
	if r.Method == http.MethodGet {
		principal, ok = f.m.readRoute(w, r)
	} else {
		principal, raw, ok = f.m.authPostRoute(w, r)
	}
	if !ok {
		return "", nil, false
	}
	uid, via := guiBridgeUser(r)
	_, bridged := guiBridgePrincipal(r)
	if !f.adult(principal, uid, via || bridged) {
		modelFlowError(w, http.StatusForbidden, "Only an adult owner or co-owner can download or manage models. Ask an adult for help.")
		return "", nil, false
	}
	if f.loadErr != nil {
		modelFlowError(w, http.StatusServiceUnavailable, "The saved model downloads could not be read. No files were changed.")
		return "", nil, false
	}
	return principal, raw, true
}

func decodeModelFlow(w http.ResponseWriter, raw []byte, out any) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		modelFlowError(w, http.StatusBadRequest, "The request contains invalid or unsupported fields.")
		return false
	}
	if err := d.Decode(&struct{}{}); err != io.EOF {
		modelFlowError(w, http.StatusBadRequest, "The request contains extra data.")
		return false
	}
	return true
}

func modelFlowError(w http.ResponseWriter, status int, message string) {
	writeBenchErr(w, refuse(status, message))
}

func (f *modelFlow) sourceAllowed(source string) error {
	if source == modelsrc.UserBuiltinSourceID {
		hubs := newModelHubStore(filepath.Dir(f.m.dir))
		for _, h := range hubs.List() {
			if h.ID == "huggingface" && !h.Enabled {
				return errors.New("Hugging Face is disabled in the model hub settings.")
			}
		}
		return nil
	}
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	if _, ok := f.m.userSources[source]; !ok {
		return errors.New("This model source is no longer available.")
	}
	return nil
}

type pinnedModelFetcher struct {
	f      *modelFlow
	route  string
	client *http.Client
	last   []byte
}

func (p *pinnedModelFetcher) Fetch(ctx context.Context, raw string) ([]byte, error) {
	if p.f.route() != p.route {
		return nil, errors.New("The download connection setting changed. Try again.")
	}
	var b []byte
	var err error
	if p.f.metadata != nil {
		b, err = p.f.metadata.Fetch(ctx, raw)
	} else {
		b, err = fetchModelMetadata(ctx, p.client, raw)
	}
	p.last = b
	return b, err
}
func (p *pinnedModelFetcher) Get(ctx context.Context, raw string, _ map[string]string) ([]byte, error) {
	return p.Fetch(ctx, raw)
}

func (f *modelFlow) recommendation(id string) (swarmdecomp.ModelRecommendationEntry, bool) {
	catalog := swarmdecomp.BaselineRecommendationCatalog()
	if f.p != nil && f.p.swarm != nil && f.p.swarm.recs != nil {
		catalog, _ = f.p.swarm.recs.ActiveCatalog()
	}
	for _, e := range catalog {
		if e.ModelID == id {
			return e, true
		}
	}
	return swarmdecomp.ModelRecommendationEntry{}, false
}

func parseModelSource(source string) *url.URL {
	source = strings.TrimSpace(source)
	if !strings.Contains(source, "://") {
		source = secureSchemePrefix() + source
	}
	u, err := url.Parse(source)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" {
		return nil
	}
	return u
}

func knownModelLicense(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "unknown", "other", "none", "n/a":
		return false
	}
	return true
}

func supportedModelFile(name string) bool {
	l := strings.ToLower(name)
	return strings.HasSuffix(l, ".gguf") && !modelSplitFile.MatchString(l) && !strings.Contains(filepath.Base(l), "mmproj")
}
func hasModelGGUF(files []modelsrc.File) bool {
	for _, f := range files {
		if supportedModelFile(f.Name) {
			return true
		}
	}
	return false
}

func (f *modelFlow) metadataError(route string) error {
	if route == modelsrc.RouteTor {
		return errors.New("The license and files could not be confirmed through Tor. Start a local Tor proxy, or choose Direct HTTPS under Download & Network Policy. The app did not switch connections.")
	}
	return errors.New("The license and files could not be confirmed. The source may be offline, private, or no longer available.")
}

func (f *modelFlow) buildPreview(ctx context.Context, modelID, source, sourceModel string) (*modelDownloadPreview, error) {
	e, ok := f.recommendation(modelID)
	if !ok {
		return nil, errors.New("This recommendation is no longer in the catalog.")
	}
	route := f.route()
	client, err := f.client(route)
	if err != nil {
		return nil, errors.New("The selected download connection is not configured correctly.")
	}
	defer client.CloseIdleConnections()
	fetcher := &pinnedModelFetcher{f: f, route: route, client: client}
	if source == "" {
		source = modelsrc.UserBuiltinSourceID
	}
	p := &modelDownloadPreview{
		ID: modelRandomID(), ModelID: e.ModelID, Name: e.DisplayName, Source: source,
		CatalogLicense: e.License, License: "unknown", Route: route, FreeDisk: -1,
		Files: []modelDownloadFile{}, Problems: []string{}, Warnings: []string{},
		expires: time.Now().Add(15 * time.Minute),
	}
	if free, err := modelFreeDisk(f.dir); err == nil {
		p.FreeDisk = free
	} else {
		p.Problems = append(p.Problems, "Free disk space could not be checked.")
	}
	if err := f.sourceAllowed(source); err != nil {
		return nil, err
	}
	var details modelsrc.Details
	if source == modelsrc.UserBuiltinSourceID {
		u := parseModelSource(e.SourceURL)
		repo := ""
		if u != nil && strings.EqualFold(u.Host, "huggingface.co") {
			parts := strings.Split(strings.Trim(u.Path, "/"), "/")
			if len(parts) >= 2 {
				repo = parts[0] + "/" + parts[1]
			}
		}
		if repo == "" {
			p.SourceURL = e.SourceURL
			p.Problems = append(p.Problems, "The license and files of this recommendation could not be confirmed. Its source is not a Hugging Face model repository.")
			return p, nil
		}
		hf := modelsrc.NewHFSource(fetcher, "")
		details, err = hf.Details(ctx, repo)
		if err != nil {
			return nil, f.metadataError(route)
		}
		rev := modelsrc.ParseHFRevision(fetcher.last)
		if !hasModelGGUF(details.Files) && strings.Contains(strings.ToUpper(e.QuantizationNote), "GGUF") && !strings.HasSuffix(strings.ToUpper(repo), "-GGUF") {
			if converted, cerr := hf.Details(ctx, repo+"-GGUF"); cerr == nil && hasModelGGUF(converted.Files) {
				repo = repo + "-GGUF"
				details = converted
				rev = modelsrc.ParseHFRevision(fetcher.last)
				p.Warnings = append(p.Warnings, "This is the GGUF repository published by the same publisher as the recommended model.")
			}
		}
		p.SourceModel = repo
		p.SourceURL = secureSchemePrefix() + "huggingface.co/" + repo
		provenance := strings.ToLower(repo + " " + details.Card + " " + strings.Join(rev.Tags, " "))
		if strings.Contains(provenance, "claude") || strings.Contains(provenance, "anthropic") {
			p.Problems = append(p.Problems, "The source mentions Claude or Anthropic. Check this model's provenance before using it.")
		}
		for _, file := range details.Files {
			if !supportedModelFile(file.Name) {
				continue
			}
			df := modelDownloadFile{Name: file.Name, Size: file.SizeBytes, SHA256: strings.ToLower(file.SHA256)}
			plan, perr := modelsrc.PinnedHFPlan(repo, file, rev.Revision)
			if perr != nil {
				df.Problem = "The source did not identify the version of this file."
			} else {
				df.URL = plan.URL
			}
			p.Files = append(p.Files, df)
		}
		if rev.Gated {
			p.Warnings = append(p.Warnings, "The publisher requires access approval for this model. The download may be refused.")
		}
	} else {
		f.m.mu.Lock()
		us := f.m.userSources[source]
		decent := f.m.torrentSettings.Enabled
		f.m.mu.Unlock()
		if us == nil {
			return nil, errors.New("This model source is no longer available.")
		}
		independent, err := modelsrc.NewUserSource(us.Config(), fetcher)
		if err != nil {
			return nil, errors.New("This model source is not valid.")
		}
		independent.SetDecentralized(decent)
		if sourceModel == "" {
			sourceModel = modelID
		}
		ud, err := independent.Details(ctx, sourceModel)
		if err != nil {
			return nil, f.metadataError(route)
		}
		p.SourceModel = sourceModel
		p.SourceURL = us.Config().Name
		details = modelsrc.Details{ModelID: sourceModel, Licence: ud.Licence}
		for _, file := range ud.Files {
			if !supportedModelFile(file.Name) {
				continue
			}
			df := modelDownloadFile{Name: file.Name, Size: file.Size, SHA256: strings.ToLower(file.SHA256), URL: file.URL}
			if strings.HasPrefix(strings.ToLower(file.URL), "magnet:") {
				df.Problem = "This is a decentralized torrent source, and no torrent engine is installed. It will not switch to another source."
			} else if u := parseModelSource(file.URL); u == nil || !strings.HasPrefix(file.URL, secureSchemePrefix()) || !publicModelHost(u.Hostname()) {
				df.Problem = "The file source is not a public HTTPS address."
			}
			p.Files = append(p.Files, df)
		}
	}
	p.License = modelsrc.Sanitize(details).Licence
	if !knownModelLicense(p.License) {
		p.Problems = append(p.Problems, "The license could not be confirmed by the source. Nothing will be downloaded.")
	}
	if len(p.Files) == 0 {
		p.Problems = append(p.Problems, "The model files could not be confirmed. No single-file GGUF model was found at this source.")
	}
	machines := f.m.snapshotMachines()
	for i := range p.Files {
		df := &p.Files[i]
		if !modelHex64.MatchString(df.SHA256) {
			df.Problem = "The source did not provide a SHA-256 checksum, so this file cannot be confirmed."
		} else if df.Size <= 0 {
			df.Problem = "The source did not provide the size of this file."
		}
		df.Fit = modelsrc.Fit(modelsrc.File{Name: df.Name, SizeBytes: df.Size, SHA256: df.SHA256}, machines)
		if df.Fit == nil {
			df.Fit = []modelsrc.FitHint{}
		}
	}
	quant := modelQuantPattern.FindString(strings.ToLower(e.ModelID))
	for _, df := range p.Files {
		if quant != "" && strings.Contains(strings.ToLower(df.Name), quant) {
			p.Selected = df.Name
			break
		}
	}
	if p.Selected == "" && len(p.Files) > 0 {
		p.Selected = p.Files[0].Name
	}
	if knownModelLicense(p.License) {
		norm := func(s string) string {
			return strings.NewReplacer("-", "", " ", "", ".", "", "_", "").Replace(strings.ToLower(s))
		}
		a, b := norm(p.License), norm(e.License)
		if a != b && !strings.HasPrefix(b, a) {
			p.Warnings = append(p.Warnings, "The license reported by the source differs from the recommendation. Review the source license before downloading.")
		}
	}
	if f.route() != route {
		return nil, errors.New("The download connection setting changed. Try again.")
	}
	return p, nil
}
