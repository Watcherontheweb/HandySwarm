// Package modelbrowser is the backend service behind the model browser screen.
// It never downloads anything by itself: RequestDownload only builds a
// modeldl request and returns it unapproved. Nothing starts without a passkey
// approval, and there are no background or automatic downloads.
package modelbrowser

import (
	"context"
	"errors"

	"skeinworks/shim/internal/node/inventory"
	"skeinworks/shim/internal/node/modeldl"
	"skeinworks/shim/internal/node/modelsrc"
)

// ErrUnknownSource is returned when the requested source id is not registered.
var ErrUnknownSource = errors.New("modelbrowser: unknown model source")

// noticeText is the fixed text shown on the model browser screen.
const noticeText = "HandySwarm provides no models. You choose the source and the file."

// Notice returns the fixed model browser notice.
func Notice() string { return noticeText }

// Browser serves the model browser screen. Registry holds the registered model
// sources; Machines reports the household machines used for fit hints.
type Browser struct {
	Registry *modelsrc.Registry
	Machines func() []inventory.Record
}

// Details is a sanitized model source Details plus per-file fit hints and
// licence warnings.
type Details struct {
	modelsrc.Details
	Fits     map[string][]modelsrc.FitHint // by file name
	Warnings []string
}

// machines returns the machine list, tolerating a nil Machines func.
func (b *Browser) machines() []inventory.Record {
	if b.Machines == nil {
		return nil
	}
	return b.Machines()
}

// source looks up a registered source, refusing unknown ids.
func (b *Browser) source(sourceID string) (modelsrc.Source, error) {
	if b.Registry == nil {
		return nil, ErrUnknownSource
	}
	src, ok := b.Registry.Get(sourceID)
	if !ok {
		return nil, ErrUnknownSource
	}
	return src, nil
}

// Search returns sanitized plain-text results for a query against a source.
func (b *Browser) Search(ctx context.Context, sourceID, q string) ([]modelsrc.Result, error) {
	src, err := b.source(sourceID)
	if err != nil {
		return nil, err
	}
	rs, err := src.Search(ctx, modelsrc.Query{Text: q})
	if err != nil {
		return nil, err
	}
	return modelsrc.SanitizeResults(rs), nil
}

// Details returns sanitized details for a model, adding per-file fit hints and
// licence warnings.
func (b *Browser) Details(ctx context.Context, sourceID, modelID string) (Details, error) {
	src, err := b.source(sourceID)
	if err != nil {
		return Details{}, err
	}
	d, err := src.Details(ctx, modelID)
	if err != nil {
		return Details{}, err
	}
	d = modelsrc.Sanitize(d)

	machines := b.machines()
	fits := map[string][]modelsrc.FitHint{}
	for _, f := range d.Files {
		fits[f.Name] = modelsrc.Fit(f, machines)
	}

	warnings := []string{}
	if w := modeldl.LicenceWarning(d.Licence); w != "" {
		warnings = append(warnings, w)
	}

	return Details{Details: d, Fits: fits, Warnings: warnings}, nil
}

// RequestDownload builds a modeldl request from the source plan and returns it
// unapproved. It never starts a download: the caller must obtain a passkey
// approval before anything is fetched.
func (b *Browser) RequestDownload(ctx context.Context, sourceID, modelID, file, requester string) (modeldl.ModelRequest, error) {
	src, err := b.source(sourceID)
	if err != nil {
		return modeldl.ModelRequest{}, err
	}
	p, err := src.Plan(ctx, modelID, file)
	if err != nil {
		return modeldl.ModelRequest{}, err
	}
	p = modelsrc.NormalizePlan(p)
	d, err := src.Details(ctx, modelID)
	if err != nil {
		return modeldl.ModelRequest{}, err
	}
	licence := modelsrc.Sanitize(d).Licence
	if licence == "" {
		licence = "unknown"
	}
	req, err := modeldl.NewRequest(modeldl.ModelRequest{
		Name:       modelID + "/" + file,
		SizeBytes:  p.SizeBytes,
		SourceURL:  p.URL,
		Licence:    licence,
		SHA256:     p.ExpectedSHA256,
		Requester:  requester,
		Unverified: p.Unverified,
	})
	if err != nil {
		return modeldl.ModelRequest{}, err
	}
	return req, nil
}
