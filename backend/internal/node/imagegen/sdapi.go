package imagegen

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const maxImageBytes = 64 << 20

func readBody(resp *http.Response, limit int64) ([]byte, error) {
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("the image server's reply was too large")
	}
	return b, nil
}

func statusErr(name string, resp *http.Response, body []byte) error {
	msg := strings.TrimSpace(string(body))
	if len(msg) > 300 {
		msg = msg[:300]
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%s refused the request: check the user name, password or API key", name)
	}
	return fmt.Errorf("%s returned HTTP %d: %s", name, resp.StatusCode, msg)
}

func getJSON(ctx context.Context, c *client, name, path string, out any) error {
	resp, err := c.do(ctx, http.MethodGet, path, nil, "")
	if err != nil {
		return fmt.Errorf("%s did not answer: %w", name, err)
	}
	b, err := readBody(resp, 16<<20)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return statusErr(name, resp, b)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s sent a reply that could not be read", name)
	}
	return nil
}

func postJSON(ctx context.Context, c *client, name, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, http.MethodPost, path, body, "application/json")
	if err != nil {
		return fmt.Errorf("%s did not answer: %w", name, err)
	}
	b, err := readBody(resp, maxImageBytes*2)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return statusErr(name, resp, b)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s sent a reply that could not be read", name)
	}
	return nil
}

func decodeB64Image(s string) ([]byte, error) {
	if i := strings.Index(s, ","); strings.HasPrefix(s, "data:") && i > 0 {
		s = s[i+1:]
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, errors.New("the image server sent an image that could not be decoded")
	}
	if len(b) == 0 {
		return nil, errors.New("the image server sent an empty image")
	}
	return b, nil
}

func contentTypeOf(b []byte) string {
	ct := http.DetectContentType(b)
	if i := strings.Index(ct, ";"); i > 0 {
		ct = ct[:i]
	}
	return ct
}

// ---------------------------------------------------------------- sdapi (AUTOMATIC1111 API), shared by A1111 and sd.cpp

type sdapiBackend struct {
	client *client
	plugin string
	name   string
}

type sdapiTxt2Img struct {
	Prompt         string  `json:"prompt"`
	NegativePrompt string  `json:"negative_prompt,omitempty"`
	Width          int     `json:"width"`
	Height         int     `json:"height"`
	Steps          int     `json:"steps,omitempty"`
	Seed           int64   `json:"seed"`
	CFGScale       float64 `json:"cfg_scale,omitempty"`
	BatchSize      int     `json:"batch_size"`
	Override       any     `json:"override_settings,omitempty"`
}

func (b *sdapiBackend) Plugin() string { return b.plugin }

func (b *sdapiBackend) Health(ctx context.Context) (Health, error) {
	var opts map[string]any
	if err := getJSON(ctx, b.client, b.name, "/sdapi/v1/options", &opts); err != nil {
		return Health{Detail: err.Error()}, err
	}
	return Health{OK: true}, nil
}

func (b *sdapiBackend) Models(ctx context.Context) ([]Model, error) {
	var list []struct {
		Title     string `json:"title"`
		ModelName string `json:"model_name"`
	}
	if err := getJSON(ctx, b.client, b.name, "/sdapi/v1/sd-models", &list); err != nil {
		return nil, err
	}
	out := make([]Model, 0, len(list))
	for _, m := range list {
		id := m.Title
		if id == "" {
			id = m.ModelName
		}
		out = append(out, Model{ID: id, Name: m.ModelName})
	}
	return out, nil
}

func (b *sdapiBackend) Generate(ctx context.Context, req Request) (Image, error) {
	if err := req.Normalize(); err != nil {
		return Image{}, err
	}
	in := sdapiTxt2Img{Prompt: req.Prompt, NegativePrompt: req.NegativePrompt, Width: req.Width, Height: req.Height,
		Steps: req.Steps, Seed: seedOr(req, -1), CFGScale: req.CFGScale, BatchSize: 1}
	if req.Model != "" && b.plugin == PluginA1111 {
		in.Override = map[string]any{"sd_model_checkpoint": req.Model}
	}
	var out struct {
		Images []string `json:"images"`
		Info   string   `json:"info"`
	}
	if err := postJSON(ctx, b.client, b.name, "/sdapi/v1/txt2img", in, &out); err != nil {
		return Image{}, err
	}
	if len(out.Images) == 0 {
		return Image{}, fmt.Errorf("%s returned no image", b.name)
	}
	data, err := decodeB64Image(out.Images[0])
	if err != nil {
		return Image{}, err
	}
	img := Image{Data: data, ContentType: contentTypeOf(data), Seed: seedOr(req, -1)}
	var info struct {
		Seed int64 `json:"seed"`
	}
	if out.Info != "" && json.Unmarshal([]byte(out.Info), &info) == nil && info.Seed != 0 {
		img.Seed = info.Seed
	}
	return img, nil
}

// ---------------------------------------------------------------- stable-diffusion.cpp

type sdcppBackend struct{ client *client }

func (b *sdcppBackend) sdapi() *sdapiBackend {
	return &sdapiBackend{client: b.client, plugin: PluginSDCpp, name: "stable-diffusion.cpp"}
}

func (b *sdcppBackend) Plugin() string { return PluginSDCpp }

// Health uses the native capabilities endpoint, falling back to the WebUI-compatible options.
func (b *sdcppBackend) Health(ctx context.Context) (Health, error) {
	var caps map[string]any
	if err := getJSON(ctx, b.client, "stable-diffusion.cpp", "/sdcpp/v1/capabilities", &caps); err == nil {
		h := Health{OK: true}
		if v, ok := caps["version"].(string); ok {
			h.Version = v
		}
		return h, nil
	}
	return b.sdapi().Health(ctx)
}

func (b *sdcppBackend) Models(ctx context.Context) ([]Model, error) {
	models, err := b.sdapi().Models(ctx)
	if err == nil && len(models) > 0 {
		return models, nil
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err2 := getJSON(ctx, b.client, "stable-diffusion.cpp", "/v1/models", &list); err2 != nil {
		return models, err
	}
	out := []Model{}
	for _, m := range list.Data {
		out = append(out, Model{ID: m.ID, Name: m.ID})
	}
	return out, nil
}

func (b *sdcppBackend) Generate(ctx context.Context, req Request) (Image, error) {
	return b.sdapi().Generate(ctx, req)
}

// ---------------------------------------------------------------- AUTOMATIC1111 / Forge / reForge

type a1111Backend struct{ client *client }

func (b *a1111Backend) sdapi() *sdapiBackend {
	return &sdapiBackend{client: b.client, plugin: PluginA1111, name: "AUTOMATIC1111"}
}
func (b *a1111Backend) Plugin() string { return PluginA1111 }
func (b *a1111Backend) Health(ctx context.Context) (Health, error) {
	return b.sdapi().Health(ctx)
}
func (b *a1111Backend) Models(ctx context.Context) ([]Model, error) { return b.sdapi().Models(ctx) }
func (b *a1111Backend) Generate(ctx context.Context, req Request) (Image, error) {
	return b.sdapi().Generate(ctx, req)
}
