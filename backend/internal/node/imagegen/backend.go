// Package imagegen makes pictures for HandySwarm through pluggable image
// backends. The router only talks to the Backend interface, so a new image
// server is added by writing one Backend and registering its plugin.
//
// Built-in plugins:
//   - stable-diffusion.cpp (sd-server): the default. HandySwarm can download
//     the official prebuilt release and a model, and start and stop the server.
//   - ComfyUI: connects to an existing install (HTTP API, port 8188).
//   - AUTOMATIC1111 / Forge / reForge: connects to an existing install
//     (WebUI API, port 7860).
//   - InvokeAI: connects to an existing install (REST API, port 9090).
package imagegen

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Capability is the worker capability slug for image generation. The job
// splitter's prefilter already detects it in objectives.
const Capability = "image_gen"

// Plugin ids.
const (
	PluginSDCpp    = "sdcpp"
	PluginComfyUI  = "comfyui"
	PluginA1111    = "a1111"
	PluginInvokeAI = "invokeai"
)

// Request is one text-to-image request, independent of the backend.
type Request struct {
	Quality        string  `json:"image_quality,omitempty"`
	Prompt         string  `json:"prompt"`
	NegativePrompt string  `json:"negative_prompt,omitempty"`
	Width          int     `json:"width,omitempty"`
	Height         int     `json:"height,omitempty"`
	Steps          int     `json:"steps,omitempty"`
	Seed           *int64  `json:"seed,omitempty"`
	CFGScale       float64 `json:"cfg_scale,omitempty"`
	Model          string  `json:"model,omitempty"`
}

// Image is one generated picture.
type Image struct {
	Data        []byte `json:"-"`
	ContentType string `json:"content_type"`
	Seed        int64  `json:"seed,omitempty"`
}

// Model is one model a backend can use.
type Model struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Health is a backend's health check result.
type Health struct {
	OK      bool   `json:"ok"`
	Detail  string `json:"detail,omitempty"`
	Version string `json:"version,omitempty"`
}

// Backend is the common image-backend interface. Every image plugin
// implements it; the router never calls a specific server's API.
type Backend interface {
	// Plugin returns the plugin id that created this backend.
	Plugin() string
	// Health checks that the server answers and is an image server of this kind.
	Health(ctx context.Context) (Health, error)
	// Models lists the models the server offers. It may be empty when the
	// server has one fixed model.
	Models(ctx context.Context) ([]Model, error)
	// Generate makes one image. It blocks until the image is ready or ctx ends.
	Generate(ctx context.Context, req Request) (Image, error)
}

// Config describes one configured image backend.
type Config struct {
	Plugin   string `json:"plugin"`
	URL      string `json:"url"`
	APIKey   string `json:"api_key,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// Workflow is an optional ComfyUI API-format workflow template.
	Workflow string `json:"workflow,omitempty"`
}

// Plugin describes one image backend option shown to the user.
type Plugin struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	License     string `json:"license"`
	Description string `json:"description"`
	DefaultURL  string `json:"default_url"`
	DefaultPort int    `json:"default_port"`
	// Managed is true when HandySwarm can download and run the server itself.
	Managed bool `json:"managed"`
	// Default is true for the built-in default plugin.
	Default bool                                      `json:"default"`
	New     func(cfg Config, hc *http.Client) Backend `json:"-"`
}

var plugins = []Plugin{
	{ID: PluginSDCpp, Name: "stable-diffusion.cpp", License: "MIT", DefaultURL: "http://127.0.0.1:8368", DefaultPort: 8368, Managed: true, Default: true,
		Description: "The built-in default. HandySwarm can download the official prebuilt stable-diffusion.cpp server and a model, then start and stop it. You can also connect to an sd-server you started yourself.",
		New:         func(c Config, hc *http.Client) Backend { return &sdcppBackend{client: newClient(c, hc)} }},
	{ID: PluginComfyUI, Name: "ComfyUI", License: "GPL-3.0", DefaultURL: "http://127.0.0.1:8188", DefaultPort: 8188,
		Description: "Connects to a ComfyUI you already run. Uses a basic text-to-image workflow, or your own workflow in API format.",
		New: func(c Config, hc *http.Client) Backend {
			return &comfyBackend{client: newClient(c, hc), workflow: c.Workflow}
		}},
	{ID: PluginA1111, Name: "AUTOMATIC1111 / Forge / reForge", License: "AGPL-3.0", DefaultURL: "http://127.0.0.1:7860", DefaultPort: 7860,
		Description: "Connects to an AUTOMATIC1111 WebUI, Forge or reForge you already run (start it with --api).",
		New:         func(c Config, hc *http.Client) Backend { return &a1111Backend{client: newClient(c, hc)} }},
	{ID: PluginInvokeAI, Name: "InvokeAI", License: "Apache-2.0", DefaultURL: "http://127.0.0.1:9090", DefaultPort: 9090,
		Description: "Connects to an InvokeAI you already run.",
		New:         func(c Config, hc *http.Client) Backend { return &invokeBackend{client: newClient(c, hc)} }},
}

// Plugins returns the image backend options, default first.
func Plugins() []Plugin {
	out := make([]Plugin, len(plugins))
	copy(out, plugins)
	return out
}

// LookupPlugin returns the plugin with id.
func LookupPlugin(id string) (Plugin, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	switch id {
	case "stable-diffusion.cpp", "sd.cpp", "sd-cpp", "sd-server", "sdcpp":
		id = PluginSDCpp
	case "comfy", "comfyui":
		id = PluginComfyUI
	case "automatic1111", "a1111", "forge", "reforge", "sd-webui", "webui":
		id = PluginA1111
	case "invoke", "invokeai":
		id = PluginInvokeAI
	}
	for _, p := range plugins {
		if p.ID == id {
			return p, true
		}
	}
	return Plugin{}, false
}

// NewBackend builds the backend for cfg.
func NewBackend(cfg Config, hc *http.Client) (Backend, error) {
	p, ok := LookupPlugin(cfg.Plugin)
	if !ok {
		return nil, fmt.Errorf("unknown image backend %q", cfg.Plugin)
	}
	if cfg.URL == "" {
		cfg.URL = p.DefaultURL
	}
	if err := ValidateURL(cfg.URL); err != nil {
		return nil, err
	}
	return p.New(cfg, hc), nil
}

// ValidateURL accepts http(s) URLs on this computer or the local network.
func ValidateURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("Enter the image server address, such as http://127.0.0.1:8368")
	}
	if u.User != nil {
		return errors.New("Put the user name and password in their own fields, not in the address")
	}
	host := u.Hostname()
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// A local network name is fine; public names are not needed for image servers.
		if strings.Contains(host, ".") && !strings.HasSuffix(host, ".local") && !strings.HasSuffix(host, ".lan") {
			return errors.New("Image servers must be on this computer or your local network")
		}
		return nil
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return nil
	}
	return errors.New("Image servers must be on this computer or your local network")
}

// Normalize fills defaults and clamps sizes to safe values.
func (r *Request) Normalize() error {
	r.Prompt = strings.TrimSpace(r.Prompt)
	if r.Prompt == "" {
		return errors.New("Describe the image to make")
	}
	if len(r.Prompt) > 4000 || len(r.NegativePrompt) > 4000 {
		return errors.New("The prompt is too long")
	}
	if r.Width == 0 {
		r.Width = 512
	}
	if r.Height == 0 {
		r.Height = 512
	}
	for _, v := range []int{r.Width, r.Height} {
		if v < 128 || v > 2048 || v%8 != 0 {
			return errors.New("Image size must be between 128 and 2048 pixels, in steps of 8")
		}
	}
	if r.Steps < 0 || r.Steps > 150 {
		return errors.New("Steps must be between 1 and 150")
	}
	return nil
}

func seedOr(r Request, def int64) int64 {
	if r.Seed == nil {
		return def
	}
	return *r.Seed
}

// ---------------------------------------------------------------- HTTP client

type client struct {
	cfg Config
	hc  *http.Client
}

func newClient(cfg Config, hc *http.Client) *client {
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Minute}
	}
	cfg.URL = strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	return &client{cfg: cfg, hc: hc}
}

func (c *client) do(ctx context.Context, method, path string, body []byte, contentType string) (*http.Response, error) {
	var rd *strings.Reader
	if body != nil {
		rd = strings.NewReader(string(body))
	} else {
		rd = strings.NewReader("")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.URL+path, rd)
	if err != nil {
		return nil, err
	}
	if body == nil {
		req.Body = http.NoBody
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}
	if c.cfg.Username != "" || c.cfg.Password != "" {
		req.SetBasicAuth(c.cfg.Username, c.cfg.Password)
	}
	return c.hc.Do(req)
}
