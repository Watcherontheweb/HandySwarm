package imagegen

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type invokeBackend struct{ client *client }

func (b *invokeBackend) Plugin() string { return PluginInvokeAI }

func (b *invokeBackend) Health(ctx context.Context) (Health, error) {
	var v struct {
		Version string `json:"version"`
	}
	if err := getJSON(ctx, b.client, "InvokeAI", "/api/v1/app/version", &v); err != nil {
		return Health{Detail: err.Error()}, err
	}
	return Health{OK: true, Version: v.Version}, nil
}

type invokeModel struct {
	Key  string `json:"key"`
	Hash string `json:"hash"`
	Name string `json:"name"`
	Base string `json:"base"`
	Type string `json:"type"`
}

func (b *invokeBackend) records(ctx context.Context) ([]invokeModel, error) {
	var list struct {
		Models []invokeModel `json:"models"`
	}
	if err := getJSON(ctx, b.client, "InvokeAI", "/api/v2/models/", &list); err != nil {
		return nil, err
	}
	var out []invokeModel
	for _, m := range list.Models {
		if m.Type == "main" && (m.Base == "sd-1" || m.Base == "sd-2") {
			out = append(out, m)
		}
	}
	return out, nil
}

func (b *invokeBackend) Models(ctx context.Context) ([]Model, error) {
	recs, err := b.records(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Model, 0, len(recs))
	for _, m := range recs {
		out = append(out, Model{ID: m.Key, Name: m.Name})
	}
	return out, nil
}

// graph builds a basic SD 1.5 text-to-image graph.
func invokeGraph(m invokeModel, req Request, seed int64) map[string]any {
	ident := map[string]any{"key": m.Key, "hash": m.Hash, "name": m.Name, "base": m.Base, "type": m.Type}
	steps := req.Steps
	if steps == 0 {
		steps = 20
	}
	cfg := req.CFGScale
	if cfg == 0 {
		cfg = 7.5
	}
	edge := func(a, af, b, bf string) map[string]any {
		return map[string]any{"source": map[string]any{"node_id": a, "field": af}, "destination": map[string]any{"node_id": b, "field": bf}}
	}
	return map[string]any{
		"nodes": map[string]any{
			"model":   map[string]any{"id": "model", "type": "main_model_loader", "model": ident},
			"pos":     map[string]any{"id": "pos", "type": "compel", "prompt": req.Prompt},
			"neg":     map[string]any{"id": "neg", "type": "compel", "prompt": req.NegativePrompt},
			"noise":   map[string]any{"id": "noise", "type": "noise", "seed": seed, "width": req.Width, "height": req.Height},
			"denoise": map[string]any{"id": "denoise", "type": "denoise_latents", "steps": steps, "cfg_scale": cfg},
			"l2i":     map[string]any{"id": "l2i", "type": "l2i", "is_intermediate": false},
		},
		"edges": []any{
			edge("model", "unet", "denoise", "unet"),
			edge("model", "clip", "pos", "clip"),
			edge("model", "clip", "neg", "clip"),
			edge("model", "vae", "l2i", "vae"),
			edge("pos", "conditioning", "denoise", "positive_conditioning"),
			edge("neg", "conditioning", "denoise", "negative_conditioning"),
			edge("noise", "noise", "denoise", "noise"),
			edge("denoise", "latents", "l2i", "latents"),
		},
	}
}

// findImageName walks a session result for the first image_name.
func findImageName(v any) string {
	switch t := v.(type) {
	case map[string]any:
		if s, ok := t["image_name"].(string); ok && s != "" {
			return s
		}
		for _, k := range []string{"results", "image", "images"} {
			if c, ok := t[k]; ok {
				if s := findImageName(c); s != "" {
					return s
				}
			}
		}
		for _, c := range t {
			if s := findImageName(c); s != "" {
				return s
			}
		}
	case []any:
		for _, c := range t {
			if s := findImageName(c); s != "" {
				return s
			}
		}
	}
	return ""
}

func (b *invokeBackend) Generate(ctx context.Context, req Request) (Image, error) {
	if err := req.Normalize(); err != nil {
		return Image{}, err
	}
	recs, err := b.records(ctx)
	if err != nil {
		return Image{}, err
	}
	if len(recs) == 0 {
		return Image{}, errors.New("InvokeAI has no SD 1.5 or SD 2 main model installed")
	}
	m := recs[0]
	if req.Model != "" {
		found := false
		for _, r := range recs {
			if r.Key == req.Model || r.Name == req.Model {
				m, found = r, true
				break
			}
		}
		if !found {
			return Image{}, fmt.Errorf("InvokeAI has no model named %q", req.Model)
		}
	}
	seed := seedOr(req, time.Now().UnixNano()&0x7fffffff)
	var enq struct {
		ItemIDs []int `json:"item_ids"`
	}
	body := map[string]any{"batch": map[string]any{"graph": invokeGraph(m, req, seed), "runs": 1}}
	if err := postJSON(ctx, b.client, "InvokeAI", "/api/v1/queue/default/enqueue_batch", body, &enq); err != nil {
		return Image{}, err
	}
	if len(enq.ItemIDs) == 0 {
		return Image{}, errors.New("InvokeAI did not accept the image job")
	}
	item := enq.ItemIDs[0]
	for {
		var it map[string]any
		if err := getJSON(ctx, b.client, "InvokeAI", fmt.Sprintf("/api/v1/queue/default/i/%d", item), &it); err != nil {
			return Image{}, err
		}
		status, _ := it["status"].(string)
		switch status {
		case "completed":
			name := findImageName(it["session"])
			if name == "" {
				return Image{}, errors.New("InvokeAI finished without an image")
			}
			resp, err := b.client.do(ctx, http.MethodGet, "/api/v1/images/i/"+url.PathEscape(name)+"/full", nil, "")
			if err != nil {
				return Image{}, err
			}
			data, err := readBody(resp, maxImageBytes)
			if err != nil {
				return Image{}, err
			}
			if resp.StatusCode != http.StatusOK {
				return Image{}, statusErr("InvokeAI", resp, data)
			}
			return Image{Data: data, ContentType: contentTypeOf(data), Seed: seed}, nil
		case "failed", "canceled", "cancelled":
			msg, _ := it["error_message"].(string)
			return Image{}, fmt.Errorf("InvokeAI could not make the image: %s", strings.TrimSpace(msg))
		}
		select {
		case <-ctx.Done():
			return Image{}, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

var _ = json.Marshal
