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

// DefaultComfyWorkflow is a basic text-to-image workflow in ComfyUI API format.
// Placeholders: %PROMPT%, %NEGATIVE%, %MODEL%, %WIDTH%, %HEIGHT%, %STEPS%, %SEED%, %CFG%.
const DefaultComfyWorkflow = `{
  "3": {"class_type": "KSampler", "inputs": {"seed": %SEED%, "steps": %STEPS%, "cfg": %CFG%, "sampler_name": "euler", "scheduler": "normal", "denoise": 1, "model": ["4", 0], "positive": ["6", 0], "negative": ["7", 0], "latent_image": ["5", 0]}},
  "4": {"class_type": "CheckpointLoaderSimple", "inputs": {"ckpt_name": "%MODEL%"}},
  "5": {"class_type": "EmptyLatentImage", "inputs": {"width": %WIDTH%, "height": %HEIGHT%, "batch_size": 1}},
  "6": {"class_type": "CLIPTextEncode", "inputs": {"text": "%PROMPT%", "clip": ["4", 1]}},
  "7": {"class_type": "CLIPTextEncode", "inputs": {"text": "%NEGATIVE%", "clip": ["4", 1]}},
  "8": {"class_type": "VAEDecode", "inputs": {"samples": ["3", 0], "vae": ["4", 2]}},
  "9": {"class_type": "SaveImage", "inputs": {"filename_prefix": "HandySwarm", "images": ["8", 0]}}
}`

type comfyBackend struct {
	client   *client
	workflow string
}

func (b *comfyBackend) Plugin() string { return PluginComfyUI }

func (b *comfyBackend) Health(ctx context.Context) (Health, error) {
	var stats struct {
		System struct {
			Version string `json:"comfyui_version"`
		} `json:"system"`
	}
	if err := getJSON(ctx, b.client, "ComfyUI", "/system_stats", &stats); err != nil {
		return Health{Detail: err.Error()}, err
	}
	return Health{OK: true, Version: stats.System.Version}, nil
}

func (b *comfyBackend) Models(ctx context.Context) ([]Model, error) {
	var list []string
	if err := getJSON(ctx, b.client, "ComfyUI", "/models/checkpoints", &list); err != nil {
		return nil, err
	}
	out := make([]Model, 0, len(list))
	for _, m := range list {
		out = append(out, Model{ID: m, Name: m})
	}
	return out, nil
}

// jsonString returns s escaped for the inside of a JSON string literal.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

func (b *comfyBackend) buildWorkflow(req Request, model string, seed int64) (json.RawMessage, error) {
	tpl := b.workflow
	if strings.TrimSpace(tpl) == "" {
		tpl = DefaultComfyWorkflow
	}
	steps := req.Steps
	if steps == 0 {
		steps = 20
	}
	cfg := req.CFGScale
	if cfg == 0 {
		cfg = 7
	}
	rep := strings.NewReplacer(
		"%PROMPT%", jsonString(req.Prompt),
		"%NEGATIVE%", jsonString(req.NegativePrompt),
		"%MODEL%", jsonString(model),
		"%WIDTH%", fmt.Sprint(req.Width),
		"%HEIGHT%", fmt.Sprint(req.Height),
		"%STEPS%", fmt.Sprint(steps),
		"%SEED%", fmt.Sprint(seed),
		"%CFG%", fmt.Sprint(cfg),
	)
	out := rep.Replace(tpl)
	if !json.Valid([]byte(out)) {
		return nil, errors.New("The ComfyUI workflow template is not valid JSON after filling in the prompt")
	}
	return json.RawMessage(out), nil
}

func (b *comfyBackend) Generate(ctx context.Context, req Request) (Image, error) {
	if err := req.Normalize(); err != nil {
		return Image{}, err
	}
	model := req.Model
	if model == "" {
		models, err := b.Models(ctx)
		if err != nil {
			return Image{}, err
		}
		if len(models) == 0 {
			return Image{}, errors.New("ComfyUI has no checkpoint models installed")
		}
		model = models[0].ID
	}
	seed := seedOr(req, time.Now().UnixNano()&0x7fffffff)
	wf, err := b.buildWorkflow(req, model, seed)
	if err != nil {
		return Image{}, err
	}
	var queued struct {
		PromptID string `json:"prompt_id"`
	}
	if err := postJSON(ctx, b.client, "ComfyUI", "/prompt", map[string]any{"prompt": wf, "client_id": "handyswarm"}, &queued); err != nil {
		return Image{}, err
	}
	if queued.PromptID == "" {
		return Image{}, errors.New("ComfyUI did not accept the image job")
	}
	type comfyImage struct {
		Filename  string `json:"filename"`
		Subfolder string `json:"subfolder"`
		Type      string `json:"type"`
	}
	for {
		var hist map[string]struct {
			Outputs map[string]struct {
				Images []comfyImage `json:"images"`
			} `json:"outputs"`
			Status struct {
				StatusStr string `json:"status_str"`
				Completed bool   `json:"completed"`
			} `json:"status"`
		}
		if err := getJSON(ctx, b.client, "ComfyUI", "/history/"+url.PathEscape(queued.PromptID), &hist); err != nil {
			return Image{}, err
		}
		if h, ok := hist[queued.PromptID]; ok {
			for _, o := range h.Outputs {
				for _, im := range o.Images {
					q := url.Values{"filename": {im.Filename}, "subfolder": {im.Subfolder}, "type": {im.Type}}
					resp, err := b.client.do(ctx, http.MethodGet, "/view?"+q.Encode(), nil, "")
					if err != nil {
						return Image{}, err
					}
					data, err := readBody(resp, maxImageBytes)
					if err != nil {
						return Image{}, err
					}
					if resp.StatusCode != http.StatusOK {
						return Image{}, statusErr("ComfyUI", resp, data)
					}
					return Image{Data: data, ContentType: contentTypeOf(data), Seed: seed}, nil
				}
			}
			if h.Status.StatusStr == "error" {
				return Image{}, errors.New("ComfyUI could not make the image; check its log")
			}
			if h.Status.Completed {
				return Image{}, errors.New("ComfyUI finished without an image")
			}
		}
		select {
		case <-ctx.Done():
			return Image{}, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}
