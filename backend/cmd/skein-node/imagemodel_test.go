package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestImagePathClassification(t *testing.T) {
	root := t.TempDir()
	cases := []struct{ folder, kind string }{
		{"checkpoints", "Image model"}, {"vae", "VAE"}, {"loras", "LoRA"},
		{"controlnet", "ControlNet"}, {"upscale_models", "Upscaler"}, {"text_encoders", "Text encoder"},
	}
	for _, c := range cases {
		p := filepath.Join(root, "ComfyUI", "models", c.folder, "sample.ckpt")
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("test"), 0644); err != nil {
			t.Fatal(err)
		}
		got := classifyImageModel(p)
		if !got.Image || got.Kind != c.kind {
			t.Errorf("%s: got %+v, want %s", c.folder, got, c.kind)
		}
	}
}

func writeImageTestFile(t *testing.T, p string, tensors []string, raw []byte) []byte {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if tensors != nil {
		h := map[string]any{}
		for _, name := range tensors {
			h[name] = map[string]any{"dtype": "F16", "shape": []int{1}, "data_offsets": []int{0, 2}}
		}
		b, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		raw = make([]byte, 8)
		binary.LittleEndian.PutUint64(raw, uint64(len(b)))
		raw = append(raw, b...)
		raw = append(raw, 0, 0)
	}
	if err := os.WriteFile(p, raw, 0644); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestImageModelScanAndHeaders(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	comfy := filepath.Join(root, "custom", "ComfyUI_windows_portable", "ComfyUI")
	if err := os.MkdirAll(filepath.Join(comfy, "comfy"), 0755); err != nil {
		t.Fatal(err)
	}
	writeImageTestFile(t, filepath.Join(comfy, "main.py"), nil, []byte("# test"))
	cases := []struct {
		path    string
		tensors []string
		kind    string
		family  string
	}{
		{"downloads/renamed.safetensors", []string{"double_blocks.0.img_attn.qkv.weight", "img_in.weight"}, "Image model", "FLUX"},
		{"downloads/flux-2-klein-4b.safetensors", []string{"double_blocks.0.weight", "img_in.weight"}, "Image model", "FLUX.2"},
		{"downloads/xl.safetensors", []string{"model.diffusion_model.input_blocks.0.weight", "model.diffusion_model.label_emb.0.0.weight", "first_stage_model.decoder.weight"}, "Image model", "SDXL"},
		{"downloads/sd.ckpt", nil, "Image model", "SD1.5"},
		{"cache/models--black-forest-labs--FLUX.1-dev/snapshots/rev/text_encoder_2/model.safetensors", []string{"generic.weight"}, "Text encoder", "FLUX"},
		{"stable-diffusion-webui/models/Stable-diffusion/legacy.ckpt", nil, "Image model", ""},
		{"Fooocus/models/checkpoints/sd3.5_medium.safetensors", []string{"joint_blocks.0.weight"}, "Image model", "SD3"},
		{"custom/ComfyUI_windows_portable/ComfyUI/models/loras/style.safetensors", []string{"lora_unet_down.lora_up.weight"}, "LoRA", ""},
		{"custom/ComfyUI_windows_portable/ComfyUI/models/upscale_models/RealESRGAN_x4.pth", nil, "Upscaler", ""},
		{"custom/ComfyUI_windows_portable/ComfyUI/models/vae/flux2-vae.safetensors", []string{"decoder.conv_in.weight"}, "VAE", "FLUX.2"},
		{"malformed.safetensors", nil, "", ""},
	}
	before := map[string][]byte{}
	for _, c := range cases {
		p := root
		for _, part := range splitImageTestPath(c.path) {
			p = filepath.Join(p, part)
		}
		if c.path == "downloads/sd.ckpt" {
			p = filepath.Join(root, "downloads", "v1-5-pruned.ckpt")
		}
		raw := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0}
		before[p] = writeImageTestFile(t, p, c.tensors, raw)
		got := classifyImageModel(p)
		if got.Kind != c.kind || got.Image != (c.kind != "") {
			t.Errorf("%s: got %+v, want kind %q", c.path, got, c.kind)
		}
		if c.family != "" && got.Family != c.family {
			t.Errorf("%s: family %q, want %q", c.path, got.Family, c.family)
		}
	}
	llm := filepath.Join(root, "llama.safetensors")
	writeImageTestFile(t, llm, []string{"model.layers.0.self_attn.q_proj.weight"}, nil)
	if got := classifyImageModel(llm); got.Image {
		t.Errorf("language model classified as image: %+v", got)
	}
	m := &modelFinder{}
	w := &findWalker{m: m, ctx: context.Background(), visited: map[string]bool{}, seen: map[string]bool{}}
	w.walk(root)
	if len(m.found) != len(cases)-1 {
		t.Errorf("found %d files, want %d: %+v", len(m.found), len(cases)-1, m.found)
	}
	foundEngine := false
	for _, e := range imageEngineInstalls() {
		if e.Engine == "comfyui" && sameFindPath(e.Path, comfy) {
			foundEngine = true
		}
	}
	if !foundEngine {
		t.Error("portable ComfyUI found during model scan was not listed by engine detection")
	}
	for p, want := range before {
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("file changed or moved: %s", p)
		}
	}
}

func splitImageTestPath(p string) []string {
	var out []string
	start := 0
	for i := 0; i < len(p); i++ {
		if p[i] == '/' {
			out = append(out, p[start:i])
			start = i + 1
		}
	}
	return append(out, p[start:])
}

func TestImageScanRealHeaders(t *testing.T) {
	root := os.Getenv("HANDYSWARM_IMAGE_SCAN_ROOT")
	if root == "" {
		t.Skip("no external scan fixture")
	}
	m := &modelFinder{}
	w := &findWalker{m: m, ctx: context.Background(), visited: map[string]bool{}, seen: map[string]bool{}}
	w.walk(root)
	for _, x := range m.found {
		t.Logf("%s | %s | %s | %s | %s | %d", x.Path, x.Type, x.Kind, x.Family, x.ClassificationSource, x.Size)
	}
	for _, e := range imageEngineInstalls() {
		t.Logf("engine: %s | %s | %s", e.Engine, e.Name, e.Path)
	}
	if len(m.found) == 0 {
		t.Fatal("no files found")
	}
}
