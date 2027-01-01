package main

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path"
	"strings"
	"sync"
)

type imageModelClass struct {
	Image                bool   `json:"image,omitempty"`
	Kind                 string `json:"kind,omitempty"`
	Family               string `json:"image_family,omitempty"`
	ClassificationSource string `json:"classification_source,omitempty"`
}

func imageModelFormat(p string) string {
	ext := strings.ToLower(path.Ext(p))
	switch ext {
	case ".ckpt":
		return "CKPT"
	case ".pth":
		return "PTH"
	default:
		return ""
	}
}

type cacheKey struct {
	path  string
	size  int64
	mtime int64
}

var (
	classifyCacheMu sync.Mutex
	classifyCache   = make(map[cacheKey]imageModelClass)
)

func classifyImageModel(p string) imageModelClass {
	normalized := strings.ReplaceAll(p, "\\", "/")
	ext := strings.ToLower(path.Ext(normalized))

	// Cache by path+size+mtime
	var key cacheKey
	var fi os.FileInfo
	if st, err := os.Stat(normalized); err == nil {
		fi = st
		key = cacheKey{path: normalized, size: fi.Size(), mtime: fi.ModTime().UnixNano()}
		classifyCacheMu.Lock()
		if v, ok := classifyCache[key]; ok {
			classifyCacheMu.Unlock()
			return v
		}
		classifyCacheMu.Unlock()
	}

	var result imageModelClass
	switch ext {
	case ".safetensors":
		result = classifySafetensors(normalized)
		if !result.Image {
			result = classifyByPath(normalized)
		}
	case ".gguf":
		result = classifyGGUF(normalized)
		if !result.Image {
			// Known LLM GGUFs should not fall through to generic name heuristics
			// unless folder strongly indicates image use.
			if folderStrongImage(normalized) {
				result = classifyByPath(normalized)
			}
		}
	case ".ckpt", ".pth", ".bin":
		result = classifyByPath(normalized)
	default:
		result = imageModelClass{}
	}

	parts := strings.Split(strings.ToLower(normalized), "/")
	component := ""
	for i := len(parts) - 2; i > 0; i-- {
		if parts[i-1] != "models" {
			continue
		}
		switch parts[i] {
		case "clip", "clip_vision", "text_encoders":
			component = "Text encoder"
		case "loras", "lora", "lycoris":
			component = "LoRA"
		case "vae", "vae_approx":
			component = "VAE"
		case "controlnet":
			component = "ControlNet"
		case "upscale_models", "esrgan", "realesrgan", "swinir":
			component = "Upscaler"
		case "background_removal":
			component = "Image tool"
		}
		if component != "" {
			break
		}
	}
	if component != "" {
		switch strings.ToLower(path.Ext(normalized)) {
		case ".safetensors", ".gguf", ".ckpt", ".pth", ".bin":
			family := result.Family
			if family == "" {
				family = detectFamilyFromText(path.Base(normalized))
			}
			source := result.ClassificationSource
			if source == "" {
				source = "path"
			}
			result = makeClass(component, family, source)
		}
	}

	if fi != nil {
		classifyCacheMu.Lock()
		if len(classifyCache) >= 10000 {
			classifyCache = make(map[cacheKey]imageModelClass)
		}
		classifyCache[key] = result
		classifyCacheMu.Unlock()
	}
	return result
}

func folderStrongImage(p string) bool {
	lower := strings.ToLower(p)
	for _, seg := range []string{
		"/models/checkpoints/", "/models/diffusion_models/", "/models/unet/",
		"/models/vae/", "/models/vae_approx/", "/models/clip/", "/models/clip_vision/",
		"/models/text_encoders/", "/models/loras/", "/models/controlnet/",
		"/models/upscale_models/", "/models/embeddings/", "/models/background_removal/",
		"/models/stable-diffusion/", "/models/lora/", "/models/vae/", "/models/esrgan/",
		"/models/realesrgan/", "/models/controlnet/", "/embeddings/",
	} {
		if strings.Contains(lower, seg) {
			return true
		}
	}
	return false
}

func makeClass(kind, family, source string) imageModelClass {
	return imageModelClass{Image: true, Kind: kind, Family: family, ClassificationSource: source}
}

func detectFamilyFromText(text string) string {
	t := strings.ToLower(text)
	// Order matters: more specific first
	if strings.Contains(t, "flux.2") || strings.Contains(t, "flux2") || strings.Contains(t, "flux-2") || strings.Contains(t, "flux_2") {
		return "FLUX.2"
	}
	if strings.Contains(t, "qwen-image") || strings.Contains(t, "qwen_image") || strings.Contains(t, "qwenimage") {
		return "Qwen-Image"
	}
	if strings.Contains(t, "z-image") || strings.Contains(t, "z_image") || strings.Contains(t, "zimage") {
		return "Z-Image"
	}
	if strings.Contains(t, "sd3") || strings.Contains(t, "sd-3") || strings.Contains(t, "stable-diffusion-3") || strings.Contains(t, "stable_diffusion_3") {
		return "SD3"
	}
	if strings.Contains(t, "sdxl") || strings.Contains(t, "sd-xl") || strings.Contains(t, "stable-diffusion-xl") || strings.Contains(t, "stable_diffusion_xl") {
		return "SDXL"
	}
	if strings.Contains(t, "sd1.5") || strings.Contains(t, "sd-1.5") || strings.Contains(t, "sd15") || strings.Contains(t, "stable-diffusion-1.5") || strings.Contains(t, "stable_diffusion_1.5") || strings.Contains(t, "v1-5") || strings.Contains(t, "v1.5") {
		return "SD1.5"
	}
	if strings.Contains(t, "flux") {
		return "FLUX"
	}
	return ""
}

func detectFamilyFromArch(arch string) string {
	a := strings.ToLower(arch)
	switch {
	case strings.Contains(a, "flux2") || strings.Contains(a, "flux.2") || strings.Contains(a, "flux-2"):
		return "FLUX.2"
	case strings.Contains(a, "flux"):
		return "FLUX"
	case strings.Contains(a, "sd3"):
		return "SD3"
	case strings.Contains(a, "sdxl"):
		return "SDXL"
	case strings.Contains(a, "sd1") || strings.Contains(a, "sd_1"):
		return "SD1.5"
	case strings.Contains(a, "qwen-image") || strings.Contains(a, "qwen_image"):
		return "Qwen-Image"
	case strings.Contains(a, "z-image") || strings.Contains(a, "z_image"):
		return "Z-Image"
	default:
		return ""
	}
}

// ---------- Safetensors ----------

func classifySafetensors(p string) imageModelClass {
	f, err := os.Open(p)
	if err != nil {
		return imageModelClass{}
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return imageModelClass{}
	}
	var lenBuf [8]byte
	if _, err := io.ReadFull(f, lenBuf[:]); err != nil {
		return imageModelClass{}
	}
	headerLen := binary.LittleEndian.Uint64(lenBuf[:])
	if headerLen == 0 || headerLen > 16*1024*1024 || headerLen > uint64(fi.Size())-8 {
		return imageModelClass{}
	}
	header := make([]byte, headerLen)
	if _, err := io.ReadFull(f, header); err != nil {
		return imageModelClass{}
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(header, &raw); err != nil {
		return imageModelClass{}
	}
	var metadata map[string]string
	if m, ok := raw["__metadata__"]; ok {
		_ = json.Unmarshal(m, &metadata)
	}
	var names []string
	for k := range raw {
		if k == "__metadata__" {
			continue
		}
		names = append(names, k)
	}
	if len(names) == 0 {
		return imageModelClass{}
	}
	return classifyTensorNames(names, metadata, p, "safetensors-header")
}

func classifyTensorNames(names []string, metadata map[string]string, p, source string) imageModelClass {
	joined := strings.Join(names, "\n")
	lowerJoined := strings.ToLower(joined)
	family := detectFamilyFromText(path.Base(p))
	if family == "" {
		for _, k := range []string{"modelspec.architecture", "ss_base_model_version", "ss_sd_model_name", "modelspec.title"} {
			family = detectFamilyFromText(metadata[k])
			if family != "" {
				break
			}
		}
	}
	if family == "" {
		for _, seg := range strings.Split(p, "/") {
			if strings.HasPrefix(strings.ToLower(seg), "models--") {
				family = detectFamilyFromText(seg)
			}
		}
	}
	if family == "" {
		switch {
		case strings.Contains(lowerJoined, "double_stream_modulation_img."):
			family = "FLUX.2"
		case strings.Contains(lowerJoined, "double_blocks.") && strings.Contains(lowerJoined, "img_in"):
			family = "FLUX"
		case strings.Contains(lowerJoined, "joint_blocks."):
			family = "SD3"
		case strings.Contains(lowerJoined, "label_emb.") || strings.Contains(lowerJoined, "conditioner.embedders.1."):
			family = "SDXL"
		case strings.Contains(lowerJoined, "model.diffusion_model.") && strings.Contains(lowerJoined, "cond_stage_model."):
			family = "SD1.5"
		}
	}

	has := func(sub string) bool { return strings.Contains(lowerJoined, strings.ToLower(sub)) }

	// LoRA
	if has("lora_unet_") || has("lora_te_") || has("lora_a") || has("lora_b") {
		if family == "" && !has("lora_unet_") && !has("lora_te_") && !folderStrongImage(p) {
			return imageModelClass{}
		}
		return makeClass("LoRA", family, source)
	}
	// Upscaler
	if has("RRDB") || has("EDSR") || has("rrdb") || has("edsr") {
		return makeClass("Upscaler", family, source)
	}
	// ControlNet
	if has("control_model.") {
		return makeClass("ControlNet", family, source)
	}
	// Full image models
	if has("model.diffusion_model.") && (has("first_stage_model.") || has("cond_stage_model.") || has("conditioner.embedders.")) {
		return makeClass("Image model", family, source)
	}
	if (has("double_blocks.") || has("single_blocks.")) && has("img_in") {
		return makeClass("Image model", family, source)
	}
	if has("joint_blocks.") {
		return makeClass("Image model", family, source)
	}
	if has("label_emb") && has("conditioner.embedders.1") {
		return makeClass("Image model", family, source)
	}
	if has("model.diffusion_model.") {
		return makeClass("Image model", family, source)
	}
	// Standalone VAE
	if (has("decoder.up.") || has("decoder.conv_in") || has("encoder.down.")) && !has("diffusion_model.") && !has("double_blocks.") && !has("single_blocks.") && !has("joint_blocks.") {
		return makeClass("VAE", family, source)
	}
	// Text encoders
	if (has("text_model.encoder.layers") || has("encoder.block.")) && (family != "" || folderStrongImage(p)) {
		return makeClass("Text encoder", family, source)
	}
	if has("cond_stage_model.") && !has("diffusion_model.") && !has("double_blocks.") && !has("single_blocks.") && !has("joint_blocks.") {
		return makeClass("Text encoder", family, source)
	}
	// Diffusers VAE fallback: only decoder/encoder style keys, no diffusion keys
	if (has("decoder.") || has("encoder.")) && !has("diffusion_model.") && !has("double_blocks.") && !has("single_blocks.") && !has("joint_blocks.") && !has("cond_stage_model.") {
		// Require VAE-like structure
		if has("decoder.conv_in") || has("encoder.conv_in") || has("decoder.up.") || has("encoder.down.") {
			return makeClass("VAE", family, source)
		}
	}
	return imageModelClass{}
}

// ---------- GGUF ----------

type ggufReader struct {
	data []byte
	pos  int
}

func (r *ggufReader) readBytes(n int) ([]byte, bool) {
	if n < 0 || r.pos+n > len(r.data) {
		return nil, false
	}
	b := r.data[r.pos : r.pos+n]
	r.pos += n
	return b, true
}
func (r *ggufReader) u32() (uint32, bool) {
	b, ok := r.readBytes(4)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b), true
}
func (r *ggufReader) u64() (uint64, bool) {
	b, ok := r.readBytes(8)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint64(b), true
}
func (r *ggufReader) string() (string, bool) {
	n, ok := r.u64()
	if !ok || n > uint64(len(r.data)) {
		return "", false
	}
	b, ok := r.readBytes(int(n))
	if !ok {
		return "", false
	}
	return string(b), true
}

func ggufSkipValue(r *ggufReader, typ uint32) bool {
	switch typ {
	case 0, 1: // u8, i8
		_, ok := r.readBytes(1)
		return ok
	case 2, 3: // u16, i16
		_, ok := r.readBytes(2)
		return ok
	case 4, 5: // u32, i32
		_, ok := r.readBytes(4)
		return ok
	case 6: // f32
		_, ok := r.readBytes(4)
		return ok
	case 7: // bool
		_, ok := r.readBytes(1)
		return ok
	case 8: // string
		_, ok := r.string()
		return ok
	case 9: // array
		sub, ok := r.u32()
		if !ok {
			return false
		}
		count, ok := r.u64()
		if !ok {
			return false
		}
		for i := uint64(0); i < count; i++ {
			if !ggufSkipValue(r, sub) {
				return false
			}
		}
		return true
	case 10, 11: // u64, i64
		_, ok := r.readBytes(8)
		return ok
	case 12: // f64
		_, ok := r.readBytes(8)
		return ok
	default:
		return false
	}
}

func classifyGGUF(p string) imageModelClass {
	f, err := os.Open(p)
	if err != nil {
		return imageModelClass{}
	}
	defer f.Close()
	const limit = 4 * 1024 * 1024
	data, _ := io.ReadAll(io.LimitReader(f, int64(limit/32)))
	n := len(data)
	if n < 24 {
		return imageModelClass{}
	}
	data = data[:n]
	if string(data[:4]) != "GGUF" {
		return imageModelClass{}
	}
	r := &ggufReader{data: data, pos: 4}
	if _, ok := r.u32(); !ok {
		return imageModelClass{}
	} // version
	if _, ok := r.u64(); !ok {
		return imageModelClass{}
	} // tensor count
	kvCount, ok := r.u64()
	if !ok {
		return imageModelClass{}
	}

	arch, name, typ := "", "", ""
	for i := uint64(0); i < kvCount; i++ {
		key, ok := r.string()
		if !ok {
			return imageModelClass{}
		}
		t, ok := r.u32()
		if !ok {
			return imageModelClass{}
		}
		if t == 8 && (key == "general.architecture" || key == "general.name" || key == "general.type") {
			v, ok := r.string()
			if !ok {
				return imageModelClass{}
			}
			switch key {
			case "general.architecture":
				arch = v
			case "general.name":
				name = v
			case "general.type":
				typ = v
			}
		} else {
			if !ggufSkipValue(r, t) {
				break
			}
		}
	}
	if arch == "" && name == "" && typ == "" {
		return imageModelClass{}
	}
	lowerArch := strings.ToLower(arch)
	lowerName := strings.ToLower(name + " " + typ + " " + path.Base(p))

	// Known LLM architectures: not image models
	llmArchs := []string{"llama", "qwen2", "qwen3", "mistral", "gemma", "phi", "falcon", "bert", "gpt", "deepseek", "internlm", "baichuan", "yi", "stablelm", "mamba", "rwkv"}
	for _, a := range llmArchs {
		if strings.Contains(lowerArch, a) {
			return imageModelClass{}
		}
	}
	// Image architectures
	family := detectFamilyFromArch(arch)
	if family != "" {
		return makeClass("Image model", family, "gguf-header")
	}
	if strings.Contains(lowerArch, "sd1") || strings.Contains(lowerArch, "sdxl") || strings.Contains(lowerArch, "sd3") || strings.Contains(lowerArch, "flux") || strings.Contains(lowerArch, "qwen-image") || strings.Contains(lowerArch, "z-image") {
		return makeClass("Image model", family, "gguf-header")
	}
	if strings.Contains(lowerName, "lora") {
		return makeClass("LoRA", family, "gguf-header")
	}
	if strings.Contains(lowerName, "controlnet") {
		return makeClass("ControlNet", family, "gguf-header")
	}
	if strings.Contains(lowerName, "vae") {
		return makeClass("VAE", family, "gguf-header")
	}
	if strings.Contains(lowerName, "upscaler") || strings.Contains(lowerName, "esrgan") || strings.Contains(lowerName, "realesrgan") {
		return makeClass("Upscaler", family, "gguf-header")
	}
	return imageModelClass{}
}

// ---------- Path / folder fallback ----------

func classifyByPath(p string) imageModelClass {
	lower := strings.ToLower(p)
	base := strings.ToLower(path.Base(p))
	family := detectFamilyFromText(base)

	parts := strings.Split(lower, "/")

	// Hugging Face cache paths, with or without /hub/
	repoFamily := ""
	hasModelsRepo := false
	for _, seg := range parts {
		if strings.HasPrefix(seg, "models--") {
			hasModelsRepo = true
			repo := strings.TrimPrefix(seg, "models--")
			repo = strings.ReplaceAll(repo, "--", "/")
			if family == "" {
				repoFamily = detectFamilyFromText(repo)
			}
			break
		}
	}
	if family == "" && repoFamily != "" {
		family = repoFamily
	}

	if hasModelsRepo && strings.Contains(lower, "/snapshots/") {
		for i, seg := range parts {
			if seg == "snapshots" && i+2 < len(parts) {
				sub := parts[i+2]
				switch sub {
				case "transformer", "unet":
					if family != "" {
						return makeClass("Image model", family, "path")
					}
					return imageModelClass{}
				case "vae":
					if family != "" {
						return makeClass("VAE", family, "path")
					}
					return imageModelClass{}
				case "text_encoder", "text_encoder_2":
					if family != "" {
						return makeClass("Text encoder", family, "path")
					}
					return imageModelClass{}
				}
			}
		}
	}

	// Folder checks (case-insensitive, normalized slashes)
	type folderRule struct{ seg, kind string }
	rules := []folderRule{
		{"models/diffusion_models", "Image model"},
		{"models/unet", "Image model"},
		{"models/stable-diffusion", "Image model"},
		{"models/vae", "VAE"},
		{"models/vae_approx", "VAE"},
		{"models/clip", "Text encoder"},
		{"models/clip_vision", "Text encoder"},
		{"models/text_encoders", "Text encoder"},
		{"models/loras", "LoRA"},
		{"models/lora", "LoRA"},
		{"models/controlnet", "ControlNet"},
		{"models/upscale_models", "Upscaler"},
		{"models/esrgan", "Upscaler"},
		{"models/realesrgan", "Upscaler"},
	}
	for _, r := range rules {
		if strings.Contains(lower, "/"+r.seg+"/") || strings.HasSuffix(lower, "/"+r.seg) {
			return makeClass(r.kind, family, "path")
		}
	}

	// models/checkpoints is sometimes a generic training folder
	if strings.Contains(lower, "/models/checkpoints/") || strings.HasSuffix(lower, "/models/checkpoints") {
		if strings.Contains(lower, "comfy") || strings.Contains(lower, "fooocus") ||
			strings.Contains(lower, "stable-diffusion") || strings.Contains(lower, "webui") ||
			strings.Contains(lower, "forge") || strings.HasSuffix(lower, ".ckpt") || family != "" {
			return makeClass("Image model", family, "path")
		}
	}

	// A1111 embeddings only
	if strings.Contains(lower, "/models/embeddings/") || strings.HasSuffix(lower, "/models/embeddings") ||
		strings.Contains(lower, "/embeddings/") || strings.HasSuffix(lower, "/embeddings") {
		if strings.Contains(lower, "stable-diffusion") || strings.Contains(lower, "webui") ||
			strings.Contains(lower, "forge") || strings.Contains(lower, "fooocus") {
			return makeClass("Embedding", family, "path")
		}
	}

	// Filename heuristics
	if strings.HasPrefix(base, "taef1") || strings.HasPrefix(base, "taesd") || strings.HasPrefix(base, "taesdxl") {
		return makeClass("VAE", family, "path")
	}
	if strings.Contains(base, "controlnet") || strings.Contains(base, "control_net") {
		return makeClass("ControlNet", family, "path")
	}
	if strings.Contains(base, "esrgan") || strings.Contains(base, "realesrgan") || strings.Contains(base, "upscaler") || strings.Contains(base, "upscale") {
		return makeClass("Upscaler", family, "path")
	}
	if family != "" {
		if strings.Contains(base, "lora") {
			return makeClass("LoRA", family, "path")
		}
		if strings.Contains(base, "embedding") {
			return makeClass("Embedding", family, "path")
		}
		if strings.Contains(base, "vae") {
			return makeClass("VAE", family, "path")
		}
		if strings.Contains(base, "text_encoder") || strings.Contains(base, "text-encoder") || strings.Contains(base, "clip") || strings.Contains(base, "t5") {
			return makeClass("Text encoder", family, "path")
		}
		return makeClass("Image model", family, "path")
	}
	return imageModelClass{}
}
