package main

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var modelQuantRE = regexp.MustCompile("(?i)(IQ[0-9](_[A-Z0-9]+)*|Q[0-9](_[A-Z0-9]+)*|FP16|FP32|FP8|FP4|BF16|INT8|INT4|INT2|AWQ|GPTQ|MXFP4|NVFP4|[248]-?BIT)")
var modelParamRE = regexp.MustCompile("(?i)([0-9]+(\\.[0-9]+)?)(B|M)")

func addUniqueModel(list *[]string, v string) {
	for _, x := range *list {
		if strings.EqualFold(x, v) {
			return
		}
	}
	*list = append(*list, v)
}

func modelAlnum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func modelQuantizations(s string) []string {
	out := []string{}
	for _, loc := range modelQuantRE.FindAllStringIndex(s, -1) {
		if loc[0] > 0 && modelAlnum(s[loc[0]-1]) {
			continue
		}
		if loc[1] < len(s) && modelAlnum(s[loc[1]]) {
			continue
		}
		addUniqueModel(&out, strings.ToUpper(strings.ReplaceAll(s[loc[0]:loc[1]], "-", "")))
	}
	return out
}

func modelParamsFromName(name string) float64 {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	// Prefer an Ollama tag such as llama3:8b when it names a size.
	if i := strings.LastIndex(name, ":"); i >= 0 {
		if v := modelParamValue(name[i+1:]); v > 0 {
			return v
		}
		name = name[:i]
	}
	return modelParamValue(name)
}

func modelParamValue(s string) float64 {
	for _, loc := range modelParamRE.FindAllStringSubmatchIndex(s, -1) {
		if loc[0] > 0 {
			prev := s[loc[0]-1]
			if (modelAlnum(prev) && prev != 'x' && prev != 'X') || prev == '.' {
				continue
			}
		}
		if loc[1] < len(s) && modelAlnum(s[loc[1]]) {
			continue
		}
		n, _ := strconv.ParseFloat(s[loc[2]:loc[3]], 64)
		if strings.EqualFold(s[loc[6]:loc[7]], "m") {
			n /= 1000
		}
		if loc[0] > 1 && (s[loc[0]-1] == 'x' || s[loc[0]-1] == 'X') {
			j := loc[0] - 1
			k := j
			for k > 0 && s[k-1] >= '0' && s[k-1] <= '9' {
				k--
			}
			if mult, err := strconv.ParseFloat(s[k:j], 64); err == nil {
				n *= mult
			}
		}
		return n
	}
	return 0
}

type hfSearchFile struct {
	Filename string `json:"rfilename"`
}

func enrichHFResult(r *modelSearchResult, tags []string, files []hfSearchFile, created, modified string, safe json.RawMessage) {
	for _, t := range tags {
		l := strings.ToLower(t)
		switch l {
		case "gguf", "onnx", "mlx", "openvino":
			addUniqueModel(&r.Formats, strings.ToUpper(l))
		case "safetensors":
			addUniqueModel(&r.Formats, "Safetensors")
		case "awq", "gptq", "fp8", "fp16", "bf16", "fp32", "int8", "int4", "4-bit", "8-bit", "4bit", "8bit", "mxfp4", "nvfp4", "exl2":
			addUniqueModel(&r.Quantizations, strings.ToUpper(strings.ReplaceAll(l, "-", "")))
		}
		if strings.HasPrefix(l, "license:") {
			addUniqueModel(&r.Licenses, t[len("license:"):])
		}
	}
	for _, q := range modelQuantizations(filepath.Base(r.Name)) {
		addUniqueModel(&r.Quantizations, q)
	}
	for _, f := range files {
		base := filepath.Base(f.Filename)
		ext := strings.ToLower(filepath.Ext(base))
		switch ext {
		case ".gguf":
			addUniqueModel(&r.Formats, "GGUF")
		case ".safetensors":
			addUniqueModel(&r.Formats, "Safetensors")
		case ".onnx":
			addUniqueModel(&r.Formats, "ONNX")
		case ".bin", ".pth", ".pt":
			if strings.Contains(strings.ToLower(base), "tokenizer") || findModelType(base) == "" && ext == ".bin" {
				continue
			}
			addUniqueModel(&r.Formats, strings.ToUpper(ext[1:]))
		default:
			continue
		}
		for _, q := range modelQuantizations(strings.TrimSuffix(base, filepath.Ext(base))) {
			addUniqueModel(&r.Quantizations, q)
		}
	}
	if len(safe) > 0 {
		var s struct {
			Total         float64 `json:"total"`
			TotalFileSize int64   `json:"totalFileSize"`
		}
		if json.Unmarshal(safe, &s) == nil {
			if s.Total > 0 {
				r.ParamsB = s.Total / 1e9
			}
			r.SizeBytes = s.TotalFileSize
		}
	}
	if r.ParamsB == 0 {
		r.ParamsB = modelParamsFromName(r.Name)
	}
	r.Date = modified
	if r.Date == "" {
		r.Date = created
	}
	sort.Strings(r.Quantizations)
}
