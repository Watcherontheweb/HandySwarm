package modelname

import "strings"

// Display returns the name a person should see for a model: the file name
// without its folder and without a trailing .gguf. Names that are not file
// paths ("auto", "qwen2.5:1.5b", "org/model") are returned unchanged, except
// that a trailing .gguf is always dropped.
func Display(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return s
	}
	name := trimmed
	if isFilePath(trimmed) {
		cut := strings.TrimRight(trimmed, "/\\")
		if i := strings.LastIndexAny(cut, "/\\"); i >= 0 {
			name = cut[i+1:]
		}
	}
	if len(name) > 5 && strings.EqualFold(name[len(name)-5:], ".gguf") {
		name = name[:len(name)-5]
	}
	if name == "" {
		return trimmed
	}
	return name
}

func isFilePath(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "\\") || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, "./") {
		return true
	}
	if strings.Contains(s, "\\") {
		return true
	}
	if len(s) >= 3 && isLetter(s[0]) && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	// A relative path that names a model file, such as models/tiny.gguf.
	return strings.Contains(s, "/") && strings.Contains(strings.ToLower(s), ".gguf")
}

func isLetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// modelKeys are JSON keys whose string values name a model.
var modelKeys = map[string]bool{
	"model": true, "models": true, "model_name": true, "model_id": true,
	"modelId": true, "model_family": true, "worker": true, "pinned_model": true,
}

// ScrubJSON walks a decoded JSON value and cleans model names in place.
// Keys that carry a file location the app needs (path, file, model_path) are left alone.
func ScrubJSON(v any) {
	scrub(v, "")
}

func scrub(v any, key string) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if s, ok := child.(string); ok {
				if modelKeys[k] {
					x[k] = Display(s)
				}
				continue
			}
			scrub(child, k)
		}
	case []any:
		for i, child := range x {
			if s, ok := child.(string); ok {
				if modelKeys[key] {
					x[i] = Display(s)
				}
				continue
			}
			scrub(child, key)
		}
	}
}
