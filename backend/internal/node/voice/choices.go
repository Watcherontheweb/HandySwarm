package voice

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Choice is one voice a bot can be given.
type Choice struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source"` // catalog, server, byo or local
}

// ChoicesResponse is returned by GET /v1/voice/choices.
type ChoicesResponse struct {
	Default          string   `json:"default"`
	ServerConfigured bool     `json:"server_configured"`
	ServerVoices     string   `json:"server_voices"` // listed, unavailable or none
	Voices           []Choice `json:"voices"`
	LocalFiles       []Choice `json:"local_files"`
}

// LocalVoice is a voice or reference audio file the user picked on this computer.
type LocalVoice struct {
	Path string `json:"path"`
	Name string `json:"name"`
}

var localVoiceExts = map[string]bool{
	".onnx": true, ".bin": true, ".pt": true, ".pth": true, ".safetensors": true, ".gguf": true,
	".wav": true, ".mp3": true, ".ogg": true, ".flac": true, ".m4a": true, ".opus": true, ".json": true,
}

// LocalVoiceExtOK reports whether a file name looks like a voice model or reference audio file.
func LocalVoiceExtOK(name string) bool {
	return localVoiceExts[strings.ToLower(filepath.Ext(name))]
}

func localVoicesPath(dir string) string { return filepath.Join(dir, "local-voices.json") }

// LoadLocalVoices returns the saved local voice files.
func LoadLocalVoices(dir string) []LocalVoice {
	if dir == "" {
		return []LocalVoice{}
	}
	raw, err := os.ReadFile(localVoicesPath(dir))
	if err != nil {
		return []LocalVoice{}
	}
	var out []LocalVoice
	if json.Unmarshal(raw, &out) != nil || out == nil {
		return []LocalVoice{}
	}
	return out
}

func saveLocalVoices(dir string, list []LocalVoice) error {
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "local-voices-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, localVoicesPath(dir))
}

// AddLocalVoicePath records an existing file on this computer.
func AddLocalVoicePath(dir, path string) (LocalVoice, error) {
	path = strings.TrimSpace(path)
	if dir == "" || path == "" || !filepath.IsAbs(path) {
		return LocalVoice{}, errors.New("voice: choose a file on this computer")
	}
	path = filepath.Clean(path)
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return LocalVoice{}, errors.New("voice: that file was not found")
	}
	if !LocalVoiceExtOK(path) {
		return LocalVoice{}, errors.New("voice: choose a voice model or audio file")
	}
	return rememberLocalVoice(dir, LocalVoice{Path: path, Name: filepath.Base(path)})
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._ -]+`)

// SaveLocalVoiceCopy stores an uploaded voice file in the node's voice folder and records it.
func SaveLocalVoiceCopy(dir, name string, data []byte) (LocalVoice, error) {
	if dir == "" {
		return LocalVoice{}, errors.New("voice: no voice folder")
	}
	name = unsafeName.ReplaceAllString(filepath.Base(strings.TrimSpace(name)), "_")
	if name == "" || name == "." || !LocalVoiceExtOK(name) {
		return LocalVoice{}, errors.New("voice: choose a voice model or audio file")
	}
	if len(data) == 0 {
		return LocalVoice{}, errors.New("voice: the file is empty")
	}
	folder := filepath.Join(dir, "local-voices")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return LocalVoice{}, err
	}
	dst := filepath.Join(folder, name)
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		return LocalVoice{}, err
	}
	return rememberLocalVoice(dir, LocalVoice{Path: dst, Name: name})
}

func rememberLocalVoice(dir string, lv LocalVoice) (LocalVoice, error) {
	list := LoadLocalVoices(dir)
	for _, x := range list {
		if x.Path == lv.Path {
			return x, nil
		}
	}
	list = append(list, lv)
	return lv, saveLocalVoices(dir, list)
}

// ListServerVoices asks a configured OpenAI-compatible voice server which voices it has.
// It tries the common listing paths and accepts a few common response shapes.
func (c *Client) ListServerVoices(ctx context.Context, cfg Config) ([]Choice, error) {
	if strings.TrimSpace(cfg.TTSEndpoint) == "" {
		return nil, nil
	}
	var lastErr error
	for _, p := range []string{"/v1/audio/voices", "/v1/voices", "/voices"} {
		u, err := resolveEndpoint(cfg.TTSEndpoint, p, cfg.AllowedEndpoints)
		if err != nil {
			return nil, err
		}
		reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
		if err != nil {
			cancel()
			return nil, err
		}
		applyBYOHeaders(req.Header, cfg.BYOHeaders)
		resp, err := c.hardenedHTTPClient(u, cfg.AllowedEndpoints).Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode != http.StatusOK {
			lastErr = errors.New("voice: server voice list unavailable")
			continue
		}
		if list := parseVoiceList(body); len(list) > 0 {
			return list, nil
		}
	}
	return nil, lastErr
}

func parseVoiceList(body []byte) []Choice {
	var out []Choice
	add := func(id, name string) {
		id = strings.TrimSpace(id)
		if id == "" || len(id) > 200 {
			return
		}
		if strings.TrimSpace(name) == "" {
			name = id
		}
		for _, c := range out {
			if c.ID == id {
				return
			}
		}
		out = append(out, Choice{ID: id, Name: name, Source: "server"})
	}
	var top any
	if json.Unmarshal(body, &top) != nil {
		return nil
	}
	var items []any
	switch v := top.(type) {
	case []any:
		items = v
	case map[string]any:
		for _, k := range []string{"voices", "data", "models"} {
			if arr, ok := v[k].([]any); ok {
				items = arr
				break
			}
			if m, ok := v[k].(map[string]any); ok {
				keys := make([]string, 0, len(m))
				for id := range m {
					keys = append(keys, id)
				}
				sort.Strings(keys)
				for _, id := range keys {
					add(id, "")
				}
				return out
			}
		}
	}
	for _, it := range items {
		switch x := it.(type) {
		case string:
			add(x, "")
		case map[string]any:
			id, _ := x["id"].(string)
			if id == "" {
				id, _ = x["voice_id"].(string)
			}
			if id == "" {
				id, _ = x["name"].(string)
			}
			name, _ := x["name"].(string)
			add(id, name)
		}
	}
	return out
}
