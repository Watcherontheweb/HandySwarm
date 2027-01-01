package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	cloudSetupPrefix = "/v1/setup/cloud"
	cloudSetupEngine = "cloud-setup"
	cloudSetupChatID = "cloud-setup-model"
)

type cloudProvider struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
}

var cloudProviders = []cloudProvider{
	{"xai", "xAI", "https://api.x.ai/v1"},
	{"openai", "OpenAI", "https://api.openai.com/v1"},
	{"openrouter", "OpenRouter", "https://openrouter.ai/api/v1"},
	{"google", "Google", "https://generativelanguage.googleapis.com/v1beta/openai"},
	{"custom", "OpenAI-compatible endpoint", ""},
}

type cloudConfig struct {
	Provider string `json:"provider"`
	Endpoint string `json:"endpoint"`
	Model    string `json:"model"`
	Key      string `json:"key"`
	Owner    string `json:"owner"`
	Member   bool   `json:"member"`
	Finished string `json:"finished,omitempty"`
}

type cloudCall struct {
	ID       string `json:"id"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type cloudPending struct {
	ID       string            `json:"id"`
	Tool     string            `json:"tool"`
	Summary  string            `json:"summary"`
	Args     map[string]string `json:"args"`
	Stage    string            `json:"stage"`
	Download any               `json:"download,omitempty"`
	File     string            `json:"file,omitempty"`
	call     cloudCall
}

type cloudEvent struct {
	Role string `json:"role"`
	Text string `json:"text"`
}

type cloudSetup struct {
	op         sync.Mutex
	mu         sync.Mutex
	messages   []map[string]any
	display    []cloudEvent
	queue      []cloudCall
	pending    *cloudPending
	pairs      map[string]string
	lastView   []byte
	needsReply bool
}

var cloudSetups sync.Map

func (m *modelWiring) cloud() *cloudSetup {
	v, _ := cloudSetups.LoadOrStore(m, &cloudSetup{pairs: map[string]string{}})
	return v.(*cloudSetup)
}

func cloudRandom() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func cloudAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".cloud-setup-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (m *modelWiring) cloudPaths() (string, string, error) {
	if m.dir == "" {
		return "", "", errors.New("No state directory is available to store the cloud connection.")
	}
	d := filepath.Dir(m.dir)
	return filepath.Join(d, "cloud-setup.enc"), filepath.Join(d, "cloud-setup.key"), nil
}

func cloudCipher(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (m *modelWiring) loadCloudConfig() (*cloudConfig, error) {
	c := m.cloud()
	c.mu.Lock()
	defer c.mu.Unlock()
	dataPath, keyPath, err := m.cloudPaths()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(dataPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("The saved cloud connection could not be read.")
	}
	bad := errors.New("The saved cloud connection could not be decrypted.")
	k, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, bad
	}
	k, err = unprotectCloudKey(k)
	if err != nil {
		return nil, bad
	}
	g, err := cloudCipher(k)
	if err != nil || len(data) < g.NonceSize() {
		return nil, bad
	}
	plain, err := g.Open(nil, data[:g.NonceSize()], data[g.NonceSize():], []byte("handyswarm-cloud-setup-v1"))
	if err != nil {
		return nil, bad
	}
	var cfg cloudConfig
	if json.Unmarshal(plain, &cfg) != nil {
		return nil, bad
	}
	return &cfg, nil
}

func (m *modelWiring) saveCloudConfig(cfg *cloudConfig) error {
	c := m.cloud()
	c.mu.Lock()
	defer c.mu.Unlock()
	dataPath, keyPath, err := m.cloudPaths()
	if err != nil {
		return err
	}
	if cfg == nil {
		for _, p := range []string{dataPath, keyPath} {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	if _, err := os.Stat(dataPath); err == nil {
		if old, e := os.ReadFile(keyPath); e == nil {
			if k, e := unprotectCloudKey(old); e == nil && len(k) == 32 {
				key = k
			}
		}
	}
	g, err := cloudCipher(key)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	protected, err := protectCloudKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dataPath), 0700); err != nil {
		return err
	}
	if err := cloudAtomic(keyPath, protected); err != nil {
		return err
	}
	return cloudAtomic(dataPath, g.Seal(nonce, nonce, plain, []byte("handyswarm-cloud-setup-v1")))
}

func cloudEndpoint(provider, custom string) (string, error) {
	for _, p := range cloudProviders {
		if p.ID != provider {
			continue
		}
		if provider != "custom" {
			return p.Endpoint, nil
		}
		u, err := url.Parse(strings.TrimSpace(custom))
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return "", errors.New("Enter a valid endpoint address, such as an HTTPS address ending in /v1.")
		}
		host := u.Hostname()
		ip := net.ParseIP(host)
		local := host == "localhost" || (ip != nil && ip.IsLoopback())
		if u.Scheme != "https" && !(u.Scheme == "http" && local) {
			return "", errors.New("Use HTTPS for a cloud endpoint. HTTP is allowed only on this computer.")
		}
		return strings.TrimRight(u.String(), "/"), nil
	}
	return "", errors.New("Choose a cloud provider.")
}

var cloudHTTP = &http.Client{
	Timeout: 90 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func cloudRedactValue(v any, key string) any {
	if key == "" {
		return v
	}
	switch x := v.(type) {
	case string:
		return strings.ReplaceAll(x, key, "[redacted]")
	case []any:
		for i := range x {
			x[i] = cloudRedactValue(x[i], key)
		}
	case map[string]any:
		for k := range x {
			x[k] = cloudRedactValue(x[k], key)
		}
	}
	return v
}

func cloudRedactJSON(b []byte, key string) []byte {
	if key == "" {
		return b
	}
	var v any
	if json.Unmarshal(b, &v) != nil {
		return b
	}
	out, _ := json.Marshal(cloudRedactValue(v, key))
	return out
}

func cloudRequest(ctx context.Context, cfg *cloudConfig, method, route string, payload any, out any) error {
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(cloudRedactJSON(b, cfg.Key))
	}
	req, err := http.NewRequestWithContext(ctx, method, cfg.Endpoint+route, body)
	if err != nil {
		return errors.New("The cloud endpoint address is not valid.")
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.Key != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Key)
	}
	resp, err := cloudHTTP.Do(req)
	if err != nil {
		return errors.New("Could not connect to the cloud endpoint.")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Some providers echo part of the API key in error bodies.
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			return fmt.Errorf("The cloud provider refused the API key (HTTP %d).", resp.StatusCode)
		}
		return fmt.Errorf("The cloud provider answered HTTP %d. Check the model name and that the model supports tool calls.", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return errors.New("Could not read the cloud provider's response.")
	}
	if err := json.Unmarshal(cloudRedactJSON(raw, cfg.Key), out); err != nil {
		return errors.New("The cloud provider returned an invalid response.")
	}
	return nil
}
