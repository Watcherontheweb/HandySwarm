package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type Settings struct {
	Node struct {
		Binary      string `json:"binary"`
		Dist        string `json:"dist"`
		State       string `json:"state"`
		Socket      string `json:"socket"`
		SigningHost string `json:"signing_host"`
	} `json:"node"`
	DeviceTier     string `json:"device_tier"`
	BackgroundMode bool   `json:"background_mode"`
	QuitPolicy     string `json:"quit_policy"`
	StartHidden    bool   `json:"start_hidden"`
}

func validZipPath(p string) bool {
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
		return false
	}
	if strings.Contains(p, "\\") || strings.Contains(p, ":") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

func installPayload(payload []byte, dir, configPath string) error {
	if dir == "" {
		return errors.New("install dir required")
	}
	if configPath == "" {
		return errors.New("config path required")
	}
	if !filepath.IsAbs(dir) {
		return errors.New("install dir must be absolute")
	}

	r := bytes.NewReader(payload)
	z, err := zip.NewReader(r, int64(len(payload)))
	if err != nil {
		return err
	}

	for _, f := range z.File {
		if f.Name == "" {
			continue
		}
		if !validZipPath(f.Name) {
			return fmt.Errorf("invalid zip path %q", f.Name)
		}
		if strings.HasSuffix(f.Name, "/") {
			if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(f.Name)), 0o755); err != nil {
				return err
			}
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(f.Name))
		if err := extractFile(f, dst); err != nil {
			return err
		}
	}

	if _, err := os.Lstat(configPath); err == nil {
		return nil // preserve existing settings
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		return err
	}

	s := Settings{
		Node: struct {
			Binary      string `json:"binary"`
			Dist        string `json:"dist"`
			State       string `json:"state"`
			Socket      string `json:"socket"`
			SigningHost string `json:"signing_host"`
		}{
			Binary:      filepath.Join(dir, "handyswarm-engine.exe"),
			Dist:        filepath.Join(dir, "dist"),
			State:       filepath.Join(filepath.Dir(configPath), "node-state"),
			Socket:      filepath.Join(filepath.Dir(configPath), "node-state", "run", "node.sock"),
			SigningHost: "localhost",
		},
		DeviceTier:     "personal",
		BackgroundMode: false,
		QuitPolicy:     "allowed",
		StartHidden:    false,
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	b = append(b, '\n')

	f, err := os.OpenFile(configPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	f.Close()
	return nil
}

func extractFile(f *zip.File, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	src, err := f.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, src)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
