package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func sameModelName(a, b string) bool {
	clean := func(s string) string {
		s = strings.ToLower(filepath.Base(s))
		s = strings.TrimSuffix(s, ".gguf")
		return s
	}
	return clean(a) != "" && clean(a) == clean(b)
}

func hashFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// reuseExistingModel finds a model already on this computer before a new download.
// Match by SHA-256 when known, otherwise by file name and size.
// Caller holds f.mu.
func (f *modelFlow) reuseExistingModel(file modelDownloadFile) *modelDownload {
	wantSum := strings.ToLower(strings.TrimSpace(file.SHA256))
	var partial *modelDownload
	for _, old := range f.jobs {
		if old == nil || old.Status == "quarantined" {
			continue
		}
		sameHash := wantSum != "" && strings.EqualFold(old.SHA256, wantSum)
		sameNameSize := file.Size > 0 && old.Size == file.Size && (sameModelName(old.File, file.Name) || sameModelName(old.Name, file.Name))
		if !sameHash && !sameNameSize && !(old.URL == file.URL && old.URL != "") {
			continue
		}
		if old.Status == "verified" || old.Status == "local_registered" {
			path := f.final(old)
			if st, err := os.Lstat(path); err == nil && st.Mode().IsRegular() {
				old.Notice = "Already on this computer"
				return old
			}
		}
		if old.Status == "paused" || old.Status == "failed" || old.Status == "cancelled" || old.Status == "downloading" {
			if st, err := os.Lstat(f.partial(old)); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
				partial = old
			}
		}
	}
	if partial != nil {
		partial.Notice = "A partial download is already on this computer. Resume it instead of starting again."
		if partial.Status == "cancelled" || partial.Status == "failed" {
			partial.Status = "paused"
		}
		return partial
	}
	// Scanned folders: match name and size, then confirm hash when the source published one.
	fm := finderFor(f)
	fm.mu.Lock()
	found := append([]findResult{}, fm.found...)
	fm.mu.Unlock()
	for _, item := range found {
		if file.Size > 0 && item.Size != file.Size {
			continue
		}
		if !sameModelName(item.Name, file.Name) && !sameModelName(item.Path, file.Name) {
			continue
		}
		if wantSum != "" {
			if sum := hashFile(item.Path); sum != "" && !strings.EqualFold(sum, wantSum) {
				continue
			}
		}
		j := &modelDownload{
			ID: modelRandomID(), Name: item.Name, ModelID: "local:" + item.Name,
			File: filepath.Base(item.Path), Size: item.Size, Received: item.Size,
			SHA256: wantSum, Status: "verified", Source: "local", Route: "local",
			Notice: "Already on this computer", LocalPath: item.Path,
		}
		if wantSum == "" {
			j.SHA256 = hashFile(item.Path)
		}
		f.jobs[j.ID] = j
		_ = f.saveLocked()
		return j
	}
	return nil
}
