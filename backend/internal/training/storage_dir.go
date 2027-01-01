package training

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Storage folder choice. The pointer file lives in the default folder so the
// choice survives restarts. Moving copies the data to the new folder and then
// switches over; the old folder is left in place (never deleted).

const storagePointerFile = "storage-location.json"

type storagePointer struct {
	Dir string `json:"dir"`
}

func readStoragePointer(defaultDir string) string {
	raw, err := os.ReadFile(filepath.Join(defaultDir, storagePointerFile))
	if err != nil {
		return ""
	}
	var p storagePointer
	if json.Unmarshal(raw, &p) != nil {
		return ""
	}
	d := strings.TrimSpace(p.Dir)
	if d == "" || !filepath.IsAbs(d) {
		return ""
	}
	if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
		return ""
	}
	return d
}

// UseSavedStorageDir switches the manager to the folder saved earlier, if any.
func (m *Manager) UseSavedStorageDir(defaultDir string) {
	if d := readStoragePointer(defaultDir); d != "" && d != m.dir {
		if nm, err := OpenManager(d); err == nil {
			m.mu.Lock()
			m.dir = d
			m.policy = nm.policy
			m.captures = nm.captures
			m.manifests = nm.manifests
			m.runs = nm.runs
			m.adapters = nm.adapters
			m.active = nm.active
			m.nextSeq = nm.nextSeq
			m.mu.Unlock()
		}
	}
}

// StorageDir returns the folder training data is kept in.
func (m *Manager) StorageDir() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dir
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == storagePointerFile {
			return nil
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
}

// MoveStorage copies all training data into newDir and keeps using newDir.
// defaultDir is where the pointer file is stored. The old folder is kept.
func (m *Manager) MoveStorage(defaultDir, newDir string) (string, error) {
	newDir = strings.TrimSpace(newDir)
	if newDir == "" || !filepath.IsAbs(newDir) || strings.ContainsAny(newDir, "\x00\n\r") {
		return "", errors.New("storage_dir_must_be_absolute")
	}
	newDir = filepath.Clean(newDir)
	m.mu.Lock()
	defer m.mu.Unlock()
	if newDir == m.dir {
		return m.dir, nil
	}
	if rel, err := filepath.Rel(m.dir, newDir); err == nil && !strings.HasPrefix(rel, "..") {
		return "", errors.New("storage_dir_inside_current")
	}
	if err := ensurePrivateDir(newDir); err != nil {
		return "", err
	}
	if err := copyTree(m.dir, newDir); err != nil {
		return "", err
	}
	raw, _ := json.Marshal(storagePointer{Dir: newDir})
	if err := writePrivateFileAtomic(filepath.Join(defaultDir, storagePointerFile), raw); err != nil {
		return "", err
	}
	m.dir = newDir
	m.policy.StorageDir = newDir
	_ = m.saveJSONLocked("policy.json", m.policy)
	return m.dir, nil
}

// ListFolders lists sub-folders of dir for the storage-folder picker.
func ListFolders(dir string) (string, []string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", nil, err
		}
		dir = home
	}
	if !filepath.IsAbs(dir) {
		return "", nil, errors.New("storage_dir_must_be_absolute")
	}
	dir = filepath.Clean(dir)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", nil, err
	}
	out := []string{}
	for _, e := range ents {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
		if len(out) >= 500 {
			break
		}
	}
	return dir, out, nil
}
