// Package privslice holds a private local test slice. A slice is never
// shipped and never shared (proposed default O18: each install keeps one;
// it may be built from the household's own past jobs, kept local).
package privslice

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Version is the on-disk format version of a saved slice.
const Version = 1

// dirPerm is the mode of the directory that holds a saved slice.
const dirPerm os.FileMode = 0o700

// filePerm is the mode of a saved slice file.
const filePerm os.FileMode = 0o600

var (
	// ErrNeedsSignedAdmin is returned by Build when any item comes from a
	// past job and the action was not signed by an admin.
	ErrNeedsSignedAdmin = errors.New("privslice: past-job items need a signed admin action")
	// ErrNeverShared is returned by Export: a private slice is never shared.
	ErrNeverShared = errors.New("privslice: a private slice is never shared")
	// ErrSymlink is returned when a save or load path passes through a
	// symlink; symlink paths are refused.
	ErrSymlink = errors.New("privslice: refusing a symlink path")
	// ErrBadVersion is returned by Load when the file version is unknown.
	ErrBadVersion = errors.New("privslice: unsupported slice version")
)

// Item is one test item in a private slice.
type Item struct {
	Category    string `json:"category"`
	Prompt      string `json:"prompt"`
	Expected    string `json:"expected"`
	FromPastJob bool   `json:"from_past_job"`
}

// Slice is a private local test slice.
type Slice struct {
	Items     []Item `json:"items"`
	CreatedBy string `json:"created_by"`
}

// Shareable always returns false: a private slice is never shared.
func (s Slice) Shareable() bool { return false }

// Build validates items and returns a slice. When any item comes from a
// past job, the action must be a signed admin action; otherwise Build
// refuses with ErrNeedsSignedAdmin.
func Build(items []Item, signed bool) (Slice, error) {
	for _, it := range items {
		if it.FromPastJob && !signed {
			return Slice{}, ErrNeedsSignedAdmin
		}
	}
	return Slice{Items: append([]Item(nil), items...), CreatedBy: "local"}, nil
}

// Export refuses: a private slice is never shared.
func (s Slice) Export() ([]byte, error) { return nil, ErrNeverShared }

// Compare returns the gap between a slice score and a suite score, the
// gap used by the cheat audit.
func Compare(sliceScore, suiteScore float64) float64 { return sliceScore - suiteScore }

type savedSlice struct {
	Version   int    `json:"version"`
	Items     []Item `json:"items"`
	CreatedBy string `json:"created_by"`
}

// Save writes the slice to path as a 0600 file inside a 0700 directory.
// Symlink paths are refused.
func (s Slice) Save(path string) error {
	if path == "" {
		return errors.New("privslice: no path given")
	}
	if err := refuseSymlinks(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("privslice: create directory: %w", err)
	}
	if err := os.Chmod(dir, dirPerm); err != nil {
		return fmt.Errorf("privslice: set directory mode: %w", err)
	}
	doc := savedSlice{Version: Version, Items: s.Items, CreatedBy: s.CreatedBy}
	raw, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("privslice: encode slice: %w", err)
	}
	tmp := path + ".tmp"
	if err := refuseSymlinks(tmp); err != nil {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, filePerm)
	if err != nil {
		return fmt.Errorf("privslice: create file: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return fmt.Errorf("privslice: write slice: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("privslice: close file: %w", err)
	}
	if err := os.Chmod(tmp, filePerm); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("privslice: set file mode: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("privslice: move slice into place: %w", err)
	}
	return nil
}

// Load reads a slice saved by Save. Symlink paths are refused.
func Load(path string) (Slice, error) {
	if path == "" {
		return Slice{}, errors.New("privslice: no path given")
	}
	if err := refuseSymlinks(path); err != nil {
		return Slice{}, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Slice{}, fmt.Errorf("privslice: read slice: %w", err)
	}
	var doc savedSlice
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Slice{}, fmt.Errorf("privslice: decode slice: %w", err)
	}
	if doc.Version != Version {
		return Slice{}, ErrBadVersion
	}
	return Slice{Items: append([]Item(nil), doc.Items...), CreatedBy: doc.CreatedBy}, nil
}

// refuseSymlinks returns ErrSymlink when path or any existing parent of
// path is a symlink.
func refuseSymlinks(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("privslice: resolve path: %w", err)
	}
	for {
		fi, err := os.Lstat(abs)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: %s", ErrSymlink, abs)
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("privslice: stat path: %w", err)
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return nil
		}
		abs = parent
	}
}
