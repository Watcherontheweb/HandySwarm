package keystore

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// ErrShortNeedle is returned when a needle is shorter than the minimum
// length, which keeps accidental matches out of the crash tests.
var ErrShortNeedle = errors.New("keystore: needle too short")

// minNeedle is the shortest accepted needle length.
const minNeedle = 8

// FindSecret walks every file under dir, including hidden files, temp files
// and sqlite -wal files, and returns the sorted paths of the files that
// contain any needle. Symlinks are not followed. Needles shorter than
// minNeedle bytes are an error.
func FindSecret(dir string, needles [][]byte) ([]string, error) {
	for _, n := range needles {
		if len(n) < minNeedle {
			return nil, ErrShortNeedle
		}
	}
	if len(needles) == 0 {
		return nil, nil
	}
	var hits []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, n := range needles {
			if bytes.Contains(data, n) {
				hits = append(hits, path)
				return nil
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(hits)
	return hits, nil
}
