package initflow

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"skeinworks/shim/internal/node/keystore"
)

// Marker file names, all inside <state>/init/. A marker holds only public, non-secret facts (an id, a public key, a
// hash, or a single digit): never the seed, the words or the QR payload.
const (
	markerEmbeddedID              = "embedded.id"        // step 1 done: the embedded node id
	markerHousehold               = "household.id"       // the household id, made before the words are shown (public)
	markerSheetShown              = "sheet.shown"        // written (and synced) BEFORE the words are shown
	markerPendingCred             = "pending.cred"       // the step 5a credential record: its public key, in no log yet
	markerCommitting              = "genesis.committing" // written (and synced) BEFORE Commit acts: a commit may have happened
	markerCommitted               = "genesis.committed"  // step 6 done
	initDirName                   = "init"
	markerMode        os.FileMode = 0o600
	initDirMode       os.FileMode = 0o700
)

// markers is the set of marker files of one state directory, written through keystore.AtomicWrite (temp file, fsync,
// rename, fsync of the directory).
type markers struct {
	store *keystore.Store
	dir   string
}

// openMarkers creates <state>/init/ if needed (mode 0700) and opens it as a keystore directory.
func openMarkers(state *keystore.Store) (*markers, error) {
	dir := filepath.Join(state.Dir(), initDirName)
	if err := os.Mkdir(dir, initDirMode); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("initflow: init directory: %w", err)
	}
	if err := os.Chmod(dir, initDirMode); err != nil {
		return nil, fmt.Errorf("initflow: init directory: %w", err)
	}
	st, err := keystore.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("initflow: init directory: %w", err)
	}
	return &markers{store: st, dir: dir}, nil
}

func (m *markers) has(name string) (bool, error) {
	_, err := os.Lstat(filepath.Join(m.dir, name))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("initflow: marker %s: %w", name, err)
}

// write stores data under name and returns only once the file and its directory entry are on disk.
func (m *markers) write(name string, data []byte) error {
	if err := m.store.AtomicWrite(name, data, markerMode); err != nil {
		return fmt.Errorf("initflow: marker %s: %w", name, err)
	}
	return nil
}

// remove deletes a marker (no error if it is already gone) and syncs the directory.
func (m *markers) remove(name string) error {
	if err := os.Remove(filepath.Join(m.dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("initflow: marker %s: %w", name, err)
	}
	d, err := os.Open(m.dir)
	if err != nil {
		return fmt.Errorf("initflow: marker %s: %w", name, err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("initflow: marker %s: %w", name, err)
	}
	return nil
}
