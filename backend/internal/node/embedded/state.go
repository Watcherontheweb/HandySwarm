package embedded

import (
	"fmt"
	"os"
	"path/filepath"

	"skeinworks/shim/internal/node/keystore"
)

const stateName = "tailnet"

// EnsureStateDir returns <stateDir>/tailnet, creating it 0700 if it is missing. It refuses (ErrUnsafeState) a
// symlink anywhere in the path, a path that is not a directory, group or other permission bits, and an owner
// other than the current user: the same rules the key store applies to the node's own state.
func EnsureStateDir(stateDir string) (string, error) {
	if stateDir == "" {
		return "", fmt.Errorf("%w: no state directory given", ErrUnsafeState)
	}
	p := filepath.Join(stateDir, stateName)
	if _, err := os.Lstat(p); os.IsNotExist(err) {
		if err := os.Mkdir(p, 0o700); err != nil {
			return "", fmt.Errorf("%w: cannot create it", ErrUnsafeState)
		}
		if err := os.Chmod(p, 0o700); err != nil {
			return "", fmt.Errorf("%w: cannot set its mode", ErrUnsafeState)
		}
	}
	st, err := keystore.Open(p)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsafeState, err)
	}
	return st.Dir(), nil
}
