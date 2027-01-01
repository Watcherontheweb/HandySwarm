//go:build darwin

package keystore

import (
	"os"
	"path/filepath"

	"skeinworks/shim/internal/node/fsperm"
)

// systemSymlinkTarget lists the root-level symlinks macOS itself creates.
// /tmp, /var and /etc are symlinks to /private/tmp, /private/var and
// /private/etc on every Mac. They are owned by root and cannot be replaced by
// an ordinary user, so a state directory under them is not a symlink attack.
var systemSymlinkTarget = map[string]string{
	"/tmp": "private/tmp",
	"/var": "private/var",
	"/etc": "private/etc",
}

// allowedSystemSymlink reports whether cur is one of those macOS system
// symlinks, is owned by root, and points exactly where macOS points it.
func allowedSystemSymlink(cur string) bool {
	want, ok := systemSymlinkTarget[cur]
	if !ok {
		return false
	}
	uid, err := fsperm.OwnerUID(cur)
	if err != nil || uid != 0 {
		return false
	}
	target, err := os.Readlink(cur)
	if err != nil {
		return false
	}
	if target == "/"+want {
		return true
	}
	return filepath.Clean(target) == want
}
