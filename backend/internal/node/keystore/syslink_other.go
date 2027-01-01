//go:build !darwin

package keystore

// allowedSystemSymlink is false off macOS: every symlink in the path is refused.
func allowedSystemSymlink(string) bool { return false }
