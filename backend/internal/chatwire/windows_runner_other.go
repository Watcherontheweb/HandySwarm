//go:build !windows

package chatwire

func newWindowsRunner() CommandRunner {
	return unavailableRunner{reason: "windows_sandbox_not_installed"}
}
