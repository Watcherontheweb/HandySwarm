package chatwire

import "testing"

func TestPowerShellGetChildItemIsNotAnsweredWithListingHint(t *testing.T) {
	for _, argv := range [][]string{
		{"powershell", "-Command", "Get-ChildItem"},
		{"powershell.exe", "-NoProfile", "-Command", "Get-ChildItem"},
		{"pwsh", "-Command", "Get-ChildItem -Force"},
	} {
		if got := windowsListingCommand(argv); got != "" {
			t.Errorf("%v: got hint %q", argv, got)
		}
	}
	for _, argv := range [][]string{
		{"cmd", "/c", "dir"},
		{"cmd.exe", "/c", "dir"},
		{"ls"},
		{"powershell", "-Command", "ls"},
	} {
		if got := windowsListingCommand(argv); got != ListingHint {
			t.Errorf("%v: want listing hint, got %q", argv, got)
		}
	}
}
