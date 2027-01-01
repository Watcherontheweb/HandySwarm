package lifecycle

import (
	"fmt"
	"html"
	"path/filepath"
	"strings"
)

// LoginArg is passed by every start-at-login entry so the app starts hidden
// in the tray and opens no window.
const LoginArg = "--tray"

// AutostartEntry is a start-at-login descriptor. Building one never touches
// the OS; installing is a separate, explicit step.
type AutostartEntry struct {
	OS string `json:"os"`
	// Kind is "file" (write Content to Path) or "registry" (set RegistryValue
	// of RegistryName under RegistryKey for the current user).
	Kind          string `json:"kind"`
	Path          string `json:"path,omitempty"`
	Content       string `json:"content,omitempty"`
	RegistryKey   string `json:"registry_key,omitempty"`
	RegistryName  string `json:"registry_name,omitempty"`
	RegistryValue string `json:"registry_value,omitempty"`
}

const autostartLabel = "org.skeinworks.desktop"

// autostartName is the Windows Run-key value name, which Windows shows in its
// startup apps list.
const autostartName = "HandySwarm"

// legacyAutostartName is the Run-key value name used before the rename.
const legacyAutostartName = "SkeinWorks"

// legacyLinuxAutostartFile is the Linux start-at-login file name used before
// the rename.
const legacyLinuxAutostartFile = "skeinworks-desktop.desktop"

// autostartDisplayName is the name people see for the start-at-login entry.
const autostartDisplayName = "HandySwarm"

// Autostart builds the start-at-login descriptor for goos ("darwin",
// "windows" or "linux"). home is the user's home directory (unused on
// Windows), exe is the absolute path of the desktop executable.
func Autostart(goos, home, exe string) (AutostartEntry, error) {
	if exe == "" {
		return AutostartEntry{}, fmt.Errorf("autostart: executable path is empty")
	}
	switch goos {
	case "darwin":
		content := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + autostartLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + html.EscapeString(exe) + `</string>
		<string>` + LoginArg + `</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
`
		return AutostartEntry{OS: goos, Kind: "file", Path: filepath.Join(home, "Library", "LaunchAgents", autostartLabel+".plist"), Content: content}, nil
	case "windows":
		return AutostartEntry{
			OS: goos, Kind: "registry",
			RegistryKey:   `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
			RegistryName:  autostartName,
			RegistryValue: "\"" + exe + "\" " + LoginArg,
		}, nil
	case "linux":
		content := "[Desktop Entry]\nType=Application\nName=" + autostartDisplayName + "\nComment=HandySwarm desktop app\nExec=" + desktopExecQuote(exe) + " " + LoginArg + "\nIcon=handyswarm\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
		return AutostartEntry{OS: goos, Kind: "file", Path: filepath.Join(home, ".config", "autostart", "handyswarm.desktop"), Content: content}, nil
	}
	return AutostartEntry{}, fmt.Errorf("autostart: unsupported OS %q", goos)
}

// desktopExecQuote quotes an executable path for a .desktop Exec line when
// it contains characters the desktop entry spec treats specially.
func desktopExecQuote(exe string) string {
	if !strings.ContainsAny(exe, special) {
		return exe
	}
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(exe); i++ {
		c := exe[i]
		if c == '"' || c == '$' || c == 0x60 || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}

var special = " \t\"'\\$" + string(rune(0x60))
