//go:build windows

package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// closeRunningScript asks a running HandySwarm started from the install
// folder to close, then stops it if it is still running after 10 seconds.
// The install folder is passed in HS_INSTALL_DIR.
const closeRunningScript = `$ErrorActionPreference = 'SilentlyContinue'
$dir = $env:HS_INSTALL_DIR
if (-not $dir) { exit 0 }
$dir = [IO.Path]::GetFullPath($dir).TrimEnd('\')
function Ours { Get-Process | Where-Object { try { $p = $_.Path; $p -and ([IO.Path]::GetDirectoryName($p).TrimEnd('\') -ieq $dir) -and ($_.ProcessName -ieq 'HandySwarm' -or $_.ProcessName -ieq 'handyswarm-engine') } catch { $false } } }
if (@(Ours).Count -eq 0) { exit 0 }
foreach ($p in @(Ours)) { if ($p.ProcessName -ieq 'HandySwarm') { [void]$p.CloseMainWindow() } }
for ($i = 0; $i -lt 20; $i++) { Start-Sleep -Milliseconds 500; if (@(Ours).Count -eq 0) { exit 0 } }
foreach ($p in @(Ours)) { Stop-Process -Id $p.Id -Force }
Start-Sleep -Milliseconds 800
if (@(Ours).Count -eq 0) { exit 0 }
exit 1
`

func encodedCommand(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 0, len(u)*2)
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return base64.StdEncoding.EncodeToString(b)
}

// closeRunningApp closes HandySwarm if it is running from dir.
func closeRunningApp(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, "HandySwarm.exe")); err != nil {
		return nil
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	ps := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	env := append(os.Environ(), "HS_INSTALL_DIR="+strings.TrimRight(dir, `\`))
	if err := hiddenRun(env, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-EncodedCommand", encodedCommand(closeRunningScript)); err != nil {
		return fmt.Errorf("HandySwarm is still running from %s and could not be closed. Quit it and run the installer again", dir)
	}
	return nil
}
