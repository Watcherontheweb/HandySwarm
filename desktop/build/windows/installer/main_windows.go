//go:build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

var version = "dev"

const payloadMagic = "HSINST01"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func readPayload() ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(exe)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	footer := make([]byte, 16)
	if st.Size() < int64(len(footer)) {
		return nil, errors.New("installer payload is missing")
	}
	if _, err := f.ReadAt(footer, st.Size()-int64(len(footer))); err != nil {
		return nil, err
	}
	if string(footer[8:]) != payloadMagic {
		return nil, errors.New("installer payload is missing")
	}
	var size uint64
	for i := 0; i < 8; i++ {
		size |= uint64(footer[i]) << (8 * i)
	}
	if size == 0 || size > uint64(st.Size()-16) {
		return nil, errors.New("installer payload is invalid")
	}
	data := make([]byte, int(size))
	_, err = f.ReadAt(data, st.Size()-16-int64(size))
	if err != nil && err != io.EOF {
		return nil, err
	}
	return data, err
}

func run() (err error) {
	silent := flag.Bool("silent", false, "suppress dialogs")
	dir := flag.String("dir", "", "install directory")
	test := flag.Bool("test", false, "isolated test; requires --silent and --dir")
	flag.Parse()
	if *test && (!*silent || *dir == "") {
		return errors.New("--test requires --silent and --dir")
	}
	defer func() {
		if err != nil && !*silent {
			messageBox("HandySwarm installation failed:\n"+err.Error(), 0x10)
		}
	}()
	if *dir == "" {
		local := os.Getenv("LOCALAPPDATA")
		if local == "" {
			return errors.New("LOCALAPPDATA is not set")
		}
		*dir = filepath.Join(local, "Programs", "HandySwarm")
	}
	*dir, err = filepath.Abs(*dir)
	if err != nil {
		return err
	}
	if !*silent {
		if messageBox("Install HandySwarm "+version+" for your user in\n"+*dir+"?", 0x04|0x20) != 6 {
			return nil
		}
	}
	var configPath string
	if *test {
		configPath = filepath.Join(*dir, "test-config", "SkeinWorks", "desktop.json")
	} else {
		configDir, e := os.UserConfigDir()
		if e != nil {
			return e
		}
		configPath = filepath.Join(configDir, "SkeinWorks", "desktop.json")
	}
	payload, err := readPayload()
	if err != nil {
		return err
	}
	if err = closeRunningApp(*dir); err != nil {
		return err
	}
	if err = installPayload(payload, *dir, configPath); err != nil {
		return err
	}
	exe := filepath.Join(*dir, "HandySwarm.exe")
	if !*test {
		appData := os.Getenv("APPDATA")
		if appData == "" {
			return errors.New("APPDATA is not set")
		}
		shortcut := filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "HandySwarm.lnk")
		if err = os.MkdirAll(filepath.Dir(shortcut), 0o755); err != nil {
			return err
		}
		script := "$ErrorActionPreference='Stop'; $w=New-Object -ComObject WScript.Shell; $s=$w.CreateShortcut($env:HS_SHORTCUT); $s.TargetPath=$env:HS_EXE; $s.WorkingDirectory=$env:HS_DIR; $s.Save()"
		if err = hiddenRun([]string{"HS_SHORTCUT=" + shortcut, "HS_EXE=" + exe, "HS_DIR=" + *dir}, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script); err != nil {
			return fmt.Errorf("create Start Menu shortcut: %w", err)
		}
		key := `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\HandySwarm`
		// Record the per-user installation for inventory. The application itself
		// remains per-user; no administrator rights are requested.
		for _, item := range [][2]string{
			{"DisplayName", "HandySwarm"},
			{"DisplayVersion", version},
			{"Publisher", "HandySwarm"},
			{"InstallLocation", *dir},
			{"DisplayIcon", exe},
		} {
			if err = hiddenRun(nil, "reg.exe", "add", key, "/v", item[0], "/t", "REG_SZ", "/d", item[1], "/f"); err != nil {
				return fmt.Errorf("register installation: %w", err)
			}
		}
	}
	if !*silent {
		messageBox("HandySwarm is installed in\n"+*dir, 0x40)
	}
	return nil
}

func hiddenRun(env []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, string(out))
	}
	return nil
}

func messageBox(text string, flags uintptr) uintptr {
	t, _ := syscall.UTF16PtrFromString(text)
	title, _ := syscall.UTF16PtrFromString("HandySwarm Setup")
	proc := syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(title)), flags)
	return r
}
