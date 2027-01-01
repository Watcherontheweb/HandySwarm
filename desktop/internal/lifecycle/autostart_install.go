package lifecycle

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// RunKeyStore is the per-user Windows Run key, abstracted so the Windows
// install logic can be tested on any OS. Values are written under
// HKCU\Software\Microsoft\Windows\CurrentVersion\Run only (no admin rights).
type RunKeyStore interface {
	Get(name string) (value string, ok bool, err error)
	Set(name, value string) error
	Delete(name string) error
}

// AutostartEnv locates the current user's start-at-login entry. Every path is
// under the user's own profile, so installing never needs sudo or admin.
type AutostartEnv struct {
	GOOS string
	Home string
	// ConfigHome overrides the Linux XDG config directory (default
	// $XDG_CONFIG_HOME, else <Home>/.config).
	ConfigHome string
	Exe        string
	// RunKey is the Windows Run key. Nil uses the real HKCU key on Windows
	// and fails elsewhere.
	RunKey RunKeyStore
}

// AutostartManager installs, removes and checks the start-at-login entry.
type AutostartManager struct {
	env   AutostartEnv
	entry AutostartEntry
}

// NewAutostartManager prepares a manager without touching the OS.
func NewAutostartManager(env AutostartEnv) (*AutostartManager, error) {
	home := env.Home
	customConfig := ""
	if env.GOOS == "linux" {
		ch := env.ConfigHome
		if ch == "" {
			ch = os.Getenv("XDG_CONFIG_HOME")
		}
		if ch != "" {
			if !filepath.IsAbs(ch) {
				return nil, errors.New("autostart: config dir must be absolute")
			}
			customConfig = ch
		}
	}
	if env.GOOS != "windows" && home == "" && customConfig == "" {
		return nil, errors.New("autostart: home directory is empty")
	}
	e, err := Autostart(env.GOOS, home, env.Exe)
	if err != nil {
		return nil, err
	}
	if customConfig != "" {
		e.Path = filepath.Join(customConfig, "autostart", "handyswarm.desktop")
	}
	if env.GOOS == "windows" && env.RunKey == nil {
		env.RunKey = defaultRunKey()
	}
	return &AutostartManager{env: env, entry: e}, nil
}

// Entry returns the descriptor this manager installs.
func (m *AutostartManager) Entry() AutostartEntry { return m.entry }

func writeFileAtomic(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".skeinworks-autostart-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// Install creates or refreshes the start-at-login entry. It is idempotent.
func (m *AutostartManager) Install() error {
	if m.entry.Kind == "registry" {
		if m.env.RunKey == nil {
			return errors.New("autostart: no Run key store")
		}
		if err := m.env.RunKey.Set(m.entry.RegistryName, m.entry.RegistryValue); err != nil {
			return err
		}
		return m.dropLegacyRegistry()
	}
	if err := writeFileAtomic(m.entry.Path, m.entry.Content); err != nil {
		return err
	}
	return m.dropLegacyLinuxFile()
}

// dropLegacyRegistry removes a start-at-login entry saved under the old name,
// but only when it starts this same executable.
func (m *AutostartManager) dropLegacyRegistry() error {
	if m.entry.RegistryName == legacyAutostartName {
		return nil
	}
	v, ok, err := m.env.RunKey.Get(legacyAutostartName)
	if err != nil || !ok || v != m.entry.RegistryValue {
		return err
	}
	return m.env.RunKey.Delete(legacyAutostartName)
}

func (m *AutostartManager) legacyLinuxPath() string {
	if m.entry.Kind != "file" || filepath.Base(m.entry.Path) != "handyswarm.desktop" {
		return ""
	}
	return filepath.Join(filepath.Dir(m.entry.Path), legacyLinuxAutostartFile)
}

// exeMarker is the Exec line of this entry, used to recognise an old file
// that starts the same executable.
func (m *AutostartManager) exeMarker() string {
	for _, line := range strings.Split(m.entry.Content, "\n") {
		if strings.HasPrefix(line, "Exec=") {
			return strings.TrimSuffix(line, " "+LoginArg)
		}
	}
	return m.entry.Content
}

// dropLegacyLinuxFile removes the old Linux start-at-login file when it starts
// this same executable, so the app is not started twice.
func (m *AutostartManager) dropLegacyLinuxFile() error {
	legacy := m.legacyLinuxPath()
	if legacy == "" {
		return nil
	}
	b, err := os.ReadFile(legacy)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !strings.Contains(string(b), m.exeMarker()) {
		return err
	}
	return os.Remove(legacy)
}

// Remove deletes the start-at-login entry. Removing a missing entry is not
// an error.
func (m *AutostartManager) Remove() error {
	if m.entry.Kind == "registry" {
		if m.env.RunKey == nil {
			return errors.New("autostart: no Run key store")
		}
		if err := m.dropLegacyRegistry(); err != nil {
			return err
		}
		_, ok, err := m.env.RunKey.Get(m.entry.RegistryName)
		if err != nil || !ok {
			return err
		}
		return m.env.RunKey.Delete(m.entry.RegistryName)
	}
	if err := m.dropLegacyLinuxFile(); err != nil {
		return err
	}
	if err := os.Remove(m.entry.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// IsInstalled reports whether the entry exists and points at this executable.
func (m *AutostartManager) IsInstalled() (bool, error) {
	if m.entry.Kind == "registry" {
		if m.env.RunKey == nil {
			return false, errors.New("autostart: no Run key store")
		}
		v, ok, err := m.env.RunKey.Get(m.entry.RegistryName)
		if err != nil || ok {
			return ok && v == m.entry.RegistryValue, err
		}
		v, ok, err = m.env.RunKey.Get(legacyAutostartName)
		return ok && v == m.entry.RegistryValue, err
	}
	if legacy := m.legacyLinuxPath(); legacy != "" {
		if _, err := os.Stat(m.entry.Path); errors.Is(err, os.ErrNotExist) {
			if b, lerr := os.ReadFile(legacy); lerr == nil && strings.Contains(string(b), m.exeMarker()) {
				return true, nil
			}
		}
	}
	b, err := os.ReadFile(m.entry.Path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return string(b) == m.entry.Content, nil
}

// SetInstalled installs or removes the entry to match want.
func (m *AutostartManager) SetInstalled(want bool) error {
	if want {
		return m.Install()
	}
	return m.Remove()
}
