//go:build linux

package dockproc

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// prepareHermesInstalls gives a sandboxed Hermes its already-prepared dependency
// store without exposing the owner's Hermes home.
//
// A sandboxed agent gets a fresh HOME. Hermes treats a fresh data root as a
// borrowed install and tries to download its Python dependencies, which fails
// because the sandbox has no network, so the agent exits. Hermes also records
// absolute paths inside the owner's installs folder, so the prepared store has
// to appear at that same host path.
//
// The sandbox therefore gets a private writable copy of <owner home>/.hermes/installs,
// bound at that host path, and the agent's own .hermes/installs becomes a symlink
// to it. The owner's config, keys and .env are not copied or mounted.
func prepareHermesInstalls(work, ownerHome, adapter string, argv []string) (copyDir, hostPath string) {
	if work == "" || ownerHome == "" || !looksLikeHermes(adapter, argv) {
		return "", ""
	}
	src := filepath.Join(ownerHome, ".hermes", "installs")
	st, err := os.Stat(src)
	if err != nil || !st.IsDir() {
		return "", ""
	}
	dst := filepath.Join(work, ".handyswarm-hermes-installs")
	if _, err := os.Stat(dst); err != nil {
		tmp := dst + ".partial"
		_ = os.RemoveAll(tmp)
		if err := exec.Command("cp", "-a", src, tmp).Run(); err != nil {
			_ = os.RemoveAll(tmp)
			return "", ""
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.RemoveAll(tmp)
			return "", ""
		}
	}
	hermesDir := filepath.Join(work, ".hermes")
	if err := os.MkdirAll(hermesDir, 0o700); err != nil {
		return "", ""
	}
	link := filepath.Join(hermesDir, "installs")
	if fi, err := os.Lstat(link); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(link); err == nil && target == src {
				return dst, src
			}
			_ = os.Remove(link)
		} else {
			// Keep the folder a previous failed start created; move it aside.
			aside := link + ".before-prepared-" + time.Now().UTC().Format("20060102T150405")
			if err := os.Rename(link, aside); err != nil {
				return "", ""
			}
		}
	}
	if err := os.Symlink(src, link); err != nil {
		return "", ""
	}
	return dst, src
}

func looksLikeHermes(adapter string, argv []string) bool {
	if strings.EqualFold(adapter, "hermes") {
		return true
	}
	for _, a := range argv {
		base := filepath.Base(a)
		if base == "hermes" || base == "hermes-acp" || base == "hermes-agent" || strings.Contains(a, "/.hermes/") {
			return true
		}
	}
	return false
}

// linkHermesInstallsForProfile points an unsandboxed Hermes profile at the
// owner's prepared dependency store. An unsandboxed agent has a private HOME
// (its profile folder) but sees the real filesystem, so a symlink is enough and
// no copy is needed. Without it Hermes tries to download dependencies through
// the closed proxy and exits a few seconds after starting.
func linkHermesInstallsForProfile(profile, ownerHome, adapter string, argv []string) {
	if profile == "" || ownerHome == "" || !looksLikeHermes(adapter, argv) {
		return
	}
	src := filepath.Join(ownerHome, ".hermes", "installs")
	if st, err := os.Stat(src); err != nil || !st.IsDir() {
		return
	}
	hermesDir := filepath.Join(profile, ".hermes")
	if err := os.MkdirAll(hermesDir, 0o700); err != nil {
		return
	}
	link := filepath.Join(hermesDir, "installs")
	if fi, err := os.Lstat(link); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(link); err == nil && target == src {
				return
			}
			_ = os.Remove(link)
		} else {
			aside := link + ".before-prepared-" + time.Now().UTC().Format("20060102T150405")
			if err := os.Rename(link, aside); err != nil {
				return
			}
		}
	}
	_ = os.Symlink(src, link)
}
