//go:build linux

package dockproc

import (
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
)

//go:embed hermesredirect/redirect.c
var hermesRedirectSource []byte

// isolateUnsandboxedHermes gives an unsandboxed Hermes a private copy of the
// owner's prepared dependency store and redirects writes aimed at the owner's
// installs folder into that copy. Hermes records absolute paths inside the
// owner's folder, so a symlink alone still lets it write lease files there.
//
// The redirect is a small LD_PRELOAD library built once per profile. If it
// cannot be built, the caller keeps the previous symlink behavior.
func isolateUnsandboxedHermes(profile, ownerHome, adapter string, argv []string) (preload, from, to string) {
	if profile == "" || ownerHome == "" || !looksLikeHermes(adapter, argv) {
		return "", "", ""
	}
	src := filepath.Join(ownerHome, ".hermes", "installs")
	st, err := os.Stat(src)
	if err != nil || !st.IsDir() {
		return "", "", ""
	}
	dst := filepath.Join(profile, ".handyswarm-hermes-installs")
	if _, err := os.Stat(dst); err != nil {
		tmp := dst + ".partial"
		_ = os.RemoveAll(tmp)
		if err := exec.Command("cp", "-a", src, tmp).Run(); err != nil {
			_ = os.RemoveAll(tmp)
			return "", "", ""
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.RemoveAll(tmp)
			return "", "", ""
		}
	}
	linkHermesInstallsForProfile(profile, ownerHome, adapter, argv)
	// Point the profile symlink at the private copy, not the owner's folder.
	link := filepath.Join(profile, ".hermes", "installs")
	if fi, err := os.Lstat(link); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		_ = os.Remove(link)
	}
	_ = os.Symlink(dst, link)

	so := filepath.Join(profile, ".handyswarm-hermes-redirect.so")
	if _, err := os.Stat(so); err != nil {
		gcc, err := exec.LookPath("gcc")
		if err != nil {
			return "", "", ""
		}
		srcC := filepath.Join(profile, ".handyswarm-hermes-redirect.c")
		if err := os.WriteFile(srcC, hermesRedirectSource, 0o600); err != nil {
			return "", "", ""
		}
		if err := exec.Command(gcc, "-shared", "-fPIC", "-O2", "-o", so, srcC, "-ldl").Run(); err != nil {
			return "", "", ""
		}
	}
	return so, src, dst
}
