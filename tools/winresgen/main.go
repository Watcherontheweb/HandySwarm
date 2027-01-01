// winresgen writes a Windows resource object (*_windows_amd64.syso): the
// HandySwarm icon, optional version info, and an optional application manifest
// (asInvoker). go build links a *_windows_amd64.syso in the package directory
// automatically. Build-time only; nothing from the generator ships inside the
// executable except the resource data.
//
// usage: winresgen <manifest.xml|-> <icon.ico|icon.png> <out.syso> [description] [original-filename]
//
// A .ico is embedded exactly as stored, so every size in the file (including
// the bolder 16 and 24 px drawings) is kept. A .png is resized instead.
package main

import (
	"fmt"
	"image"
	_ "image/png"
	"os"
	"strings"

	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"
)

func main() {
	if len(os.Args) < 4 || len(os.Args) > 6 {
		fmt.Fprintln(os.Stderr, "usage: winresgen <manifest.xml|-> <icon.ico|icon.png> <out.syso> [description] [original-filename]")
		os.Exit(2)
	}
	description := "HandySwarm desktop app"
	original := "HandySwarm.exe"
	if len(os.Args) >= 5 && os.Args[4] != "" {
		description = os.Args[4]
	}
	if len(os.Args) == 6 && os.Args[5] != "" {
		original = os.Args[5]
	}

	var icon *winres.Icon
	f, err := os.Open(os.Args[2])
	if err != nil {
		panic(err)
	}
	if strings.HasSuffix(strings.ToLower(os.Args[2]), ".ico") {
		icon, err = winres.LoadICO(f)
		f.Close()
		if err != nil {
			panic(err)
		}
	} else {
		img, _, derr := image.Decode(f)
		f.Close()
		if derr != nil {
			panic(derr)
		}
		icon, err = winres.NewIconFromResizedImage(img, []int{16, 24, 32, 48, 64, 128, 256})
		if err != nil {
			panic(err)
		}
	}

	rs := winres.ResourceSet{}
	if os.Args[1] != "-" {
		manifest, err := os.ReadFile(os.Args[1])
		if err != nil {
			panic(err)
		}
		// RT_MANIFEST, ID 1: embed the repo manifest unchanged (requestedExecutionLevel asInvoker).
		rs.Set(winres.RT_MANIFEST, winres.ID(1), winres.LCIDDefault, manifest)
	}
	if err := rs.SetIcon(winres.ID(1), icon); err != nil {
		panic(err)
	}

	vi := version.Info{}
	vi.SetFileVersion("0.1.0.0")
	vi.SetProductVersion("0.1.0.0")
	for k, v := range map[string]string{
		version.CompanyName:      "HandySwarm",
		version.ProductName:      "HandySwarm",
		version.FileDescription:  description,
		version.FileVersion:      "0.1.0-alpha",
		version.ProductVersion:   "0.1.0-alpha",
		version.OriginalFilename: original,
		version.InternalName:     "HandySwarm",
	} {
		if err := vi.Set(version.LangDefault, k, v); err != nil {
			panic(err)
		}
	}
	rs.SetVersionInfo(vi)

	out, err := os.Create(os.Args[3])
	if err != nil {
		panic(err)
	}
	if err := rs.WriteObject(out, winres.ArchAMD64); err != nil {
		panic(err)
	}
	if err := out.Close(); err != nil {
		panic(err)
	}
	fmt.Println("wrote", os.Args[3])
}

