package main

import (
	"embed"
	"io/fs"
)

// fallbackFS is the small page shown when no local node can be reached.
// The real web UI is served by skein-node itself (see internal/lifecycle
// proxy), so the desktop app always shows the same UI the node serves.
//
//go:embed all:webdist
var fallbackFS embed.FS

// appIcon is the embedded application and tray icon (original artwork, see
// icon.svg for the source drawing).
//
//go:embed assets/icon.png
var appIcon []byte

func fallback() fs.FS {
	sub, err := fs.Sub(fallbackFS, "webdist")
	if err != nil {
		panic(err)
	}
	return sub
}
