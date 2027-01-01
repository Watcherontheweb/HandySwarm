package main

import "skeinworks/shim/pkg/bugreport"

// version is set by the desktop build through -ldflags "-X main.version=...".
var version = "0.1.0-alpha"
var build = ""

func init() {
	bugreport.Version = version
	bugreport.Build = build
}
