package bugreport

import "runtime/debug"

// Version is the version of the running application.
var Version = "0.1.0-alpha"

// Build is the source revision embedded by the build.
var Build = ""

func BuildHash() string {
	if Build != "" {
		return Build
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				if len(s.Value) > 12 {
					return s.Value[:12]
				}
				return s.Value
			}
		}
	}
	return "unknown"
}
