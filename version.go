package main

import "runtime/debug"

// version is the release string. It is set at build time with
//
//	go build -ldflags "-X main.version=v1.0.0"
//
// and otherwise falls back to the module's VCS revision.
var version = "dev"

func versionString() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				rev := s.Value
				if len(rev) > 12 {
					rev = rev[:12]
				}
				return "dev (" + rev + ")"
			}
		}
	}
	return version
}
