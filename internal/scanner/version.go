// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"runtime/debug"
	"strings"
)

// ModuleVersion returns the version of the linked module without the
// leading v, or "unknown" if the program has no version for it.
func ModuleVersion(path string) string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	return moduleVersion(info, path)
}

// moduleVersion looks up a dependency in the build information, using
// the version of its replacement if it has one.
func moduleVersion(info *debug.BuildInfo, path string) string {
	for _, dep := range info.Deps {
		if dep.Path != path {
			continue
		}
		if dep.Replace != nil {
			dep = dep.Replace
		}
		if version := strings.TrimPrefix(dep.Version, "v"); version != "" {
			return version
		}
	}
	return "unknown"
}
