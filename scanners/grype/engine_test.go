// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"runtime/debug"
	"testing"

	. "github.com/onsi/gomega"
)

func TestModuleVersion(t *testing.T) {
	g := NewWithT(t)
	g.Expect(mustEngine(Options{}).Info().Version).To(MatchRegexp(`^\d+\.\d+\.\d+$`))
	info := &debug.BuildInfo{Deps: []*debug.Module{
		{Path: "github.com/anchore/syft", Version: "v1.58.0"},
		{Path: "github.com/anchore/grype", Version: "v0.124.0"},
		{Path: "github.com/anchore/stereoscope", Version: "v0.4.3", Replace: &debug.Module{Path: "github.com/fork/stereoscope", Version: "v0.4.4"}},
		{Path: "github.com/controlplaneio-fluxcd/flux-scanner", Version: "v0.0.0", Replace: &debug.Module{Path: "../.."}},
	}}
	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "a module", path: "github.com/anchore/grype", want: "0.124.0"},
		{name: "a module that is replaced by another", path: "github.com/anchore/stereoscope", want: "0.4.4"},
		{name: "a module that is replaced by a directory", path: "github.com/controlplaneio-fluxcd/flux-scanner", want: "unknown"},
		{name: "a module that is not linked", path: "github.com/aquasecurity/trivy", want: "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(moduleVersion(info, tt.path)).To(Equal(tt.want))
		})
	}
}
