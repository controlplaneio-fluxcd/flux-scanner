// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"database/sql"
	"runtime/debug"
	"testing"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

func TestEngine_Info(t *testing.T) {
	g := NewWithT(t)
	var engine scanner.Engine = mustEngine(Options{Version: "1.2.3"})

	info := engine.Info()
	g.Expect(info.Name).To(Equal("grype"))
	// The version of the Grype library in go.mod, not one written here.
	g.Expect(info.Version).To(MatchRegexp(`^0\.\d+\.\d+$`))
	g.Expect(info.SBOMRevision).To(Equal(1))
	g.Expect(info.ScanRevision).To(Equal(2))
	g.Expect(info.KnownExploited).To(BeTrue())
	g.Expect(engine.Database()).NotTo(BeNil())

	// Grype has no index of Java archives.
	_, javaIndexer := engine.(scanner.JavaIndexer)
	g.Expect(javaIndexer).To(BeFalse())
}

func TestModuleVersion(t *testing.T) {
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

func TestSQLiteDriver(t *testing.T) {
	g := NewWithT(t)
	// Grype opens its database, and Syft the package database of an RPM
	// image, with the driver of this name. It is the pure Go one: the
	// program is built without cgo.
	g.Expect(sql.Drivers()).To(ContainElement("sqlite"))
}
