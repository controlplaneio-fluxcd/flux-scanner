// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"runtime/debug"
	"strings"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// engineName is the name of the engine, and of its directory on the
	// volume.
	engineName = "grype"

	// sbomRevision is our own revision of the SBOMs that this program
	// makes. It is raised when an upgrade of Syft or a change of the
	// settings in sbom.go changes what an SBOM holds, so that every image
	// gets a new SBOM.
	sbomRevision = 1

	// scanRevision is our revision of Grype scans. Revision 2 checks the
	// major release for end of life when a point release has no record.
	scanRevision = 2

	// grypeModule is the path of the Go module of Grype.
	grypeModule = "github.com/anchore/grype"

	// unknownVersion is the version of the engine when the program has no
	// build information.
	unknownVersion = "unknown"
)

// Options configures the Grype engine.
type Options struct {
	// Version is the version of this program. It is what the program
	// calls itself to the publisher of the database and in an SBOM.
	Version string

	// DatabaseURL is the URL of the listing of the database builds, as
	// Grype takes it: the URL of a latest.json file, or the URL that
	// holds v6/latest.json. Empty means the listing of Anchore. It can
	// hold a user and a password, and a query, which no error shows.
	DatabaseURL string

	// DatabaseCAFile is the path of a file with the CA certificates, in
	// PEM, that the server of the listing is verified with. Empty means
	// the certificates of the system.
	DatabaseCAFile string
}

// Engine is the Grype engine: Syft makes the SBOMs and Grype scans them,
// both linked in as libraries. It implements scanner.Engine. Grype has no
// index of Java archives, so it does not implement scanner.JavaIndexer.
type Engine struct {
	info     scanner.EngineInfo
	version  string
	database *Database
}

var _ scanner.Engine = (*Engine)(nil)

// NewEngine returns the Grype engine. It reads nothing and opens nothing:
// a database is opened by the first call that names its directory. It
// fails when the database URL of the options is not an http or https URL.
func NewEngine(opts Options) (*Engine, error) {
	database, err := newDatabase(opts)
	if err != nil {
		return nil, err
	}
	return &Engine{
		info: scanner.EngineInfo{
			Name:           engineName,
			Version:        grypeVersion(),
			SBOMRevision:   sbomRevision,
			ScanRevision:   scanRevision,
			KnownExploited: true,
		},
		version:  opts.Version,
		database: database,
	}, nil
}

// Info says what the engine is: grype, at the version of the Grype
// library that is linked in, with a known-exploited list.
func (e *Engine) Info() scanner.EngineInfo {
	return e.info
}

// Database returns the vulnerability database of Grype.
func (e *Engine) Database() scanner.Database {
	return e.database
}

// grypeVersion returns the version of the Grype library that is linked
// in, such as 0.124.0, read from the build information of the program.
func grypeVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return unknownVersion
	}
	return moduleVersion(info, grypeModule)
}

// moduleVersion returns the version of a module in the build information,
// without the leading v. A module that is replaced has the version of its
// replacement.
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
	return unknownVersion
}
