// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"

const (
	// engineName is the name of the engine, and of its directory on the
	// volume.
	engineName = "grype"

	// sbomRevision is our revision of Syft SBOMs. Revision 2 catalogs
	// the mounted image filesystem.
	sbomRevision = 2

	// scanRevision is our revision of Grype scans. Revision 3 includes
	// publication dates, using the NVD date when the matched record has none.
	scanRevision = 3

	// grypeModule is the path of the Go module of Grype.
	grypeModule = "github.com/anchore/grype"
)

// Options configures the Grype engine.
type Options struct {
	// Version is the version of this program. It is what the program
	// calls itself to the publisher of the database and in an SBOM.
	Version string
}

// Engine makes SBOMs with Syft and scans them with Grype.
type Engine struct {
	info     scanner.EngineInfo
	version  string
	database *Database
}

var _ scanner.Engine = (*Engine)(nil)
var _ scanner.Configurable = (*Engine)(nil)

// NewEngine returns a Grype engine with the default source, without opening
// a database or contacting the publisher.
func NewEngine(opts Options) (*Engine, error) {
	e := &Engine{
		info: scanner.EngineInfo{
			Name:           engineName,
			Version:        grypeVersion(),
			SBOMRevision:   sbomRevision,
			ScanRevision:   scanRevision,
			KnownExploited: true,
		},
		version: opts.Version,
		database: &Database{
			maxArchiveSize:  maxArchiveSize,
			maxUnpackedSize: maxUnpackedSize,
			open:            make(map[string]*openBuild),
		},
	}
	if _, err := e.Configure(scanner.EngineConfig{}); err != nil {
		return nil, err
	}
	return e, nil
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
// in, or unknown when the build information has no version for it.
func grypeVersion() string {
	return scanner.ModuleVersion(grypeModule)
}
