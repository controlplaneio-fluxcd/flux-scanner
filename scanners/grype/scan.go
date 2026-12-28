// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/anchore/grype/grype"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher"
	"github.com/anchore/grype/grype/matcher/dotnet"
	"github.com/anchore/grype/grype/matcher/dpkg"
	"github.com/anchore/grype/grype/matcher/golang"
	"github.com/anchore/grype/grype/matcher/hex"
	"github.com/anchore/grype/grype/matcher/java"
	"github.com/anchore/grype/grype/matcher/javascript"
	"github.com/anchore/grype/grype/matcher/python"
	"github.com/anchore/grype/grype/matcher/rpm"
	"github.com/anchore/grype/grype/matcher/ruby"
	"github.com/anchore/grype/grype/matcher/rust"
	"github.com/anchore/grype/grype/matcher/stock"
	grypepkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vex"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// The values below are the defaults of the grype program, which are in
// unexported functions and variables of its command package (Grype
// 0.124.0, cmd/grype/cli/commands and cmd/grype/cli/options). They are
// copied, so an upgrade of Grype compares the findings of this program
// with the ones of the grype program again.

// ignoreLinuxKernelHeaders are the ignore rules that the grype program
// applies unless it is told to match the headers of the Linux kernel
// against the vulnerabilities of the kernel.
var ignoreLinuxKernelHeaders = []match.IgnoreRule{
	{
		Package:   match.IgnoreRulePackage{Name: "kernel-headers", UpstreamName: "kernel", Type: string(syftpkg.RpmPkg)},
		MatchType: match.ExactIndirectMatch,
	},
	{
		Package:   match.IgnoreRulePackage{Name: "linux(-.*)?-headers-.*", UpstreamName: "linux.*", Type: string(syftpkg.DebPkg)},
		MatchType: match.ExactIndirectMatch,
	},
	{
		Package:   match.IgnoreRulePackage{Name: "linux-libc-dev", UpstreamName: "linux", Type: string(syftpkg.DebPkg)},
		MatchType: match.ExactIndirectMatch,
	},
	{
		Package:   match.IgnoreRulePackage{Name: "linux-kbuild-.*", UpstreamName: "linux.*", Type: string(syftpkg.DebPkg)},
		MatchType: match.ExactIndirectMatch,
	},
}

// defaultMatchers returns the matchers of the grype program with its
// default settings: CPEs are matched by the stock matcher only, and no
// matcher asks a service on the network.
func defaultMatchers() []match.Matcher {
	return matcher.NewDefaultMatchers(matcher.Config{
		Java: java.MatcherConfig{
			ExternalSearchConfig: java.ExternalSearchConfig{
				SearchMavenUpstream: false,
				MavenBaseURL:        "https://search.maven.org/solrsearch/select",
				MavenRateLimit:      300 * time.Millisecond,
			},
			UseCPEs: false,
		},
		Ruby:       ruby.MatcherConfig{UseCPEs: false},
		Python:     python.MatcherConfig{UseCPEs: false},
		Dotnet:     dotnet.MatcherConfig{UseCPEs: false},
		Javascript: javascript.MatcherConfig{UseCPEs: false},
		Golang: golang.MatcherConfig{
			UseCPEs:                                false,
			AlwaysUseCPEForStdlib:                  false,
			AllowMainModulePseudoVersionComparison: false,
		},
		Rust:  rust.MatcherConfig{UseCPEs: false},
		Hex:   hex.MatcherConfig{UseCPEs: false},
		Stock: stock.MatcherConfig{UseCPEs: true},
		Dpkg: dpkg.MatcherConfig{
			MissingEpochStrategy: version.MissingEpochStrategyZero,
			UseCPEsForEOL:        false,
			UseCPEs:              false,
		},
		Rpm: rpm.MatcherConfig{
			MissingEpochStrategy: version.MissingEpochStrategyAuto,
			UseCPEsForEOL:        false,
			UseCPEs:              false,
		},
	})
}

// providerConfig returns the settings Grype reads the packages of an
// SBOM with: no CPE is made up for a package that has none, and the
// distribution of the image is read with the default fix channels.
func providerConfig() grypepkg.ProviderConfig {
	return grypepkg.ProviderConfig{
		SynthesisConfig: grypepkg.SynthesisConfig{
			GenerateMissingCPEs: false,
			Distro: grypepkg.DistroConfig{
				FixChannels: distro.DefaultFixChannels(),
				Identifiers: distro.DefaultIdentifiers(),
			},
		},
	}
}

// scanProvider is what answers the lookups of a scan from a database
// build: the provider of Grype with the methods that the matchers look for
// on it beyond the interface they are given, and use when they are there
// (Grype 0.124.0: the end of life of a distro, the search rules and the
// aliases of an architecture), and the sources of the build. A provider
// that wraps the one of Grype has to have them all, or the matchers find
// less, in silence.
type scanProvider interface {
	vulnerability.Provider
	vulnerability.EOLChecker
	vulnerability.SearchRuleProvider
	vulnerability.StoreMetadataProvider
	ArchitectureAliases() map[string]string
}

// skippedLookups is the provider of one scan. It logs a warning for every
// search that fails while the database could be read: Grype then skips
// the package for the matcher that searched, and logs it as a warning for
// some matchers and at the debug level, which this program drops, for the
// others (Grype 0.124.0, MatchPackageByEcosystemAndCPEs).
type skippedLookups struct {
	scanProvider

	// failures counts the statements on the build that failed.
	failures *readFailures

	// started is that count when the scan started.
	started int
}

// FindVulnerabilities searches the build, and logs the error of a search
// that is no failure to read the database. Such a failure is not logged
// here: it fails the scan.
func (l *skippedLookups) FindVulnerabilities(criteria ...vulnerability.Criteria) ([]vulnerability.Vulnerability, error) {
	found, err := l.scanProvider.FindVulnerabilities(criteria...)
	if err != nil && l.failures.since(l.started) == nil {
		libraryLogger{state: libraryLog, library: "grype"}.
			WithFields("error", err, "package", searchedPackage(criteria)).
			Warn("search returned error, the matcher skips the package")
	}
	return found, err
}

// Close does nothing: a scan does not close the build that it reads.
func (l *skippedLookups) Close() error {
	return nil
}

// searchedPackage names the package that a search is for, as Grype names
// it in its warnings. A search that does not say which package it is for
// is named by what it searches for.
func searchedPackage(criteria []vulnerability.Criteria) string {
	var parts []string
	for _, criterion := range criteria {
		if searched, ok := criterion.(*search.PackageCriteria); ok {
			if searched.Package.PURL != "" {
				return searched.Package.PURL
			}
			return fmt.Sprintf("%s@%s (type=%s)", searched.Package.Name, searched.Package.Version, searched.Package.Type)
		}
		if summary, ok := criterion.(interface{ Summarize() string }); ok {
			parts = append(parts, summary.Summarize())
		}
	}
	return "unknown, searched " + strings.Join(parts, ", ")
}

// sbomReader reads the file of an SBOM and keeps the first error of the
// file itself, so that a file that cannot be read is told from a file
// that holds no SBOM. It reads no more once its context is done: Syft
// reads and decodes an SBOM, which can be hundreds of megabytes, without
// a context.
type sbomReader struct {
	// ctx ends the reading when it is done.
	ctx context.Context

	file io.ReadSeeker

	// err is the first error of a read or a seek, the end of the file
	// apart.
	err error
}

// Read reads from the file, and returns the error of the context once it
// is done. That error is not one of the file.
func (r *sbomReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.file.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && r.err == nil {
		r.err = err
	}
	return n, err
}

// Seek moves to a position in the file.
func (r *sbomReader) Seek(offset int64, whence int) (int64, error) {
	position, err := r.file.Seek(offset, whence)
	if err != nil && r.err == nil {
		r.err = err
	}
	return position, err
}

// Scan matches the packages of the SBOM in the file sbomPath against the
// database build in databaseDir and returns what it found: see scan. It
// names no distribution that Grype has no advisories for, which this
// engine does not detect yet.
func (e *Engine) Scan(ctx context.Context, sbomPath, databaseDir string) (scanner.EngineScan, error) {
	findings, err := e.scan(ctx, sbomPath, databaseDir)
	return scanner.EngineScan{Findings: findings}, err
}

// scan matches the packages of the SBOM in the file sbomPath against the
// database build in databaseDir, as the grype program does with its
// default settings, and returns one finding per match. The database is
// opened by the first scan that names its directory and stays open until
// Database.Close is called for it. Several scans can run at once, on one
// build and on two, but the scans of one build are no faster together
// than one after the other: see openBuild.
//
// An SBOM that Grype cannot make sense of gets an error that wraps
// scanner.ErrInvalidSBOM. A file that cannot be read does not: the SBOM in
// it may be a good one. The scan ends with the error of ctx when ctx is
// done: while the SBOM is read, and after the lookup that runs.
//
// The scan fails when the database could not be read while it ran. Grype
// does not fail a scan for it: a matcher that gets an error from the
// database gives up on its package, Grype logs a warning and goes on, and
// the scan ends well with the findings of that package missing. It also
// drops the error of a lookup of the known-exploited list, of an EPSS
// score and of a CWE, and returns the record without that data (Grype
// 0.124.0, searchDBForMatches and getVulnerabilityMetadata). Findings that
// may be incomplete are not returned: see readFailures for how a failure
// to read is told from the other errors of a lookup.
//
// An error of a lookup that is not a failure to read is about a package:
// a CPE without a product, criteria that contradict each other. Grype
// skips the package for the matcher that searched, and so does the scan,
// which logs a warning with the package and the error: see
// skippedLookups.
func (e *Engine) scan(ctx context.Context, sbomPath, databaseDir string) ([]scanner.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	build, err := e.database.openBuild(databaseDir)
	if err != nil {
		return nil, err
	}
	// A statement on the build that fails from here on fails the scan,
	// also while the scan still reads its SBOM.
	failed := build.failures.count()
	packages, pkgContext, err := loadSBOM(ctx, sbomPath)
	if err != nil {
		return nil, err
	}
	lookups := &skippedLookups{scanProvider: build.provider, failures: build.failures, started: failed}
	findings, err := findMatches(ctx, lookups, packages, pkgContext)
	if err != nil {
		return nil, err
	}
	if err := build.failures.since(failed); err != nil {
		return nil, fmt.Errorf("failed to read the database: %w", err)
	}
	return findings, nil
}

// loadSBOM reads the packages of the SBOM in a file as Grype matches
// them. The error wraps scanner.ErrInvalidSBOM when the file was read and
// holds no SBOM that Grype can read. It is the error of ctx when ctx is
// done before the SBOM is read and decoded: the reading stops there, and
// what was read by then is decoded to its end.
func loadSBOM(ctx context.Context, sbomPath string) ([]grypepkg.Package, grypepkg.Context, error) {
	sbomFile, err := os.Open(sbomPath)
	if err != nil {
		return nil, grypepkg.Context{}, fmt.Errorf("failed to open the SBOM: %w", err)
	}
	defer sbomFile.Close()

	reader := &sbomReader{ctx: ctx, file: sbomFile}
	packages, pkgContext, _, err := grypepkg.ProvideFromReader(reader, providerConfig())
	switch {
	case ctx.Err() != nil:
		return nil, grypepkg.Context{}, ctx.Err()
	case reader.err != nil:
		return nil, grypepkg.Context{}, fmt.Errorf("failed to read the SBOM: %w", reader.err)
	case err != nil:
		return nil, grypepkg.Context{}, fmt.Errorf("%w: %w", scanner.ErrInvalidSBOM, err)
	}
	return packages, pkgContext, nil
}

// findMatches matches packages against a database build through its
// provider and returns one finding per match, in the order of their IDs.
func findMatches(ctx context.Context, provider scanProvider, packages []grypepkg.Package, pkgContext grypepkg.Context) ([]scanner.Finding, error) {
	ignoreRules := slices.Clone(ignoreLinuxKernelHeaders)
	vexProcessor, err := vex.NewProcessor(vex.ProcessorOptions{IgnoreRules: ignoreRules})
	if err != nil {
		return nil, err
	}
	// A matcher holds what it learns during one scan,
	// so every scan gets its own.
	vulnerabilityMatcher := grype.VulnerabilityMatcher{
		VulnerabilityProvider: provider,
		IgnoreRules:           ignoreRules,
		NormalizeByCVE:        false,
		Matchers:              defaultMatchers(),
		VexProcessor:          vexProcessor,
		Alerts:                grype.AlertsConfig{EnableEOLDistroWarnings: true},
	}
	matches, _, err := vulnerabilityMatcher.FindMatchesContext(ctx, packages, pkgContext)
	if err != nil {
		return nil, fmt.Errorf("failed to match the packages of the SBOM: %w", err)
	}
	// Grype stops matching when ctx is done and returns what it has
	// found until then, with no error.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if matches == nil {
		return []scanner.Finding{}, nil
	}

	sorted := matches.Sorted()
	findings := make([]scanner.Finding, 0, len(sorted))
	for _, m := range sorted {
		findings = append(findings, toFinding(m))
	}
	return findings, nil
}

// toFinding maps a match of Grype to a finding in our own format:
//
//	id        the ID of the vulnerability record that matched
//	aliases   the IDs of its related vulnerabilities, without the id
//	severity  the severity of the record, negligible as low
//	state     the fix state of the record
//	fix       the fixed versions of the record, in its order
//	package   the name of the package that matched
//	version   its installed version
//	purl      its package URL, as Syft wrote it
//	type      the type in that package URL
//	location  the file that is the evidence of the package
//	epss      the EPSS probability of the record, in percent
//	kev       whether the record is on the known-exploited list
//	risk      the risk score that Grype computes from all of the above
func toFinding(m match.Match) scanner.Finding {
	finding := scanner.Finding{
		ID:       m.Vulnerability.ID,
		Aliases:  aliases(m.Vulnerability),
		Severity: fluxcdv1.SeverityUnknown,
		State:    fixState(m.Vulnerability.Fix.State),
		Package:  m.Package.Name,
		Version:  m.Package.Version,
		Fix:      slices.Clone(m.Vulnerability.Fix.Versions),
		PURL:     m.Package.PURL,
		Type:     purlType(m.Package.PURL),
		Location: location(m.Package.Locations),
	}
	if len(finding.Fix) == 0 {
		finding.Fix = nil
	}

	metadata := m.Vulnerability.Metadata
	if metadata == nil {
		return finding
	}
	finding.Severity = scanner.ParseSeverity(metadata.Severity)
	finding.KEV = len(metadata.KnownExploited) > 0
	// Grype reports the first score of a record, and so do we.
	if len(metadata.EPSS) > 0 {
		finding.EPSS = new(metadata.EPSS[0].EPSS * 100)
	}
	finding.Risk = new(metadata.RiskScore())
	return finding
}

// aliases returns the other IDs of a vulnerability: the IDs of the
// records that Grype relates it to, such as the CVE of a GitHub advisory,
// in alphabetical order. The ID of the vulnerability itself is left out.
// A Debian record is related to the CVE of its own ID.
func aliases(v vulnerability.Vulnerability) []string {
	var ids []string
	for _, related := range v.RelatedVulnerabilities {
		if related.ID != "" && !strings.EqualFold(related.ID, v.ID) && !slices.Contains(ids, related.ID) {
			ids = append(ids, related.ID)
		}
	}
	slices.Sort(ids)
	return ids
}

// fixState maps the fix state of Grype to ours. The two have the same
// four values. Any other value is unknown.
func fixState(state vulnerability.FixState) scanner.FixState {
	switch state {
	case vulnerability.FixStateFixed:
		return scanner.FixStateFixed
	case vulnerability.FixStateNotFixed:
		return scanner.FixStateNotFixed
	case vulnerability.FixStateWontFix:
		return scanner.FixStateWontFix
	default:
		return scanner.FixStateUnknown
	}
}

// purlType returns the type in a package URL, such as deb for
// pkg:deb/debian/openssl@3.5.0-1. It is empty for a package without a
// package URL.
func purlType(purl string) string {
	rest, found := strings.CutPrefix(purl, "pkg:")
	if !found {
		return ""
	}
	packageType, _, found := strings.Cut(strings.TrimLeft(rest, "/"), "/")
	if !found {
		return ""
	}
	return strings.ToLower(packageType)
}

// location returns the file in the image where a package was found: the
// file that Syft marks as the primary evidence of the package, such as
// the status file of dpkg or a Go binary. Syft sorts the files of a
// package with those first, then by their paths.
func location(locations file.LocationSet) string {
	sorted := locations.ToSlice()
	if len(sorted) == 0 {
		return ""
	}
	return sorted[0].RealPath
}
