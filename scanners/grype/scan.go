// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/anchore/grype/grype"
	v6 "github.com/anchore/grype/grype/db/v6"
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
	"github.com/anchore/syft/syft/linux"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"gorm.io/gorm"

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
// default settings: the stock and apk matchers search by CPE, and no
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
		GenerateMissingCPEs: false,
		Distro: grypepkg.DistroConfig{
			FixChannels: distro.DefaultFixChannels(),
			Identifiers: distro.DefaultIdentifiers(),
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
// others (Grype 0.124.0, MatchPackageByEcosystemAndCPEs). Its reader
// observes the distribution lookups for this scan alone, including whether
// the exact release has a record for Grype's end-of-life check. A type
// taken from ID_LIKE supplies no major-release fallback for that check.
type skippedLookups struct {
	scanProvider

	// distribution observes the OS records used by this scan's provider.
	distribution *distributionReader

	typeFromIDLike bool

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

// GetOperatingSystemEOL keeps Grype's exact record, even one without a date.
// If a point release has no record and SUPPORT_END has not passed, try the
// major release with the same codename, unless ID_LIKE supplied the type.
func (l *skippedLookups) GetOperatingSystemEOL(d *distro.Distro) (*time.Time, *time.Time, error) {
	eol, eoas, err := l.scanProvider.GetOperatingSystemEOL(d)
	if err != nil || d == nil || d.MinorVersion() == "" || l.distribution.osRecordFound || l.typeFromIDLike ||
		(d.SupportEnd != nil && d.SupportEnd.Before(time.Now())) {
		return eol, eoas, err
	}
	return l.scanProvider.GetOperatingSystemEOL(distro.New(d.Type, d.MajorVersion(), d.Codename))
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

// Scan matches the SBOM against the database with Grype's default settings.
// It returns findings, vulnerability records and the image distribution.
func (e *Engine) Scan(ctx context.Context, sbomPath, databaseDir string) (scanner.EngineScan, error) {
	if err := ctx.Err(); err != nil {
		return scanner.EngineScan{}, err
	}
	build, err := e.database.openBuild(databaseDir)
	if err != nil {
		return scanner.EngineScan{}, err
	}
	// A statement on the build that fails from here on fails the scan,
	// also while the scan still reads its SBOM.
	failed := build.failures.count()
	packages, pkgContext, err := loadSBOM(ctx, sbomPath)
	if err != nil {
		return scanner.EngineScan{}, err
	}
	lookups := build.providers.Get().(*skippedLookups)
	lookups.started = failed
	lookups.typeFromIDLike = pkgContext.typeFromIDLike
	lookups.distribution.queried, lookups.distribution.present = false, false
	scanned, err := lookups.findMatches(ctx, packages, pkgContext)
	if err != nil {
		return scanner.EngineScan{}, err
	}
	scanned.UnsupportedOS, err = lookups.unsupportedOS(ctx, packages, pkgContext)
	if err != nil {
		return scanner.EngineScan{}, err
	}
	if failure := build.failures.since(failed); failure != nil {
		return scanner.EngineScan{}, fmt.Errorf("failed to read the database: %w", failure)
	}
	build.providers.Put(lookups)
	scanned.Distribution = pkgContext.distribution
	return scanned, nil
}

// databaseReader includes the gorm handle that Grype's provider uses
// to load references after it has read the matching package handles.
type databaseReader interface {
	v6.Reader
	GetDB() *gorm.DB
}

// distributionReader sees the OS specifiers after Grype has resolved
// ID_LIKE, fix channels and search rules. A successful OS-specific
// package query found an OS record even if it found no affected package;
// otherwise the reader returns v6.ErrOSNotPresent, which Grype swallows.
type distributionReader struct {
	databaseReader
	queried, present bool

	// GetOperatingSystemEOL returns nil dates both for a missing record
	// and for a release with no dates. Only a missing record permits fallback.
	osRecordFound bool
}

// GetOperatingSystems records whether the provider's lookup found a release.
func (r *distributionReader) GetOperatingSystems(spec v6.OSSpecifier) ([]v6.OperatingSystem, error) {
	rows, err := r.databaseReader.GetOperatingSystems(spec)
	r.osRecordFound = len(rows) > 0
	return rows, err
}

// GetAffectedPackages observes the OS lookup for affected packages.
func (r *distributionReader) GetAffectedPackages(pkg *v6.PackageSpecifier, opts *v6.GetPackageOptions) ([]v6.AffectedPackageHandle, error) {
	rows, err := r.databaseReader.GetAffectedPackages(pkg, opts)
	r.observe(opts, err)
	return rows, err
}

// GetUnaffectedPackages observes OS records reached by a search for an
// unaffected package, including one routed by a search rule.
func (r *distributionReader) GetUnaffectedPackages(pkg *v6.PackageSpecifier, opts *v6.GetPackageOptions) ([]v6.UnaffectedPackageHandle, error) {
	rows, err := r.databaseReader.GetUnaffectedPackages(pkg, opts)
	r.observe(opts, err)
	return rows, err
}

// observe records only queries scoped to a distribution. A language
// package or an apk matched by CPE needs no OS record.
func (r *distributionReader) observe(opts *v6.GetPackageOptions, err error) {
	if r.present || opts == nil || (err != nil && !errors.Is(err, v6.ErrOSNotPresent)) {
		return
	}
	for _, spec := range opts.OSs {
		if spec != nil && spec.Name != "" {
			r.queried = true
			r.present = err == nil
			return
		}
	}
}

// unsupportedOS names a distribution with packages if Grype cannot identify
// it or an OS query found no record. If no matcher queried a known distribution,
// it tries its packages in turn. FindVulnerabilities logs package errors; if
// no lookup reaches the OS query, the distribution is not named. A failed
// statement stops the search and fails Scan. When ctx ends, the search stops
// after the current lookup and returns the context error.
func (l *skippedLookups) unsupportedOS(ctx context.Context, packages []grypepkg.Package, image sbomContext) (string, error) {
	probe := !l.distribution.queried && image.Distro != nil
	hasPackages := false
	for _, p := range packages {
		if ctx.Err() != nil {
			break
		}
		if !isDistributionPackage(p.Type) {
			continue
		}
		hasPackages = true
		if !probe {
			break
		}
		_, err := l.FindVulnerabilities(search.ByDistro(*image.Distro), search.ByPackageName(p.Name), search.WithPackage(p))
		if (err == nil && l.distribution.queried) || l.failures.since(l.started) != nil {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !hasPackages || l.distribution.present || (probe && !l.distribution.queried) {
		return "", nil
	}
	return scanner.DistributionName(image.family, image.release), nil
}

// isDistributionPackage is the set of package managers Grype counts as
// belonging to a distribution (Grype 0.124.0, grype/pkg/package.go:isOSPackage).
func isDistributionPackage(t syftpkg.Type) bool {
	switch t {
	case syftpkg.DebPkg, syftpkg.RpmPkg, syftpkg.PortagePkg, syftpkg.AlpmPkg, syftpkg.ApkPkg:
		return true
	}
	return false
}

// sbomContext keeps the image distribution and its family and release
// alongside the distribution that Grype uses for its lookups.
type sbomContext struct {
	grypepkg.Context
	family, release string
	distribution    string
	typeFromIDLike  bool
}

// loadSBOM reads the packages as Grype matches them and the distribution
// name, keeping the image's own ID and recording when ID_LIKE supplied the type.
// A file that can be read but not decoded returns scanner.ErrInvalidSBOM.
// If ctx ends during decoding, the reading stops and the error is the one of ctx.
func loadSBOM(ctx context.Context, sbomPath string) ([]grypepkg.Package, sbomContext, error) {
	sbomFile, err := os.Open(sbomPath)
	if err != nil {
		return nil, sbomContext{}, fmt.Errorf("failed to open the SBOM: %w", err)
	}
	defer sbomFile.Close()

	reader := &sbomReader{ctx: ctx, file: sbomFile}
	packages, pkgContext, sbom, err := grypepkg.ProvideFromReader(reader, providerConfig())
	switch {
	case ctx.Err() != nil:
		return nil, sbomContext{}, ctx.Err()
	case reader.err != nil:
		return nil, sbomContext{}, fmt.Errorf("failed to read the SBOM: %w", reader.err)
	case err != nil:
		return nil, sbomContext{}, fmt.Errorf("%w: %w", scanner.ErrInvalidSBOM, err)
	}
	image := sbomContext{Context: pkgContext}
	if d := image.Distro; d != nil {
		image.family, image.release = d.Name(), cmp.Or(d.Version, d.Codename)
	}
	if r := sbom.Artifacts.LinuxDistribution; r != nil {
		// A recognized ID (including an alias) keeps Grype's name. If
		// only ID_LIKE identified the type, the parent is a search key.
		image.typeFromIDLike = image.Distro != nil && distro.TypeFromRelease(linux.Release{ID: r.ID}) == "" &&
			distro.TypeFromRelease(linux.Release{IDLike: r.IDLike}) == image.Distro.Type
		if image.Distro == nil || image.typeFromIDLike {
			image.family = cmp.Or(r.ID, r.Name)
			image.release = cmp.Or(r.VersionID, r.Version, r.VersionCodename)
		}
	}
	if image.family != "" {
		var purls []string
		for p := range sbom.Artifacts.Packages.Enumerate() {
			// An ELF note names the binary's build distribution, which can differ from the image's.
			if _, ok := p.Metadata.(syftpkg.ELFBinaryPackageNoteJSONPayload); ok {
				continue
			}
			purls = append(purls, p.PURL)
		}
		image.distribution = scanner.ImageDistribution(image.family, image.release, scanner.DistributionNamespace(purls))
	}
	return packages, image, nil
}

// findMatches returns the distribution's end-of-life day, package findings
// and vulnerability records. An end-of-life finding comes first and only
// applies to images with packages.
func (provider *skippedLookups) findMatches(ctx context.Context, packages []grypepkg.Package, pkgContext sbomContext) (scanner.EngineScan, error) {
	ignoreRules := slices.Clone(ignoreLinuxKernelHeaders)
	vexProcessor, err := vex.NewProcessor(vex.ProcessorOptions{IgnoreRules: ignoreRules})
	if err != nil {
		return scanner.EngineScan{}, err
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
	matches, _, err := vulnerabilityMatcher.FindMatchesContext(ctx, packages, pkgContext.Context)
	if err != nil {
		return scanner.EngineScan{}, fmt.Errorf("failed to match the packages of the SBOM: %w", err)
	}
	// Grype stops matching when ctx is done and returns what it has
	// found until then, with no error.
	if err := ctx.Err(); err != nil {
		return scanner.EngineScan{}, err
	}
	var sorted []match.Match
	if matches != nil {
		sorted = matches.Sorted()
	}
	eolPackages := vulnerabilityMatcher.EOLDistroPackages()
	findings := make([]scanner.Finding, 0, len(sorted)+min(1, len(eolPackages)))
	var distributionEOL string
	if d := pkgContext.Distro; d != nil {
		date, _, err := provider.GetOperatingSystemEOL(d)
		if err != nil {
			return scanner.EngineScan{}, fmt.Errorf("failed to read the database: end of life of %s: %w", d, err)
		}
		date = cmp.Or(date, d.SupportEnd)
		if date != nil {
			distributionEOL = date.UTC().Format(time.DateOnly)
		}
		imageRelease := func(p grypepkg.Package) bool {
			return p.Distro != nil && p.Distro.Type == d.Type && p.Distro.Version == d.Version && p.Distro.Codename == d.Codename
		}
		eol := slices.ContainsFunc(eolPackages, imageRelease)
		if !eol && d.MinorVersion() != "" && !slices.ContainsFunc(packages, imageRelease) {
			eol = date != nil && date.Before(time.Now())
		}
		if len(packages) > 0 && eol {
			findings = append(findings, scanner.EndOfLifeFinding(pkgContext.family, pkgContext.release))
		}
	}
	byID := make(map[string]scanner.Vulnerability)
	candidates := make(map[string][]scanner.CVSSCandidate)
	for _, m := range sorted {
		findings = append(findings, toFinding(m))
		addMatchRecord(byID, candidates, m)
	}
	if err := fillFromNVD(ctx, provider.distribution.GetDB(), findings, byID, candidates); err != nil {
		return scanner.EngineScan{}, err
	}
	return scanner.EngineScan{
		DistributionEOL: distributionEOL,
		Findings:        findings,
		Vulnerabilities: scanner.VulnerabilityList(byID, candidates),
	}, nil
}

// addMatchRecord considers the matched advisory's text and keeps its CVSS candidates.
func addMatchRecord(byID map[string]scanner.Vulnerability, candidates map[string][]scanner.CVSSCandidate, m match.Match) {
	v := scanner.Vulnerability{ID: m.Vulnerability.ID}
	if metadata := m.Vulnerability.Metadata; metadata != nil {
		v.Description, v.URL = metadata.Description, metadata.DataSource
		for _, entry := range metadata.Cvss {
			candidates[v.ID] = append(candidates[v.ID], cvssCandidate(entry.Vector, entry.Source))
		}
	}
	scanner.AddVulnerability(byID, v)
}

// cvssCandidate identifies NVD's own assessment by source, even in another provider's record.
func cvssCandidate(vector, source string) scanner.CVSSCandidate {
	return scanner.CVSSCandidate{Vector: vector, NVD: source == "nvd@nist.gov"}
}

// nvdRecord holds the fields a scan uses from the NVD record of a CVE.
type nvdRecord struct {
	Name          string
	PublishedDate *time.Time
	Description   string
	Severities    nvdSeverities `gorm:"serializer:json"`
}

// nvdSeverities holds the entries of an NVD record that Grype can decode.
type nvdSeverities []v6.Severity

// UnmarshalJSON skips individual severities that Grype does not recognize.
func (s *nvdSeverities) UnmarshalJSON(data []byte) error {
	var entries []json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return err
	}
	var severities nvdSeverities
	for _, entry := range entries {
		var severity v6.Severity
		if err := severity.UnmarshalJSON(entry); err == nil {
			severities = append(severities, severity)
		}
	}
	*s = severities
	return nil
}

// fillFromNVD fills missing dates and descriptions from a finding's CVE ID or
// its first CVE alias. It adds CVSS candidates only when a vulnerability ID
// identifies a single CVE across its matches.
func fillFromNVD(ctx context.Context, db *gorm.DB, findings []scanner.Finding, byID map[string]scanner.Vulnerability, candidates map[string][]scanner.CVSSCandidate) error {
	records := make(map[string]nvdRecord)
	cvssCVE := make(map[string]string)
	for i := range findings {
		f := &findings[i]
		cve, unique := findingCVE(f)
		if cve == "" {
			continue
		}
		if f.Published == nil || byID[f.ID].Description == "" {
			records[cve] = nvdRecord{}
		}
		if previous, seen := cvssCVE[f.ID]; !unique || (seen && previous != cve) {
			cve = ""
		}
		cvssCVE[f.ID] = cve
	}
	for _, cve := range cvssCVE {
		if cve != "" {
			records[cve] = nvdRecord{}
		}
	}
	if len(records) == 0 {
		return nil
	}
	if err := readNVDRecords(ctx, db, records); err != nil {
		return err
	}
	for id, cve := range cvssCVE {
		for _, severity := range records[cve].Severities {
			if value, ok := severity.Value.(v6.CVSSSeverity); ok && severity.Scheme == v6.SeveritySchemeCVSS {
				candidates[id] = append(candidates[id], cvssCandidate(value.Vector, severity.Source))
			}
		}
	}
	for i := range findings {
		f := &findings[i]
		cve, _ := findingCVE(f)
		row, ok := records[cve]
		if !ok {
			continue
		}
		if f.Published == nil {
			f.Published = row.PublishedDate
		}
		v := byID[f.ID]
		if v.Description == "" && row.Description != "" {
			v.Description = row.Description
			byID[f.ID] = v
		}
	}
	return nil
}

// readNVDRecords reads the requested CVEs in batches, combining duplicate NVD records.
func readNVDRecords(ctx context.Context, db *gorm.DB, records map[string]nvdRecord) error {
	// GetVulnerabilities accepts only one name. Use the v6 name/provider
	// index with its NOCASE collation, within SQLite's bind parameter limit.
	const batchSize = 900
	for batch := range slices.Chunk(slices.Collect(maps.Keys(records)), batchSize) {
		if err := ctx.Err(); err != nil {
			return err
		}
		var rows []nvdRecord
		err := db.Model(&v6.VulnerabilityHandle{}).
			Select(`name, published_date, json_extract(blobs.value, '$.description') AS description,
				json_extract(blobs.value, '$.severities') AS severities`).
			Joins("LEFT JOIN blobs ON blobs.id = vulnerability_handles.blob_id").
			Where("name COLLATE NOCASE IN ? AND provider_id COLLATE NOCASE = ?", batch, "nvd").
			Find(&rows).Error
		if err != nil {
			return fmt.Errorf("failed to read NVD records: %w", err)
		}
		for _, row := range rows {
			id := strings.ToUpper(row.Name)
			// The name/provider index is not unique. Take the earliest non-zero date
			// and smallest non-empty description so row order cannot affect findings.
			r := records[id]
			if date := row.PublishedDate; date != nil && !date.IsZero() &&
				(r.PublishedDate == nil || date.Before(*r.PublishedDate)) {
				r.PublishedDate = date
			}
			if row.Description != "" && (r.Description == "" || row.Description < r.Description) {
				r.Description = row.Description
			}
			r.Severities = append(r.Severities, row.Severities...)
			records[id] = r
		}
	}
	return nil
}

// findingCVE returns the CVE for date and description fallback (ID or first CVE
// alias), and whether it also identifies the finding unambiguously for CVSS.
func findingCVE(f *scanner.Finding) (string, bool) {
	if id := strings.ToUpper(f.ID); strings.HasPrefix(id, "CVE-") {
		return id, true
	}
	var first string
	for _, alias := range f.Aliases {
		if id := strings.ToUpper(alias); strings.HasPrefix(id, "CVE-") {
			if first != "" && first != id {
				return first, false
			}
			first = id
		}
	}
	return first, first != ""
}

// toFinding maps a Grype match and its vulnerability record to a scanner finding.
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
	record, _ := m.Vulnerability.Reference.Internal.(*v6.VulnerabilityHandle)
	if record != nil && record.PublishedDate != nil && !record.PublishedDate.IsZero() {
		finding.Published = record.PublishedDate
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
