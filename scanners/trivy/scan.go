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
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	trivydb "github.com/aquasecurity/trivy-db/pkg/db"
	dbtypes "github.com/aquasecurity/trivy-db/pkg/types"
	dbvuln "github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
	"github.com/aquasecurity/trivy/pkg/cache"
	"github.com/aquasecurity/trivy/pkg/clock"
	"github.com/aquasecurity/trivy/pkg/db"
	ospkgdetector "github.com/aquasecurity/trivy/pkg/detector/ospkg"
	"github.com/aquasecurity/trivy/pkg/detector/ospkg/redhat"
	"github.com/aquasecurity/trivy/pkg/fanal/applier"
	"github.com/aquasecurity/trivy/pkg/fanal/artifact"
	artifactsbom "github.com/aquasecurity/trivy/pkg/fanal/artifact/sbom"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/result"
	"github.com/aquasecurity/trivy/pkg/sbom"
	"github.com/aquasecurity/trivy/pkg/scan"
	"github.com/aquasecurity/trivy/pkg/scan/langpkg"
	"github.com/aquasecurity/trivy/pkg/scan/local"
	"github.com/aquasecurity/trivy/pkg/scan/ospkg"
	"github.com/aquasecurity/trivy/pkg/types"
	"github.com/aquasecurity/trivy/pkg/vulnerability"
	"github.com/package-url/packageurl-go"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// exitInvalidSBOM is the exit code of the scan command when it cannot
	// make sense of the SBOM, which the engine turns into
	// scanner.ErrInvalidSBOM.
	exitInvalidSBOM = 3
)

// Scan matches the SBOM in the file sbomPath against the build of the
// vulnerability database in databaseDir. The scan runs in a process of
// its own, this program started again with the scan command: trivy-db
// keeps the one database it has open in a package variable, so a process
// scans with one build, and scans on two builds need two processes. A
// crash of Trivy, such as the memory fault a damaged database gives,
// then ends one scan and not the scanner.
//
// The process is killed when ctx ends and when it writes more than the
// limit of the engine. The error wraps scanner.ErrInvalidSBOM when the
// process says that it cannot make sense of the SBOM. A successful process
// returns its EngineScan as JSON. Warnings that pass the log filter share
// one record with the image key from ctx.
func (e *Engine) Scan(ctx context.Context, sbomPath, databaseDir string) (scanner.EngineScan, error) {
	args := []string{commandScan, "--" + flagDatabaseDir, databaseDir, "--" + flagSBOM, sbomPath}
	if e.now != nil {
		args = append(args, "--"+flagNow, e.now().UTC().Format(time.RFC3339Nano))
	}
	output, warnings, err := e.runChild(ctx, args...)
	var fields []any
	if key, ok := scanner.ImageKeyFrom(ctx); ok {
		fields = []any{"key", key.String()}
	}
	warnings.log(ctx, e.log, "trivy warned during the scan", fields...)
	if err != nil {
		var child *childError
		if errors.As(err, &child) && child.exitCode == exitInvalidSBOM {
			return scanner.EngineScan{}, fmt.Errorf("%w: %s", scanner.ErrInvalidSBOM, child.text)
		}
		return scanner.EngineScan{}, fmt.Errorf("the scan failed: %w", err)
	}
	var scanned scanner.EngineScan
	if err := json.Unmarshal(output, &scanned); err != nil {
		return scanner.EngineScan{}, fmt.Errorf("the scan wrote no findings: %w", err)
	}
	if scanned.Findings == nil {
		scanned.Findings = []scanner.Finding{}
	}
	return scanned, nil
}

// errUnreadableSBOM is the error of the scan command for an SBOM it
// cannot make sense of.
var errUnreadableSBOM = errors.New("the SBOM is not CycloneDX JSON as Trivy writes it")

// sbomReader reads the file of an SBOM and remembers the error of a read
// or a seek that failed. Trivy's decoders report a file that cannot be
// read as a file of another format.
type sbomReader struct {
	file io.ReadSeeker
	err  error
}

// Read reads from the file.
func (r *sbomReader) Read(p []byte) (int, error) {
	n, err := r.file.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && r.err == nil {
		r.err = err
	}
	return n, err
}

// Seek moves in the file.
func (r *sbomReader) Seek(offset int64, whence int) (int64, error) {
	position, err := r.file.Seek(offset, whence)
	if err != nil && r.err == nil {
		r.err = err
	}
	return position, err
}

// readSBOM reads the file as an SBOM that Trivy can decode, in the one
// format this program writes. Trivy reads the file again when it scans;
// this read is what tells an SBOM at fault from a scan that fails. The
// error wraps errUnreadableSBOM when the file was read and is no such
// SBOM, and it does not when the file could not be read: the SBOM in it
// may be a good one, and the scanner removes an SBOM that is at fault.
func readSBOM(ctx context.Context, sbomPath string) (types.SBOM, error) {
	file, err := os.Open(sbomPath)
	if err != nil {
		return types.SBOM{}, fmt.Errorf("failed to open the SBOM: %w", err)
	}
	defer file.Close()
	reader := &sbomReader{file: file}

	format, err := sbom.DetectFormat(reader)
	if reader.err != nil {
		return types.SBOM{}, fmt.Errorf("failed to read the SBOM: %w", reader.err)
	}
	if err != nil {
		return types.SBOM{}, fmt.Errorf("%w: %w", errUnreadableSBOM, err)
	}
	if format != sbom.FormatCycloneDXJSON {
		return types.SBOM{}, fmt.Errorf("%w: its format is %q", errUnreadableSBOM, format)
	}
	decoded, err := sbom.Decode(ctx, reader, format)
	if reader.err != nil {
		return types.SBOM{}, fmt.Errorf("failed to read the SBOM: %w", reader.err)
	}
	if err != nil {
		return types.SBOM{}, fmt.Errorf("%w: %w", errUnreadableSBOM, err)
	}
	return decoded, nil
}

// repositoryApplier is the applier of a scan: it gives Trivy what the
// SBOM holds, and adds the package repositories of the image, which
// Trivy does not read from an SBOM. Trivy then scans the SBOM with what
// it has when it scans the image itself.
type repositoryApplier struct {
	applier.Applier

	// repository is the family and the release of the package
	// repositories of the image, and nil when the SBOM names none.
	repository *ftypes.Repository
}

// ApplyLayers returns what the SBOM holds, with the repositories.
func (a repositoryApplier) ApplyLayers(ctx context.Context, artifactID string, blobIDs []string) (ftypes.ArtifactDetail, error) {
	detail, err := a.Applier.ApplyLayers(ctx, artifactID, blobIDs)
	if a.repository != nil {
		detail.Repository = a.repository
	}
	return detail, err
}

// osPackageScanner records the distribution's end-of-life day and whether
// its packages have advisories while Trivy scans them.
type osPackageScanner struct {
	ospkg.Scanner

	// listed is the number of packages that the SBOM lists for the
	// distribution, also the ones that are not in the target of a scan.
	listed int

	// unsupported is the name of the distribution without advisories,
	// when the image has packages of it.
	unsupported string

	// eol is the end-of-life day of the image's distribution, when known.
	eol string
}

// Scan scans the OS packages, leaves out kernel-header findings and records
// the distribution's end-of-life day. It marks a distribution unsupported
// only when the image has packages without advisories.
func (s *osPackageScanner) Scan(ctx context.Context, target types.ScanTarget, options types.ScanOptions) (types.Result, bool, error) {
	found, endOfLife, err := s.Scanner.Scan(ctx, target, options)
	switch {
	case errors.Is(err, ospkgdetector.ErrUnsupportedOS):
		// Trivy's SBOM decoder skips packages without a package URL when
		// their distribution is unknown, so the target can be empty.
		if len(target.Packages) > 0 || s.listed > 0 {
			s.unsupported = distributionName(target.OS.Family, target.OS.Name)
		}
	case err == nil && len(target.Packages) > 0:
		name, readErr := withoutAdvisories(target)
		if readErr != nil {
			return found, endOfLife, readErr
		}
		s.unsupported = name
		// Trivy's next step looks up advisory details and can log a
		// warning for each vulnerability whose details are missing.
		dropKernelHeaderFindings(&found)
	}
	if err == nil {
		s.eol, err = distributionEOL(ctx, target.OS, endOfLife)
	}
	return found, endOfLife, err
}

// dropKernelHeaderFindings removes detections for packages that hold no running kernel code.
func dropKernelHeaderFindings(found *types.Result) {
	headers := map[string]bool{}
	for i := range found.Packages {
		pkg := &found.Packages[i]
		if isKernelHeader(pkg) {
			headers[pkg.Identifier.UID] = true
		}
	}
	if len(headers) > 0 {
		found.Vulnerabilities = slices.DeleteFunc(found.Vulnerabilities, func(v types.DetectedVulnerability) bool {
			return headers[v.PkgIdentifier.UID]
		})
	}
}

var (
	debianKernelHeaders = regexp.MustCompile(`^(linux(-.*)?-headers-.*|linux-kbuild-.*)$`)
	linuxSource         = regexp.MustCompile(`^linux.*$`)
)

// isKernelHeader identifies kernel headers by package type, name and source.
// Grype also requires a match through the source package (ExactIndirectMatch);
// this filter does not check how Trivy matched the advisory.
func isKernelHeader(pkg *ftypes.Package) bool {
	if pkg.Identifier.PURL == nil {
		return false
	}
	switch pkg.Identifier.PURL.Type {
	case packageurl.TypeRPM:
		return pkg.Name == "kernel-headers" && pkg.SrcName == "kernel"
	case packageurl.TypeDebian:
		if pkg.Name == "linux-libc-dev" {
			return pkg.SrcName == "linux"
		}
		return linuxSource.MatchString(pkg.SrcName) && debianKernelHeaders.MatchString(pkg.Name)
	}
	return false
}

// scanSBOM scans the SBOM against the local Trivy database and returns its
// findings, vulnerability records and the image distribution. An
// end-of-life finding precedes the package findings.
func scanSBOM(ctx context.Context, sbomPath, databaseDir string) (scanner.EngineScan, error) {
	decoded, err := readSBOM(ctx, sbomPath)
	if err != nil {
		return scanner.EngineScan{}, err
	}
	system, err := readDistribution(decoded)
	if err != nil {
		return scanner.EngineScan{}, err
	}
	if _, err := openDatabase(databaseDir); err != nil {
		return scanner.EngineScan{}, err
	}
	defer db.Close()

	memoryCache := cache.NewMemoryCache()
	sbomArtifact, err := artifactsbom.NewArtifact(sbomPath, memoryCache, artifact.Option{})
	if err != nil {
		return scanner.EngineScan{}, err
	}
	layers := repositoryApplier{Applier: applier.NewApplier(memoryCache), repository: system.repository}
	rhel := &redHatScanner{Scanner: redhat.NewScanner(), dir: databaseDir}
	packages := &osPackageScanner{
		Scanner: ospkg.NewScanner(ospkgdetector.WithDriver(ftypes.RedHat, rhel)),
		listed:  system.packages,
	}
	backend := local.NewService(layers, packages, langpkg.NewScanner(), vulnerability.NewClient(trivydb.Config{}))

	// What "trivy sbom --scanners vuln" passes.
	report, err := scan.NewService(backend, sbomArtifact).ScanArtifact(ctx, types.ScanOptions{
		PkgTypes:            types.PkgTypes,
		PkgRelationships:    ftypes.Relationships,
		Scanners:            types.Scanners{types.VulnerabilityScanner, types.SBOMScanner},
		VulnSeveritySources: []dbtypes.SourceID{"auto"},
	})
	if err != nil {
		return scanner.EngineScan{}, fmt.Errorf("failed to scan the SBOM: %w", err)
	}
	// The trivy program filters every report, which is what removes the
	// duplicates. Every severity is kept, and no ignore file is read.
	err = result.Filter(ctx, report, result.FilterOptions{
		Severities: []dbtypes.Severity{
			dbtypes.SeverityUnknown, dbtypes.SeverityLow, dbtypes.SeverityMedium,
			dbtypes.SeverityHigh, dbtypes.SeverityCritical,
		},
	})
	if err != nil {
		return scanner.EngineScan{}, fmt.Errorf("failed to filter the findings: %w", err)
	}

	scanned := mapReport(report)
	distribution := report.Metadata.OS
	if distribution != nil && distribution.Family != unknownFamily {
		scanned.Distribution = scanner.ImageDistribution(string(distribution.Family), distribution.Name, system.namespace)
		scanned.DistributionEOL = packages.eol
	}
	// The fact that the trivy program warns about, and exits on with
	// --exit-on-eol.
	if distribution != nil && distribution.Eosl {
		eol := scanner.EndOfLifeFinding(string(distribution.Family), distribution.Name)
		scanned.Findings = append([]scanner.Finding{eol}, scanned.Findings...)
	}
	scanned.UnsupportedOS = cmp.Or(rhel.unsupported, packages.unsupported)
	return scanned, nil
}

// withNow returns a context with the time that Trivy takes as now, which
// it compares the end-of-life date of a distribution with. An empty
// value leaves the clock of the machine.
func withNow(ctx context.Context, now string) (context.Context, error) {
	if now == "" {
		return ctx, nil
	}
	at, err := time.Parse(time.RFC3339Nano, now)
	if err != nil {
		return nil, err
	}
	return clock.With(ctx, at), nil
}

// mapReport returns Trivy's package findings and one vulnerability record per ID,
// choosing its text and CVSS vector independently across detections.
func mapReport(report types.Report) scanner.EngineScan {
	scanned := scanner.EngineScan{Findings: []scanner.Finding{}}
	byID := make(map[string]scanner.Vulnerability)
	candidates := make(map[string][]scanner.CVSSCandidate)
	for _, res := range report.Results {
		for _, detected := range res.Vulnerabilities {
			finding, ok := mapVulnerability(res, detected)
			if !ok {
				continue
			}
			scanned.Findings = append(scanned.Findings, finding)
			scanner.AddVulnerability(byID, scanner.Vulnerability{
				ID: finding.ID, Title: detected.Title, Description: detected.Description, URL: detected.PrimaryURL,
			})
			addCVSSCandidates(candidates, finding.ID, detected.CVSS)
		}
	}
	scanned.Vulnerabilities = scanner.VulnerabilityList(byID, candidates)
	return scanned
}

// addCVSSCandidates collects every source's vectors for an ID. Trivy's stored
// scores can include environmental metrics, so only the vectors are used.
func addCVSSCandidates(byID map[string][]scanner.CVSSCandidate, id string, cvss dbtypes.VendorCVSS) {
	for source, entry := range cvss {
		for _, vector := range [...]string{entry.V40Vector, entry.V3Vector, entry.V2Vector} {
			if vector != "" {
				byID[id] = append(byID[id], scanner.CVSSCandidate{Vector: vector, NVD: source == dbvuln.NVD})
			}
		}
	}
}

// mapVulnerability turns one vulnerability of a result of Trivy into a
// finding. It returns false for a vulnerability that the vendor says the
// package is not affected by, which is not a finding.
//
// Trivy has no EPSS score, no known-exploited list and no risk score, so
// those three fields are left unset.
func mapVulnerability(res types.Result, detected types.DetectedVulnerability) (scanner.Finding, bool) {
	state, ok := mapStatus(detected.Status)
	if !ok {
		return scanner.Finding{}, false
	}
	finding := scanner.Finding{
		ID:      detected.VulnerabilityID,
		Aliases: detected.VendorIDs,
		// Trivy puts the severity it chose among the sources in this
		// field, and writes it in its own reports. The field is
		// deprecated as a field of trivy-db, which has one per source.
		Severity: scanner.ParseSeverity(detected.Severity), //nolint:staticcheck
		State:    state,
		Package:  detected.PkgName,
		Version:  detected.InstalledVersion,
		Fix:      splitVersions(detected.FixedVersion),
		Location: location(res, detected),
	}
	// trivy-db's NVD importer stores a zero time when it cannot parse the date.
	if date := detected.PublishedDate; date != nil && !date.IsZero() {
		finding.Published = date
	}
	if purl := detected.PkgIdentifier.PURL; purl != nil {
		finding.PURL = purl.String()
		finding.Type = purl.Type
	}
	return finding, true
}

// mapStatus maps the eight statuses of trivy-db to the four fix states.
// It returns false for not_affected.
func mapStatus(status dbtypes.Status) (scanner.FixState, bool) {
	switch status {
	case dbtypes.StatusFixed:
		return scanner.FixStateFixed, true
	case dbtypes.StatusAffected, dbtypes.StatusFixDeferred:
		return scanner.FixStateNotFixed, true
	case dbtypes.StatusWillNotFix, dbtypes.StatusEndOfLife:
		return scanner.FixStateWontFix, true
	case dbtypes.StatusNotAffected:
		return "", false
	default:
		// StatusUnknown, StatusUnderInvestigation,
		// and a status that a later trivy-db adds.
		return scanner.FixStateUnknown, true
	}
}

// splitVersions splits the fixed versions of a vulnerability, which
// Trivy writes as one string such as "1.26.12, 1.27.5".
func splitVersions(fixed string) []string {
	var versions []string
	for version := range strings.SplitSeq(fixed, ",") {
		if version = strings.TrimSpace(version); version != "" {
			versions = append(versions, version)
		}
	}
	return versions
}

// location returns the file of the image that the package of a
// vulnerability was found in. Trivy has it for a language package only:
// as the path of the package, for the kinds of packages it reports
// together, such as the Java archives of an image, and otherwise as the
// target of the result, which is the binary or the lock file. For an OS
// package the target is the name of the scanned file, the SBOM itself,
// so the location is empty.
func location(res types.Result, detected types.DetectedVulnerability) string {
	if res.Class != types.ClassLangPkg {
		return ""
	}
	if detected.PkgPath != "" {
		return detected.PkgPath
	}
	if res.Target == langpkg.PkgTargets[res.Type] {
		// The name of a kind of packages, such as "Java", is no file.
		return ""
	}
	return res.Target
}
