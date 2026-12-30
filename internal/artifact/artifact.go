// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

// Package artifact writes the files of the archive that a VulnerabilityScan
// publishes as an ExternalArtifact: scan.csv, index.csv, one file per scanned
// image, suppressed.csv and vulnerabilities.csv. See docs/api/v1/artifact.md.
//
// The package fills a directory and counts what it wrote. It does not make
// the archive, name it or serve it.
package artifact

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// ScanFile is the name of the file that says how the results were made.
	ScanFile = "scan.csv"

	// IndexFile is the name of the file with one line per image.
	IndexFile = "index.csv"

	// SuppressedFile is the name of the file with the findings
	// that VEX statements took out.
	SuppressedFile = "suppressed.csv"

	// VulnerabilitiesFile describes the vulnerabilities in the finding files.
	VulnerabilitiesFile = "vulnerabilities.csv"

	// ImagesDir is the name of the directory with the files of the images.
	ImagesDir = "images"

	// MaxErrorLength is the number of characters at which
	// the error column of the index is cut.
	MaxErrorLength = 256
)

// unknownError is the text of the error column
// when a failed image has an error with no text.
const unknownError = "unknown error"

// severities lists the severities of the API from the highest to the lowest,
// which is their order in the columns of the index and in scan.csv.
var severities = []fluxcdv1.Severity{
	fluxcdv1.SeverityCritical,
	fluxcdv1.SeverityHigh,
	fluxcdv1.SeverityMedium,
	fluxcdv1.SeverityLow,
	fluxcdv1.SeverityUnknown,
}

var (
	scanHeader = []string{"scanner", "version", "severities"}

	vulnerabilityHeader = []string{"id", "aliases", "title", "description", "url"}

	indexHeader = []string{
		"file", "image", "platform", "workloads", "critical", "high", "medium", "low", "unknown",
		"fixed", "kev", "total", "suppressed", "unsupported_os", "error",
	}

	findingHeader = []string{
		"severity", "state", "id", "aliases", "package", "version", "fix", "type",
		"epss", "kev", "risk", "location", "workloads", "published_date", "first_seen",
	}

	suppressedHeader = slices.Concat(
		[]string{"vex", "justification"}, findingHeader[:colPublishedDate],
		[]string{"file", "document", "impact_statement"}, findingHeader[colPublishedDate:],
	)
)

// Scan is the result of one scan round of a namespace:
// how the results were made and what was found in each image.
type Scan struct {
	// Scanner is the name of the scanner engine, grype or trivy.
	// It cannot be empty.
	Scanner string

	// Version is the version of that engine. It cannot be empty.
	Version string

	// KnownExploited says that the engine has a known-exploited list.
	// When false, the kev columns are empty and the status
	// has no count of known-exploited findings.
	KnownExploited bool

	// Severities is the list of severities to report, in any order.
	// Empty means all five.
	Severities []fluxcdv1.Severity

	// Images lists the images that the selected pods run, in any order.
	// An image is listed once per platform.
	Images []Image

	// OnFailure, when set, receives the index in Images and the error cell
	// of each failed row, in the order of index.csv.
	OnFailure func(index int, message string)
}

// Image is one image of a namespace on one platform,
// with its findings or with the reason it has none.
type Image struct {
	// Reference is the image as the pod names it, with a digest, such as
	// docker.io/valkey/valkey@sha256:1789cb99... It is read as the
	// container runtimes read it: a tag is ignored and a reference without
	// a registry is one of Docker Hub. An image that could not be scanned
	// can have any reference, such as docker.io/library/git-signer:trial.
	// Spaces and line breaks around the reference are not part of it.
	Reference string

	// OS is the operating system of the platform, such as linux.
	OS string

	// Arch is the architecture of the platform, such as arm64,
	// with its variant when it has one, such as arm/v7.
	Arch string

	// Workloads names the workloads that run the image,
	// each as Kind/name, in any order.
	Workloads []string

	// Error says why the image could not be scanned. When it is set,
	// the findings of the image are ignored and are not checked.
	Error string

	// UnsupportedOS names the distribution whose OS packages the engine
	// could not match. Its other findings are written as usual.
	UnsupportedOS string

	// Findings holds the findings that no VEX statement took out.
	// Each one is a line of the file of the image, also when two are equal.
	Findings []scanner.Finding

	// Suppressed holds the findings that VEX statements took out.
	Suppressed []Suppressed

	// Vulnerabilities describes the IDs in Findings and Suppressed.
	Vulnerabilities []scanner.Vulnerability
}

// Suppressed is a finding that a VEX statement took out,
// with what the statement says about it.
type Suppressed struct {
	// Finding is the finding as the scanner reported it.
	Finding scanner.Finding

	// Status is the status of the statement, not_affected or fixed.
	Status fluxcdv1.VEXStatus

	// Justification is the justification of the statement. It can be empty.
	Justification fluxcdv1.VEXJustification

	// Document is the path of the OpenVEX document in the Flux source's artifact.
	// It is empty for an inline statement.
	Document string

	// ImpactStatement is the impact statement of the statement.
	// It can be empty.
	ImpactStatement string
}

// Result holds the coverage and findings reported in the scan status.
type Result struct {
	// Coverage counts the lines of the index: the images with
	// a file and the images with an error.
	Coverage fluxcdv1.Coverage

	// Findings reports finding counts and the latest dates for each
	// selected severity. KnownExploited is nil when the engine has no such list.
	Findings fluxcdv1.Findings
}

// Write writes the files of the artifact of a namespace into dir and returns
// the counts of what it wrote. firstSeen takes the input image index and the
// index within its Findings followed by its Suppressed findings.
// The same scan and first-seen dates give the same bytes,
// whatever the order of its slices. Images with an unsupported distribution
// have a file but are counted separately from scanned images.
//
// The directory is created when it does not exist. A directory that holds
// anything is an error and is left as it is, since a file of an earlier scan
// would end up in the archive. Files are never written outside of dir. The
// directory belongs to the caller: no other writer uses it at the same time.
//
// An image reference is read as the container runtimes read it. A tag is
// ignored, a reference without a registry is one of Docker Hub and the
// registry is lower-cased, so every spelling of an image is one image, which
// is written to the index as <registry>/<repository>@<digest>.
//
// An image is written as failed, with an error line in the index and no file,
// when it has an error, when its reference is not the name of an image with a
// digest, when its platform cannot be part of a file name, or when its file
// name is taken by an image that comes before it in the index. Its findings
// are then not written and not counted, and OnFailure receives the error.
// Its reference is written as it was given. The index is sorted by image
// name when the reference has one, and by reference otherwise.
//
// The caller passes each finding once, either kept or suppressed. Write does
// not look for a finding that is listed in both, or twice: each one is a line.
// A severity that is not one of the five is written as unknown, except
// negligible which is written as low, and a fix state that is not known is
// written as unknown. The findings of an image are ordered on the risk as it
// is written to the file, which is rounded.
//
// What an engine does not know is decided by the data and not by the name of
// the engine: the epss and risk columns are empty for a finding without the
// score, and the kev columns are empty when KnownExploited is false.
//
// An error is returned for a mistake of the caller, before anything is
// created: a scanner name or version that is empty, a selected severity that
// is not known, two images that are the same image on the same platform,
// whatever their spelling, and a suppressed finding whose VEX status is not
// known. An image with an error is not checked beyond that error. An error
// is also returned when a file cannot be written. The directory may then
// hold some of the files and has to be removed by the caller.
func Write(dir string, scan Scan, firstSeen func(image, finding int) time.Time) (Result, error) {
	entries, err := prepare(scan)
	if err != nil {
		return Result{}, err
	}

	opts := options{
		selected:       selectSeverities(scan.Severities),
		knownExploited: scan.KnownExploited,
		firstSeen:      firstSeen,
	}

	var (
		tables     []table
		index      [][]string
		suppressed [][]string
		coverage   fluxcdv1.Coverage
		total      counts
	)
	taken := newFileSet()
	vulnerabilities := make(vulnerabilityRows)
	for _, e := range entries {
		workloads := joinList(e.image.Workloads)
		platform := ""
		if e.image.OS != "" && e.image.Arch != "" {
			platform = cleanCell(e.image.OS + "/" + e.image.Arch)
		}

		file, reason := resolveFile(e, taken)
		if reason != "" {
			index = append(index, failedIndexRow(e.reference, platform, workloads, reason))
			coverage.Failed++
			if scan.OnFailure != nil {
				scan.OnFailure(e.index, reason)
			}
			continue
		}

		opts.image = e.index
		findings := opts.findingRows(e.image.Findings, workloads)
		suppressedRows := opts.suppressedRows(e.image.Suppressed, workloads, file, len(e.image.Findings))

		c := countFindings(findings)
		c.suppressed = len(suppressedRows)
		total.add(c)
		if e.image.UnsupportedOS != "" {
			coverage.Unsupported++
		} else {
			coverage.Scanned++
		}

		index = append(index, opts.indexRow(file, e.name.String(), platform, workloads, e.image.UnsupportedOS, c))
		suppressed = append(suppressed, suppressedRows...)
		cells := cellsOf(findings)
		tables = append(tables, table{name: file, header: findingHeader, rows: cells})
		vulnerabilities.addImage(e.image.Vulnerabilities, cells, suppressedRows)
	}

	tables = append(tables,
		table{name: ScanFile, header: scanHeader, rows: [][]string{opts.scanRow(scan)}},
		table{name: IndexFile, header: indexHeader, rows: index},
	)
	if len(suppressed) > 0 {
		tables = append(tables, table{name: SuppressedFile, header: suppressedHeader, rows: suppressed})
	}
	if len(vulnerabilities) > 0 {
		tables = append(tables, table{name: VulnerabilitiesFile, header: vulnerabilityHeader, rows: vulnerabilities.cells()})
	}

	if err := writeTables(dir, tables); err != nil {
		return Result{}, err
	}

	return Result{Coverage: coverage, Findings: opts.findings(total)}, nil
}

// entry is an image of a scan with its original index and parsed reference.
type entry struct {
	image Image
	index int

	// reference is the reference as it was given, cleaned as any cell.
	reference string

	// name is the name of the image. It is set when nameErr is nil.
	name imageName

	// nameErr says why the reference is not the name of an image.
	nameErr error

	// identity is what the image is compared and sorted by: its name,
	// or its reference when it has no name.
	identity string
}

// newEntry reads the reference of an image.
func newEntry(image Image) entry {
	e := entry{image: image, reference: cleanCell(image.Reference)}
	e.name, e.nameErr = parseImageName(e.reference)
	e.identity = e.reference
	if e.nameErr == nil {
		e.identity = e.name.String()
	}
	return e
}

// ImageIdentity returns the reference Write compares within a platform: the
// canonical image name when it has one, otherwise the cleaned CSV cell.
func ImageIdentity(reference string) string {
	return newEntry(Image{Reference: reference}).identity
}

// prepare checks what the caller is responsible for and returns the images
// in index order, retaining their positions in scan.Images. What comes from
// the cluster, such as an image reference that cannot be read, is never a
// reason to fail.
func prepare(scan Scan) ([]entry, error) {
	var errs []error
	if cleanCell(scan.Scanner) == "" {
		errs = append(errs, errors.New("scanner name is empty"))
	}
	if cleanCell(scan.Version) == "" {
		errs = append(errs, errors.New("scanner version is empty"))
	}
	for _, severity := range scan.Severities {
		if !slices.Contains(severities, severity) {
			errs = append(errs, fmt.Errorf("severity %q is not known", severity))
		}
	}

	type key struct{ identity, os, arch string }
	seen := make(map[key]struct{}, len(scan.Images))
	entries := make([]entry, 0, len(scan.Images))
	for i, image := range scan.Images {
		e := newEntry(image)
		e.index = i
		entries = append(entries, e)

		k := key{identity: e.identity, os: image.OS, arch: image.Arch}
		if _, ok := seen[k]; ok {
			errs = append(errs, fmt.Errorf("image %q is listed twice for platform %s/%s",
				e.identity, image.OS, image.Arch))
		}
		seen[k] = struct{}{}

		// The findings of an image with an error are ignored, the wrong ones too.
		if image.Error != "" {
			continue
		}
		for _, s := range image.Suppressed {
			if s.Status != fluxcdv1.VEXStatusNotAffected && s.Status != fluxcdv1.VEXStatusFixed {
				errs = append(errs, fmt.Errorf("image %q: VEX status %q of finding %q is not known",
					e.identity, s.Status, s.Finding.ID))
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}

	// No two entries are equal in all three, so the order is total.
	slices.SortFunc(entries, func(a, b entry) int {
		return cmp.Or(
			strings.Compare(a.identity, b.identity),
			strings.Compare(a.image.OS, b.image.OS),
			strings.Compare(a.image.Arch, b.image.Arch),
		)
	})
	return entries, nil
}

// resolveFile returns the path of the file of an image in the archive,
// or the reason why the image is written as failed. A file is given to
// one image only: the path is added to the taken set.
func resolveFile(e entry, taken *fileSet) (file string, reason string) {
	if e.image.Error != "" {
		return "", errorText(e.image.Error)
	}
	if e.nameErr != nil {
		return "", e.nameErr.Error()
	}
	file, err := imageFile(e.name, e.image.OS, e.image.Arch)
	if err != nil {
		return "", err.Error()
	}
	if !taken.add(file) {
		return "", errFileTaken.Error()
	}
	return file, ""
}

// errorText makes the error of an image fit the error column:
// one line, cut to MaxErrorLength, and never empty.
func errorText(s string) string {
	if text := cutText(cleanCell(s), MaxErrorLength); text != "" {
		return text
	}
	return unknownError
}

// options holds the severity selection, engine capabilities and history lookup used to write rows.
type options struct {
	// selected says for each entry of severities whether it is reported.
	selected [5]bool

	// knownExploited says that the engine has a known-exploited list.
	knownExploited bool

	image     int
	firstSeen func(image, finding int) time.Time
}

// selectSeverities turns the list of severities of the spec
// into a set. An empty list selects all five.
func selectSeverities(list []fluxcdv1.Severity) [5]bool {
	var selected [5]bool
	for rank, severity := range severities {
		selected[rank] = len(list) == 0 || slices.Contains(list, severity)
	}
	return selected
}

// scanRow returns the one line of scan.csv.
func (o options) scanRow(scan Scan) []string {
	var selected []string
	for rank, severity := range severities {
		if o.selected[rank] {
			selected = append(selected, string(severity))
		}
	}
	return []string{cleanCell(scan.Scanner), cleanCell(scan.Version), strings.Join(selected, listSeparator)}
}

// counts holds finding counts and dates for one image or all images.
type counts struct {
	// The arrays follow the order of severities.
	severity        [5]int
	latestPublished [5]*time.Time
	latestFirstSeen [5]*time.Time

	fixed      int
	kev        int
	total      int
	suppressed int
}

// add merges an image's counts and dates into the scan totals.
func (c *counts) add(other counts) {
	for rank := range c.severity {
		c.severity[rank] += other.severity[rank]
		c.latestPublished[rank] = later(c.latestPublished[rank], other.latestPublished[rank])
		c.latestFirstSeen[rank] = later(c.latestFirstSeen[rank], other.latestFirstSeen[rank])
	}
	c.fixed += other.fixed
	c.kev += other.kev
	c.total += other.total
	c.suppressed += other.suppressed
}

// later returns the later of two known times, or nil if neither is known.
func later(a, b *time.Time) *time.Time {
	if a == nil || (b != nil && b.After(*a)) {
		return b
	}
	return a
}

// countFindings counts the lines of the file of an image by reading their
// cells, so that a search of the file returns what the counts say. A finding
// has a fixed version when its fix cell is not empty, whatever its state.
func countFindings(rows []findingRow) counts {
	var c counts
	for i := range rows {
		row := &rows[i]
		c.severity[row.severity]++
		c.latestPublished[row.severity] = later(c.latestPublished[row.severity], row.published)
		c.latestFirstSeen[row.severity] = later(c.latestFirstSeen[row.severity], &row.firstSeen)
		c.total++
		if row.cells[colFix] != "" {
			c.fixed++
		}
		if row.cells[colKEV] != "" {
			c.kev++
		}
	}
	return c
}

// indexRow returns the line of the index of a scanned image. The count
// of a severity that is not selected is blank, and so is the count of
// known-exploited findings when the engine has no such list. An unsupported
// distribution is named next to the counts.
func (o options) indexRow(file, reference, platform, workloads, unsupportedOS string, c counts) []string {
	row := make([]string, 0, len(indexHeader))
	row = append(row, file, reference, platform, workloads)
	for rank, count := range c.severity {
		row = append(row, blankUnless(o.selected[rank], count))
	}
	return append(row,
		strconv.Itoa(c.fixed),
		blankUnless(o.knownExploited, c.kev),
		strconv.Itoa(c.total),
		strconv.Itoa(c.suppressed),
		cleanCell(unsupportedOS),
		"",
	)
}

// failedIndexRow returns the line of the index of an image that could
// not be scanned: its platform when known, no file, no counts and a reason.
func failedIndexRow(reference, platform, workloads, reason string) []string {
	row := make([]string, len(indexHeader))
	row[1] = reference
	row[2] = platform
	row[3] = workloads
	row[len(row)-1] = reason
	return row
}

// blankUnless writes a count, or nothing when the count does not apply.
func blankUnless(applies bool, count int) string {
	if !applies {
		return ""
	}
	return strconv.Itoa(count)
}

// findings returns the finding counts and dates for the scan status.
func (o options) findings(c counts) fluxcdv1.Findings {
	severity := func(s fluxcdv1.Severity) *fluxcdv1.SeverityFindings {
		rank := slices.Index(severities, s)
		if !o.selected[rank] {
			return nil
		}
		result := &fluxcdv1.SeverityFindings{Count: c.severity[rank]}
		if seen := c.latestFirstSeen[rank]; seen != nil {
			result.LatestFirstSeen = new(metav1.NewTime(*seen))
		}
		if published := c.latestPublished[rank]; published != nil {
			result.LatestPublished = new(metav1.NewTime(published.UTC()))
		}
		return result
	}
	findings := fluxcdv1.Findings{
		Critical:   severity(fluxcdv1.SeverityCritical),
		High:       severity(fluxcdv1.SeverityHigh),
		Medium:     severity(fluxcdv1.SeverityMedium),
		Low:        severity(fluxcdv1.SeverityLow),
		Unknown:    severity(fluxcdv1.SeverityUnknown),
		Fixable:    c.fixed,
		Suppressed: c.suppressed,
	}
	if o.knownExploited {
		findings.KnownExploited = new(c.kev)
	}
	return findings
}
