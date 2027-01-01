// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package artifact

import (
	"encoding/csv"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	valkeyFile  = "images/docker.io/valkey/valkey/1789cb9924bd-linux-arm64.csv"
	nubisFile   = "images/ghcr.io/nubis-weather/nubis/1679b085581f-linux-arm64.csv"
	dpkgStatus  = "/var/lib/dpkg/status"
	cacheDeploy = "Deployment/cache"
)

var (
	valkeyImage   = "docker.io/valkey/valkey@" + digest("1789cb9924bd")
	nubisImage    = "ghcr.io/nubis-weather/nubis@" + digest("1679b085581f")
	sandboxImage  = "registry.k8s.io/agent-sandbox/agent-sandbox-controller@" + digest("3f1572c6bb2b")
	firstSeenTime = new(metav1.NewTime(time.Date(2026, 12, 26, 14, 5, 0, 0, time.UTC)))
)

func firstSeen(int, int) time.Time {
	return firstSeenTime.Time
}

// digest returns a sha256 digest that starts with the given hex characters.
func digest(prefix string) string {
	return "sha256:" + prefix + strings.Repeat("0", 64-len(prefix))
}

// sqliteFinding is the first finding of the image file example of the spec,
// which is also the finding of its suppressed.csv example.
func sqliteFinding() scanner.Finding {
	return scanner.Finding{
		ID:        "CVE-2026-119586",
		Severity:  fluxcdv1.SeverityHigh,
		State:     scanner.FixStateWontFix,
		Package:   "libsqlite3-0",
		Version:   "3.46.1-7+deb13u2",
		PURL:      "pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2?arch=arm64&upstream=sqlite3",
		Type:      "deb",
		Location:  dpkgStatus,
		EPSS:      new(1.6),
		Risk:      new(1.26),
		Published: new(time.Date(2026, 12, 7, 23, 30, 0, 0, time.FixedZone("UTC-2", -2*60*60))),
	}
}

// perlFinding is the second finding of the image file example of the spec.
func perlFinding() scanner.Finding {
	return scanner.Finding{
		ID:        "CVE-2026-151129",
		Severity:  fluxcdv1.SeverityCritical,
		State:     scanner.FixStateNotFixed,
		Package:   "perl-base",
		Version:   "5.40.1-6+deb13u1",
		PURL:      "pkg:deb/debian/perl-base@5.40.1-6%2Bdeb13u1?arch=arm64&upstream=perl",
		Type:      "deb",
		Location:  dpkgStatus,
		EPSS:      new(0.8),
		Risk:      new(0.74),
		Published: new(time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)),
	}
}

// stdlibFinding is the third finding of the image file example of the spec.
func stdlibFinding() scanner.Finding {
	return scanner.Finding{
		ID:        "GO-2026-7052",
		Aliases:   []string{"CVE-2026-97047"},
		Severity:  fluxcdv1.SeverityHigh,
		State:     scanner.FixStateFixed,
		Package:   "stdlib",
		Version:   "go1.27.4",
		Fix:       []string{"1.27.5"},
		PURL:      "pkg:golang/stdlib@1.27.4",
		Type:      "golang",
		Location:  "/agent-sandbox-controller",
		EPSS:      new(1.3),
		Risk:      new(0.94),
		Published: new(time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)),
	}
}

// sqliteSuppressed is the finding of the suppressed.csv example of the spec.
func sqliteSuppressed() Suppressed {
	return Suppressed{
		Finding:         sqliteFinding(),
		Status:          fluxcdv1.VEXStatusNotAffected,
		Justification:   fluxcdv1.VEXVulnerableCodeNotInExecutePath,
		ImpactStatement: "Valkey does not use sqlite",
	}
}

// fillers returns n findings of a severity that differ in ID and package.
// The first fixed of them have a fixed version. Their risk is below the
// one of the findings of the spec, and no two have the same.
func fillers(severity fluxcdv1.Severity, n, fixed int) []scanner.Finding {
	rank := slices.Index(severities, severity)
	findings := make([]scanner.Finding, 0, n)
	for i := range n {
		f := scanner.Finding{
			ID:       fmt.Sprintf("CVE-2026-2%d%04d", rank, i),
			Severity: severity,
			State:    scanner.FixStateNotFixed,
			Package:  fmt.Sprintf("lib%s%d", severity, i),
			Version:  "1.0.0-1",
			Type:     "deb",
			Location: dpkgStatus,
			EPSS:     new(0.1),
			Risk:     new(0.5 - float64(rank)/10 - float64(i)/2000),
		}
		if i < fixed {
			f.State = scanner.FixStateFixed
			f.Fix = []string{"1.0.1-1"}
		}
		findings = append(findings, f)
	}
	return findings
}

// specExample returns the scan behind the index.csv example of the spec:
// the image that failed, valkey with 233 findings and one suppressed, and
// nubis with 12 findings. Of the 21 fixed findings of valkey, 6 are
// critical or high.
func specExample() Scan {
	valkey := slices.Concat(
		[]scanner.Finding{perlFinding()},
		fillers(fluxcdv1.SeverityCritical, 1, 0),
		fillers(fluxcdv1.SeverityHigh, 68, 6),
		fillers(fluxcdv1.SeverityMedium, 94, 15),
		fillers(fluxcdv1.SeverityLow, 69, 0),
	)
	nubis := slices.Concat(
		fillers(fluxcdv1.SeverityHigh, 9, 9),
		fillers(fluxcdv1.SeverityMedium, 3, 3),
	)
	return Scan{
		Scanner:        "grype",
		Version:        "0.124.0",
		KnownExploited: true,
		Images: []Image{
			{
				Reference:       valkeyImage,
				OS:              "linux",
				Arch:            "arm64",
				Distribution:    "debian 13",
				DistributionEOL: "2027-05-01",
				Workloads:       []string{cacheDeploy},
				Findings:        valkey,
				Suppressed:      []Suppressed{sqliteSuppressed()},
			},
			{
				Reference: nubisImage,
				OS:        "linux",
				Arch:      "arm64",
				Workloads: []string{"Deployment/nubis"},
				Findings:  nubis,
			},
			{
				Reference: "docker.io/library/git-signer:trial",
				OS:        "linux",
				Arch:      "arm64",
				Workloads: []string{"Deployment/git-signer"},
				Error:     "image has no registry digest",
			},
		},
	}
}

// readTree returns the files under a directory, by their path with forward
// slashes. A directory that does not exist has no files.
func readTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	tree := make(map[string]string)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && path == dir {
				return filepath.SkipAll
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		tree[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatalf("failed to read %s: %v", dir, err)
	}
	return tree
}

// fileNames returns the sorted paths of a tree.
func fileNames(tree map[string]string) []string {
	return slices.Sorted(maps.Keys(tree))
}

// expectTree compares the files written with the files expected, one by
// one, so that a failure names the file.
func expectTree(g Gomega, got, want map[string]string) {
	g.Expect(fileNames(got)).To(Equal(fileNames(want)))
	for name, content := range want {
		g.Expect(got[name]).To(Equal(content), name)
	}
}

// records parses a CSV file and returns its lines without the header.
// It fails when the file is not valid CSV, when a line has not the number
// of cells of the header, and when a cell holds a line break, another
// control character or spaces around its text.
func records(g Gomega, content string, header []string) [][]string {
	r := csv.NewReader(strings.NewReader(content))
	r.FieldsPerRecord = len(header)
	all, err := r.ReadAll()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(all).ToNot(BeEmpty())
	g.Expect(all[0]).To(Equal(header))
	g.Expect(strings.Count(content, "\n")).To(Equal(len(all)), "one line per record")
	for _, cells := range all {
		for _, cell := range cells {
			g.Expect(cleanCell(cell)).To(Equal(cell))
		}
	}
	return all[1:]
}

// lines returns the lines of a file without the header.
func lines(content string) []string {
	all := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	return all[1:]
}

func TestWrite_SpecExample(t *testing.T) {
	perlPublished := new(metav1.NewTime(perlFinding().Published.UTC()))
	tests := []struct {
		name       string
		golden     string
		severities []fluxcdv1.Severity
		wantLines  map[string]int
		want       Result
	}{
		{
			name:      "every severity",
			golden:    "spec",
			wantLines: map[string]int{valkeyFile: 233, nubisFile: 12},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 2, Failed: 1},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 2, LatestFirstSeen: firstSeenTime, LatestPublished: perlPublished},
					High:           &fluxcdv1.SeverityFindings{Count: 77, LatestFirstSeen: firstSeenTime},
					Medium:         &fluxcdv1.SeverityFindings{Count: 97, LatestFirstSeen: firstSeenTime},
					Low:            &fluxcdv1.SeverityFindings{Count: 69, LatestFirstSeen: firstSeenTime},
					Unknown:        &fluxcdv1.SeverityFindings{Count: 0},
					Fixable:        33,
					KnownExploited: new(0),
					Suppressed:     1,
				},
			},
		},
		{
			name:       "critical and high",
			golden:     "spec-critical-high",
			severities: []fluxcdv1.Severity{fluxcdv1.SeverityCritical, fluxcdv1.SeverityHigh},
			wantLines:  map[string]int{valkeyFile: 70, nubisFile: 9},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 2, Failed: 1},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 2, LatestFirstSeen: firstSeenTime, LatestPublished: perlPublished},
					High:           &fluxcdv1.SeverityFindings{Count: 77, LatestFirstSeen: firstSeenTime},
					Fixable:        15,
					KnownExploited: new(0),
					Suppressed:     1,
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			scan := specExample()
			scan.Severities = tt.severities
			dir := filepath.Join(t.TempDir(), "artifact")
			got, err := Write(dir, scan, firstSeen)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(got).To(Equal(tt.want))

			// scan.csv, index.csv and suppressed.csv are the examples of the
			// spec, with the digests in full.
			tree := readTree(t, dir)
			golden := readTree(t, filepath.Join("testdata", tt.golden))
			g.Expect(golden).To(HaveLen(3))
			for name, content := range golden {
				g.Expect(tree[name]).To(Equal(content), name)
			}

			g.Expect(fileNames(tree)).To(Equal([]string{
				valkeyFile, nubisFile, IndexFile, ScanFile, SuppressedFile, VulnerabilitiesFile,
			}))
			for name, count := range tt.wantLines {
				g.Expect(records(g, tree[name], findingHeader)).To(HaveLen(count), name)
			}

			// The perl-base finding has the highest risk left in the valkey
			// file, since the sqlite finding is suppressed.
			g.Expect(lines(tree[valkeyFile])[0]).To(Equal("critical,not-fixed,CVE-2026-151129,,perl-base," +
				"5.40.1-6+deb13u1,,deb,0.8,,0.74,/var/lib/dpkg/status,Deployment/cache,2026-12-14,2026-12-26"))
			g.Expect(tree[valkeyFile]).ToNot(ContainSubstring("CVE-2026-119586"))
		})
	}
}

func TestWrite_LatestPublished(t *testing.T) {
	sqlite := sqliteFinding()
	earlier := sqlite
	earlier.Published = new(sqlite.Published.Add(-time.Minute))
	later := sqlite.Published.Add(time.Minute)
	suppressed := sqliteSuppressed()
	suppressed.Finding.Published = new(later.Add(time.Minute))

	tests := []struct {
		name            string
		stdlibPublished time.Time
		wantLatest      time.Time
	}{
		{"latest in supported image", *earlier.Published, *sqlite.Published},
		{"latest in unsupported image", later, later},
		{"same instant in different zones", sqlite.Published.In(time.FixedZone("UTC+3", 3*60*60)), *sqlite.Published},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			stdlib := stdlibFinding()
			stdlib.Published = &tt.stdlibPublished
			findings := []scanner.Finding{sqlite, earlier}
			scan := Scan{Scanner: "grype", Version: "0.124.0", Images: []Image{
				{Reference: valkeyImage, OS: "linux", Arch: "arm64", Findings: findings, Suppressed: []Suppressed{suppressed}},
				{Reference: sandboxImage, OS: "linux", Arch: "arm64", UnsupportedOS: "custom", Findings: []scanner.Finding{stdlib}},
			}}
			for range 2 {
				result, err := Write(t.TempDir(), scan, firstSeen)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(result.Coverage).To(Equal(fluxcdv1.Coverage{Scanned: 1, Unsupported: 1}))
				g.Expect(result.Findings.High).To(Equal(&fluxcdv1.SeverityFindings{
					Count: 3, LatestFirstSeen: firstSeenTime, LatestPublished: new(metav1.NewTime(tt.wantLatest.UTC())),
				}))
				slices.Reverse(findings)
				slices.Reverse(scan.Images)
			}
		})
	}
}

func TestWrite_Vulnerabilities(t *testing.T) {
	g := NewWithT(t)
	const vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
	shared := stdlibFinding()
	alsoSuppressed := shared
	alsoSuppressed.Aliases = []string{"GO-ALIAS", shared.ID, shared.Aliases[0], "ALIAS-1"}
	shared.Aliases = append(shared.Aliases, "ALIAS-2")
	low := perlFinding()
	low.Severity = fluxcdv1.SeverityLow
	scan := Scan{Scanner: "trivy", Version: "0.77.0", Severities: []fluxcdv1.Severity{"critical", "high"}, Images: []Image{
		{Reference: nubisImage, OS: "linux", Arch: "arm64", Suppressed: []Suppressed{
			{Finding: alsoSuppressed, Status: fluxcdv1.VEXStatusFixed},
			sqliteSuppressed(),
		}, Vulnerabilities: []scanner.Vulnerability{
			{ID: shared.ID, Title: "Other title", Description: "Other text", URL: "https://example.org/other",
				CVSS: new(0.0), CVSSVector: vector},
			{ID: sqliteFinding().ID, Description: "Only suppressed"},
		}},
		{Reference: valkeyImage, OS: "linux", Arch: "arm64", Findings: []scanner.Finding{
			scanner.EndOfLifeFinding("debian", "10"), shared, low,
		}, Vulnerabilities: []scanner.Vulnerability{
			{ID: shared.ID, Title: "First title", Description: "First text", URL: "https://example.org/first"},
			{ID: low.ID, Description: "Unselected", CVSS: new(0.0), CVSSVector: vector},
		}},
	}}
	want := [][]string{
		{sqliteFinding().ID, "", "high", "", "", "", "Only suppressed", ""},
		{shared.ID, "ALIAS-1;ALIAS-2;CVE-2026-97047;GO-ALIAS", "high", "0.0", vector, "First title", "First text", "https://example.org/first"},
	}
	var previous map[string]string
	for range 2 {
		dir := t.TempDir()
		_, err := Write(dir, scan, firstSeen)
		g.Expect(err).NotTo(HaveOccurred())
		tree := readTree(t, dir)
		g.Expect(records(g, tree[VulnerabilitiesFile], vulnerabilityHeader)).To(Equal(want))
		if previous != nil {
			expectTree(g, tree, previous)
		}
		previous = tree
		for _, image := range scan.Images {
			slices.Reverse(image.Vulnerabilities)
			slices.Reverse(image.Suppressed)
			slices.Reverse(image.Findings)
		}
		slices.Reverse(scan.Images)
	}
}

func TestWrite_VulnerabilityTextInIndexOrder(t *testing.T) {
	f := sqliteFinding()
	const vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
	for _, tt := range []struct {
		name          string
		first, second scanner.Vulnerability
		want          []string
	}{
		{"empty then described", scanner.Vulnerability{}, scanner.Vulnerability{Description: "later"}, []string{"", "", "", "later", ""}},
		{"link then described", scanner.Vulnerability{URL: "first"}, scanner.Vulnerability{Description: "later"}, []string{"", "", "", "later", ""}},
		{"empty then title", scanner.Vulnerability{}, scanner.Vulnerability{Title: "later"}, []string{"", "", "later", "", ""}},
		{"link then title", scanner.Vulnerability{URL: "first"}, scanner.Vulnerability{Title: "later"}, []string{"", "", "", "", "first"}},
		{"first pair and later description", scanner.Vulnerability{CVSSVector: vector, CVSS: new(7.5)},
			scanner.Vulnerability{Description: "later", CVSSVector: "AV:N/AC:L/Au:N/C:C/I:C/A:C", CVSS: new(10.0)},
			[]string{"7.5", vector, "", "later", ""}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			tt.first.ID, tt.second.ID = f.ID, f.ID
			scan := Scan{Scanner: "trivy", Version: "0.77.0", Images: []Image{
				{Reference: valkeyImage, OS: "linux", Arch: "arm64", Findings: []scanner.Finding{f}, Vulnerabilities: []scanner.Vulnerability{tt.first}},
				{Reference: nubisImage, OS: "linux", Arch: "arm64", Findings: []scanner.Finding{f}, Vulnerabilities: []scanner.Vulnerability{tt.second}},
			}}
			dir := t.TempDir()
			_, err := Write(dir, scan, firstSeen)
			g.Expect(err).NotTo(HaveOccurred())
			rows := records(g, readTree(t, dir)[VulnerabilitiesFile], vulnerabilityHeader)
			g.Expect(rows).To(Equal([][]string{append([]string{f.ID, "", "high"}, tt.want...)}))
		})
	}
}

func TestWrite_VulnerabilitySeverity(t *testing.T) {
	const vector = "AV:N/AC:L/Au:N/C:C/I:C/A:C"
	active := sqliteFinding()
	suppressed := sqliteSuppressed()
	active.Severity = fluxcdv1.SeverityMedium
	accepted := active
	accepted.Severity = fluxcdv1.SeverityCritical
	for _, tt := range []struct {
		name   string
		filter []fluxcdv1.Severity
		want   string
	}{
		{"accepted is highest", nil, "critical"},
		{"suppressed is highest selected", []fluxcdv1.Severity{"medium", "high"}, "high"},
		{"only active selected", []fluxcdv1.Severity{"medium"}, "medium"},
		{"first image has no selected lines", []fluxcdv1.Severity{"critical"}, "critical"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			dir := t.TempDir()
			_, err := Write(dir, Scan{Scanner: "grype", Version: "0.124.0", Severities: tt.filter, Images: []Image{
				{Reference: valkeyImage, OS: "linux", Arch: "arm64", Findings: []scanner.Finding{active}, Suppressed: []Suppressed{suppressed},
					Vulnerabilities: []scanner.Vulnerability{{ID: active.ID, CVSS: new(10.0), CVSSVector: vector}}},
				{Reference: nubisImage, OS: "linux", Arch: "arm64", Accepted: []Accepted{{Finding: accepted}}},
			}}, firstSeen)
			g.Expect(err).NotTo(HaveOccurred())
			rows := records(g, readTree(t, dir)[VulnerabilitiesFile], vulnerabilityHeader)
			g.Expect(rows).To(Equal([][]string{{active.ID, "", tt.want, "10.0", vector, "", "", ""}}))
		})
	}
}

func TestWrite_EndOfLifeOnly(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	_, err := Write(dir, Scan{Scanner: "grype", Version: "0.124.0", Images: []Image{{
		Reference: valkeyImage, OS: "linux", Arch: "arm64", Findings: []scanner.Finding{scanner.EndOfLifeFinding("debian", "10")},
	}}}, firstSeen)
	g.Expect(err).NotTo(HaveOccurred())
	tree := readTree(t, dir)
	g.Expect(tree[valkeyFile]).To(ContainSubstring(scanner.EndOfLifeID))
	g.Expect(tree).NotTo(HaveKey(VulnerabilitiesFile))
}

func TestWrite_Resolved(t *testing.T) {
	g := NewWithT(t)
	base := Resolved{
		Resolved: time.Date(2027, 1, 13, 23, 30, 0, 0, time.FixedZone("UTC-2", -2*3600)),
		Reason:   "data", Severity: "high", ID: "GO-2", Alias: "CVE-1", Package: "stdlib", Type: "golang", Repository: "reg.io/a",
		FirstSeen: time.Date(2026, 12, 31, 1, 0, 0, 0, time.FixedZone("UTC+2", 2*3600)),
	}
	older, otherRepo, otherID, otherPackage, otherType, otherAlias, low := base, base, base, base, base, base, base
	older.Resolved, older.Reason = base.Resolved.AddDate(0, 0, -1), "image"
	otherRepo.Repository, otherRepo.Resolved = "reg.io/b", base.Resolved.Add(time.Hour)
	otherRepo.FirstSeen = base.FirstSeen.AddDate(0, 0, -1)
	otherID.ID, otherID.Alias = " CVE-3\t", ""
	otherPackage.Package = "stdlib,\r\n\"beta\""
	otherType.Type = "deb"
	otherAlias.Alias = "CVE-2;extra"
	low.Severity, low.ID = "Negligible", "GO-low"
	scan := Scan{Scanner: "grype", Version: "1", Severities: []fluxcdv1.Severity{"high"},
		Resolved: []Resolved{older, otherRepo, otherType, otherPackage, otherID, otherAlias, base, low}}
	golden, err := os.ReadFile(filepath.Join("testdata", "resolved", ResolvedFile))
	g.Expect(err).NotTo(HaveOccurred())
	for range 2 {
		dir := t.TempDir()
		result, err := Write(dir, scan, firstSeen)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(result.Findings.High).To(Equal(&fluxcdv1.SeverityFindings{}))
		g.Expect(os.ReadFile(filepath.Join(dir, ResolvedFile))).To(Equal(golden))
		slices.Reverse(scan.Resolved)
	}
	scan.Severities = []fluxcdv1.Severity{"critical"}
	dir := t.TempDir()
	_, err = Write(dir, scan, firstSeen)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(readTree(t, dir)).NotTo(HaveKey(ResolvedFile))
}

func TestWrite_LatestFirstSeen(t *testing.T) {
	g := NewWithT(t)
	start := firstSeenTime.Time
	high := sqliteFinding()
	critical := perlFinding()
	low := stdlibFinding()
	low.Severity = fluxcdv1.SeverityLow
	suppressed := sqliteSuppressed()
	suppressed.Finding.Package = "suppressed"
	accepted := Accepted{Finding: critical, Timestamp: start, Expires: start.AddDate(0, 1, 0)}
	scan := Scan{Scanner: "grype", Version: "0.124.0", Severities: []fluxcdv1.Severity{"critical", "high"}, Images: []Image{
		{Reference: valkeyImage, OS: "linux", Arch: "arm64", Findings: []scanner.Finding{high, critical, low}, Suppressed: []Suppressed{suppressed}, Accepted: []Accepted{accepted}},
		{Reference: nubisImage, OS: "linux", Arch: "arm64", Findings: []scanner.Finding{high}},
	}}
	lookup := func(image, finding int) time.Time {
		input := scan.Images[image]
		switch {
		case finding >= len(input.Findings)+len(input.Suppressed):
			return start.AddDate(0, 0, 2)
		case finding >= len(input.Findings) || input.Findings[finding].Severity == "low":
			return start.AddDate(0, 0, 1)
		case input.Reference == nubisImage:
			return start.Add(time.Second)
		default:
			return start
		}
	}
	var previous map[string]string
	for range 2 {
		dir := t.TempDir()
		result, err := Write(dir, scan, lookup)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(result.Findings.High.LatestFirstSeen.Time).To(Equal(start.Add(time.Second)))
		g.Expect(result.Findings.Critical.LatestFirstSeen.Time).To(Equal(start))
		g.Expect(result.Findings.Low).To(BeNil())
		tree := readTree(t, dir)
		g.Expect(tree[SuppressedFile]).To(HaveSuffix(",2026-12-27\n"))
		g.Expect(tree[AcceptedFile]).To(HaveSuffix(",2026-12-28\n"))
		if previous != nil {
			expectTree(g, tree, previous)
		}
		previous = tree
		slices.Reverse(scan.Images[0].Findings)
		slices.Reverse(scan.Images)
	}
}

func TestWrite_Files(t *testing.T) {
	perlPublished := new(metav1.NewTime(perlFinding().Published.UTC()))
	stdlibPublished := new(metav1.NewTime(stdlibFinding().Published.UTC()))
	sqlitePublished := new(metav1.NewTime(sqliteFinding().Published.UTC()))
	undatedStdlib := stdlibFinding()
	undatedStdlib.Published = nil
	perl := perlFinding()
	perl.ID = "CVE-2026-148636"
	perl.Published = new(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	accepted := Accepted{
		Finding: perl, Document: "security/accepted-risks/apps.json", Author: "platform-team@example.org",
		Timestamp: time.Date(2026, 12, 31, 11, 0, 0, 0, time.FixedZone("UTC+1", 3600)),
		Expires:   time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC), Reason: "Debian 13 has no fixed perl-base yet.",
	}
	eol := accepted
	eol.Finding = scanner.EndOfLifeFinding("debian", "11")
	eol.Expires = eol.Expires.AddDate(0, 1, 0)
	eol.Reason = "Migration scheduled."
	quoted := accepted
	quoted.Author = "Security,\n\"platform\" team"
	quoted.Reason = "Until the \"stable\" release,\nkeep this version."
	tests := []struct {
		name   string
		golden string
		scan   Scan
		want   Result
	}{
		{
			name:   "the image file example of the spec",
			golden: "image-file",
			scan: Scan{
				Scanner:        "grype",
				Version:        "0.124.0",
				KnownExploited: true,
				Images: []Image{
					{
						Reference: sandboxImage,
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{"Deployment/agent-sandbox-controller"},
						Findings:  []scanner.Finding{stdlibFinding()},
					},
					{
						Reference: valkeyImage,
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{cacheDeploy},
						Findings:  []scanner.Finding{perlFinding(), sqliteFinding()},
					},
				},
			},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 2},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 1, LatestFirstSeen: firstSeenTime, LatestPublished: perlPublished},
					High:           &fluxcdv1.SeverityFindings{Count: 2, LatestFirstSeen: firstSeenTime, LatestPublished: stdlibPublished},
					Medium:         &fluxcdv1.SeverityFindings{Count: 0},
					Low:            &fluxcdv1.SeverityFindings{Count: 0},
					Unknown:        &fluxcdv1.SeverityFindings{Count: 0},
					Fixable:        1,
					KnownExploited: new(0),
				},
			},
		},
		{
			name:   "a namespace without images",
			golden: "empty",
			scan: Scan{
				Scanner:        "grype",
				Version:        "0.124.0",
				KnownExploited: true,
			},
			want: Result{
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 0},
					High:           &fluxcdv1.SeverityFindings{Count: 0},
					Medium:         &fluxcdv1.SeverityFindings{Count: 0},
					Low:            &fluxcdv1.SeverityFindings{Count: 0},
					Unknown:        &fluxcdv1.SeverityFindings{Count: 0},
					KnownExploited: new(0),
				},
			},
		},
		{
			// Trivy has no EPSS, no known-exploited list and no risk score:
			// the three columns are empty, the kev count is blank and the
			// findings are ordered by severity, then by ID. A finding with
			// a fixed version counts as such, whatever its state.
			name:   "trivy",
			golden: "trivy",
			scan: Scan{
				Scanner: "trivy",
				Version: "0.71.0",
				Images: []Image{{
					Reference: valkeyImage,
					OS:        "linux",
					Arch:      "arm64",
					Workloads: []string{cacheDeploy},
					Findings: []scanner.Finding{
						{
							ID:       "CVE-2026-20002",
							Severity: fluxcdv1.SeverityMedium,
							State:    scanner.FixStateFixed,
							Package:  "libb",
							Version:  "1.0",
							Fix:      []string{"1.1"},
							Type:     "deb",
						},
						{
							ID:       "CVE-2026-20001",
							Severity: fluxcdv1.SeverityHigh,
							State:    scanner.FixStateNotFixed,
							Package:  "liba",
							Version:  "2.0",
							Type:     "deb",
							// Not possible with Trivy, and not written.
							KEV: true,
						},
						{
							ID:       "CVE-2026-20003",
							Severity: fluxcdv1.SeverityCritical,
							State:    scanner.FixStateUnknown,
							Package:  "stdlib",
							Version:  "v1.27.4",
							Fix:      []string{"1.27.5", "1.26.12"},
							Type:     "golang",
							Location: "usr/bin/app",
						},
						{
							ID:       "CVE-2026-20000",
							Severity: fluxcdv1.SeverityHigh,
							State:    scanner.FixStateFixed,
							Package:  "libz",
							Version:  "3.0",
							Fix:      []string{"3.1"},
							Type:     "deb",
						},
					},
				}},
			},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 1},
				Findings: fluxcdv1.Findings{
					Critical: &fluxcdv1.SeverityFindings{Count: 1, LatestFirstSeen: firstSeenTime},
					High:     &fluxcdv1.SeverityFindings{Count: 2, LatestFirstSeen: firstSeenTime},
					Medium:   &fluxcdv1.SeverityFindings{Count: 1, LatestFirstSeen: firstSeenTime},
					Low:      &fluxcdv1.SeverityFindings{Count: 0},
					Unknown:  &fluxcdv1.SeverityFindings{Count: 0},
					Fixable:  3,
				},
			},
		},
		{
			// Findings of the other severities are left out of every file,
			// the suppressed ones included.
			name:   "selected severities",
			golden: "severities",
			scan: Scan{
				Scanner:        "grype",
				Version:        "0.124.0",
				KnownExploited: true,
				Severities:     []fluxcdv1.Severity{fluxcdv1.SeverityHigh, fluxcdv1.SeverityCritical},
				Images: []Image{{
					Reference: valkeyImage,
					OS:        "linux",
					Arch:      "arm64",
					Workloads: []string{cacheDeploy},
					Accepted:  []Accepted{accepted, eol},
					Vulnerabilities: []scanner.Vulnerability{{ID: perl.ID, Title: "Perl advisory",
						CVSS: new(9.8), CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
					Findings: []scanner.Finding{
						perlFinding(),
						{
							ID:       "CVE-2026-30001",
							Severity: fluxcdv1.SeverityHigh,
							State:    scanner.FixStateFixed,
							Package:  "openssl",
							Version:  "3.5.1-1",
							Fix:      []string{"3.5.2-1"},
							Type:     "deb",
							Location: dpkgStatus,
							EPSS:     new(12.0),
							KEV:      true,
							Risk:     new(5.5),
						},
						{
							ID:       "CVE-2026-30002",
							Severity: fluxcdv1.SeverityMedium,
							State:    scanner.FixStateFixed,
							Package:  "zlib1g",
							Version:  "1.3",
							Fix:      []string{"1.4"},
							Risk:     new(9.0),
						},
						{
							ID:       "CVE-2026-30003",
							Severity: fluxcdv1.SeverityLow,
							State:    scanner.FixStateNotFixed,
							Package:  "tar",
							Version:  "1.35",
							KEV:      true,
							Risk:     new(8.0),
						},
					},
					Suppressed: []Suppressed{
						sqliteSuppressed(),
						{
							Finding: scanner.Finding{
								ID:       "CVE-2026-30004",
								Severity: fluxcdv1.SeverityMedium,
								State:    scanner.FixStateFixed,
								Package:  "bash",
								Version:  "5.2",
							},
							Status: fluxcdv1.VEXStatusFixed,
						},
					},
				}},
			},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 1},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 1, LatestFirstSeen: firstSeenTime, LatestPublished: perlPublished},
					High:           &fluxcdv1.SeverityFindings{Count: 1, LatestFirstSeen: firstSeenTime},
					Fixable:        1,
					KnownExploited: new(1),
					Suppressed:     1,
					Accepted:       2,
				},
			},
		},
		{
			// A statement that matched only a finding of another severity
			// leaves no suppressed.csv.
			name:   "suppressed findings of the other severities only",
			golden: "unselected-suppressed",
			scan: Scan{
				Scanner:        "grype",
				Version:        "0.124.0",
				KnownExploited: true,
				Severities:     []fluxcdv1.Severity{fluxcdv1.SeverityCritical},
				Images: []Image{{
					Reference:  valkeyImage,
					OS:         "linux",
					Arch:       "arm64",
					Workloads:  []string{cacheDeploy},
					Findings:   []scanner.Finding{stdlibFinding()},
					Suppressed: []Suppressed{sqliteSuppressed()},
					Accepted:   []Accepted{{Finding: scanner.Finding{ID: "GO-1", Severity: fluxcdv1.SeverityLow}}},
				}},
			},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 1},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 0},
					KnownExploited: new(0),
				},
			},
		},
		{
			name:   "commas, quotes and line breaks",
			golden: "quoting",
			scan: Scan{
				Scanner:        "grype",
				Version:        "0.124.0, dev",
				KnownExploited: true,
				Images: []Image{
					{
						Reference: valkeyImage,
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{cacheDeploy},
						Findings: []scanner.Finding{
							{
								ID:       "CVE-2026-40002",
								Severity: fluxcdv1.SeverityLow,
								State:    scanner.FixStateNotFixed,
								Package:  "plain",
								Version:  "2",
								Location: " leading and trailing\t",
								Risk:     new(1.0),
							},
							{
								ID:       "CVE-2026-40001",
								Severity: fluxcdv1.SeverityHigh,
								State:    scanner.FixStateFixed,
								Package:  "lib,comma",
								Version:  `1.0 "beta"`,
								Fix:      []string{"1.1"},
								Type:     "deb",
								Location: "/opt/my app/lib\nname",
								EPSS:     new(2.5),
								Risk:     new(3.0),
							},
						},
						Vulnerabilities: []scanner.Vulnerability{{
							ID: "CVE-2026-40001", Description: "First line,\r\nsecond \"line\".", URL: "https://example.org/advisory",
						}},
						Suppressed: []Suppressed{{
							Finding: scanner.Finding{
								ID:       "CVE-2026-40003",
								Severity: fluxcdv1.SeverityMedium,
								State:    scanner.FixStateWontFix,
								Package:  "zlib",
								Version:  "1.3",
								Risk:     new(0.5),
							},
							Status:          fluxcdv1.VEXStatusNotAffected,
							Document:        "vex/vendor,\n\"stable\".json",
							ImpactStatement: "Line one,\r\nline \"two\"\n",
						}},
						Accepted: []Accepted{quoted},
					},
					{
						Reference: `docker.io/library/bad,name:"tag"`,
						Workloads: []string{"Job/a,b"},
						Error:     "pull failed:\n\tunauthorized, \"denied\"\r\n",
					},
				},
			},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 1, Failed: 1},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 0},
					High:           &fluxcdv1.SeverityFindings{Count: 1, LatestFirstSeen: firstSeenTime},
					Medium:         &fluxcdv1.SeverityFindings{Count: 0},
					Low:            &fluxcdv1.SeverityFindings{Count: 1, LatestFirstSeen: firstSeenTime},
					Unknown:        &fluxcdv1.SeverityFindings{Count: 0},
					Fixable:        1,
					KnownExploited: new(0),
					Suppressed:     1,
					Accepted:       1,
				},
			},
		},
		{
			// On a cluster with arm64 and amd64 nodes, one digest
			// is scanned for two platforms and has two files.
			name:   "an image on two platforms",
			golden: "two-platforms",
			scan: Scan{
				Scanner:        "grype",
				Version:        "0.124.0",
				KnownExploited: true,
				Images: []Image{
					{
						Reference: valkeyImage,
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{cacheDeploy},
						Findings:  []scanner.Finding{perlFinding()},
					},
					{
						Reference: valkeyImage,
						OS:        "linux",
						Arch:      "amd64",
						Workloads: []string{"StatefulSet/cache-replica", cacheDeploy},
						Findings:  []scanner.Finding{perlFinding()},
					},
				},
			},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 2},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 2, LatestFirstSeen: firstSeenTime, LatestPublished: perlPublished},
					High:           &fluxcdv1.SeverityFindings{Count: 0},
					Medium:         &fluxcdv1.SeverityFindings{Count: 0},
					Low:            &fluxcdv1.SeverityFindings{Count: 0},
					Unknown:        &fluxcdv1.SeverityFindings{Count: 0},
					KnownExploited: new(0),
				},
			},
		},
		{
			// Two digests of one repository are two files in one directory,
			// and two registries with the same repository are two
			// directories. An image without findings has a file too.
			name:   "two digests of a repository",
			golden: "two-digests",
			scan: Scan{
				Scanner:        "grype",
				Version:        "0.124.0",
				KnownExploited: true,
				Images: []Image{
					{
						Reference: "ghcr.io/valkey/valkey@" + digest("1789cb9924bd"),
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{"Deployment/mirror"},
						Findings:  []scanner.Finding{sqliteFinding()},
					},
					{
						Reference: "docker.io/valkey/valkey@" + digest("88a0bd7f3e80"),
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{cacheDeploy},
						Findings:  []scanner.Finding{perlFinding()},
					},
					{
						Reference: valkeyImage,
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{cacheDeploy},
					},
				},
			},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 3},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 1, LatestFirstSeen: firstSeenTime, LatestPublished: perlPublished},
					High:           &fluxcdv1.SeverityFindings{Count: 1, LatestFirstSeen: firstSeenTime, LatestPublished: sqlitePublished},
					Medium:         &fluxcdv1.SeverityFindings{Count: 0},
					Low:            &fluxcdv1.SeverityFindings{Count: 0},
					Unknown:        &fluxcdv1.SeverityFindings{Count: 0},
					KnownExploited: new(0),
				},
			},
		},
		{
			// The order of the lines, the order inside a cell, the format
			// of the numbers and the values of severity and state. A state
			// of fixed without a fixed version does not count as fixed.
			name:   "order of the findings",
			golden: "order",
			scan: Scan{
				Scanner:        "grype",
				Version:        "0.124.0",
				KnownExploited: true,
				Images: []Image{{
					Reference: valkeyImage,
					OS:        "linux",
					Arch:      "arm64",
					Workloads: []string{"StatefulSet/db", cacheDeploy, cacheDeploy, " ", "CronJob/backup"},
					Findings: []scanner.Finding{
						{
							ID:       "CVE-2026-50002",
							Severity: fluxcdv1.SeverityHigh,
							State:    scanner.FixStateFixed,
							Package:  "b",
							Version:  "1",
							EPSS:     new(0.004),
							Risk:     new(2.004),
						},
						{
							ID:       "CVE-2026-50001",
							Severity: fluxcdv1.SeverityMedium,
							State:    scanner.FixStateNotFixed,
							Package:  "a",
							Version:  "1",
							Location: "/a",
							Risk:     new(1.996),
						},
						{
							ID:       "CVE-2026-50003",
							Severity: fluxcdv1.SeverityCritical,
							State:    scanner.FixStateWontFix,
							Package:  "c",
							Version:  "1",
						},
						{
							ID:       "CVE-2026-50000",
							Severity: "Negligible",
							State:    "affected",
							Package:  "d",
							Version:  "1",
						},
						{
							ID:       "CVE-2026-50004",
							Aliases:  []string{"GHSA-b", "CVE-2026-50004", "ALAS-1", "GHSA-b", "", "GHSA-c;GHSA-d"},
							Severity: fluxcdv1.SeverityHigh,
							State:    scanner.FixStateFixed,
							Package:  "e",
							Version:  "2",
							Fix:      []string{"2.10", " 2.9", "2.9"},
							Type:     "deb",
							EPSS:     new(97.126),
							KEV:      true,
							Risk:     new(10.0),
						},
						{
							ID:       "CVE-2026-50001",
							Severity: fluxcdv1.SeverityMedium,
							State:    scanner.FixStateNotFixed,
							Package:  "a",
							Version:  "0.9",
							Risk:     new(2.0),
						},
						{
							ID:       "CVE-2026-50001",
							Severity: fluxcdv1.SeverityMedium,
							State:    scanner.FixStateNotFixed,
							Package:  "Z",
							Version:  "1",
							Risk:     new(2.0),
						},
						{
							ID:       "CVE-2026-50005",
							Severity: "weird",
							State:    scanner.FixStateFixed,
							Package:  "f",
							Version:  "1",
							EPSS:     new(0.0),
							Risk:     new(0.0),
						},
						{
							ID:       "CVE-2026-50006",
							Severity: fluxcdv1.SeverityUnknown,
							State:    scanner.FixStateNotFixed,
							Package:  "g",
							Version:  "1",
						},
						{
							ID:       "CVE-2026-50001",
							Severity: fluxcdv1.SeverityMedium,
							State:    scanner.FixStateNotFixed,
							Package:  "a",
							Version:  "1",
							Location: "/b",
							Risk:     new(2.001),
						},
						{
							ID:       "CVE-2026-50002",
							Severity: fluxcdv1.SeverityCritical,
							State:    scanner.FixStateFixed,
							Package:  "b",
							Version:  "1",
							Risk:     new(2.0),
						},
					},
				}},
			},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 1},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 2, LatestFirstSeen: firstSeenTime},
					High:           &fluxcdv1.SeverityFindings{Count: 2, LatestFirstSeen: firstSeenTime},
					Medium:         &fluxcdv1.SeverityFindings{Count: 4, LatestFirstSeen: firstSeenTime},
					Low:            &fluxcdv1.SeverityFindings{Count: 1, LatestFirstSeen: firstSeenTime},
					Unknown:        &fluxcdv1.SeverityFindings{Count: 2, LatestFirstSeen: firstSeenTime},
					Fixable:        1,
					KnownExploited: new(1),
				},
			},
		},
		{
			// An image that could not be scanned has a line in the index
			// with its error, no counts and no file.
			name:   "images that failed",
			golden: "failed",
			scan: Scan{
				Scanner:        "grype",
				Version:        "0.124.0",
				KnownExploited: true,
				Images: []Image{
					{
						Reference: "ghcr.io/nubis-weather/station",
						OS:        "linux",
						Arch:      "arm64",
						Findings:  []scanner.Finding{perlFinding()},
					},
					{
						Reference: "ghcr.io/nubis-weather/radar@" + digest("3f1572c6bb2b"),
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{"Deployment/radar"},
						Error:     "first line\nsecond line",
					},
					{
						Reference: nubisImage,
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{"Deployment/nubis"},
						Error:     " \n ",
					},
					{
						Reference: "ghcr.io/nubis-weather/../../escape@" + digest("7f0c64a2e203"),
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{"Pod/escape"},
						Findings:  []scanner.Finding{perlFinding()},
					},
					{
						// The findings of an image with an error are ignored,
						// and so is a suppressed finding that is not valid.
						Reference:  valkeyImage,
						OS:         "linux",
						Arch:       "arm64",
						Workloads:  []string{cacheDeploy},
						Error:      strings.Repeat("0123456789", 30),
						Findings:   []scanner.Finding{perlFinding()},
						Suppressed: []Suppressed{sqliteSuppressed(), {Finding: perlFinding()}},
					},
					{
						Reference: "docker.io/library/git-signer:trial",
						Workloads: []string{"Deployment/git-signer"},
						Error:     "image has no registry digest",
					},
				},
			},
			want: Result{
				Coverage: fluxcdv1.Coverage{Failed: 6},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 0},
					High:           &fluxcdv1.SeverityFindings{Count: 0},
					Medium:         &fluxcdv1.SeverityFindings{Count: 0},
					Low:            &fluxcdv1.SeverityFindings{Count: 0},
					Unknown:        &fluxcdv1.SeverityFindings{Count: 0},
					KnownExploited: new(0),
				},
			},
		},
		{
			// A file belongs to one image. The image that comes later in
			// the index is written as failed: after another digest with the
			// same first 12 characters, and when its file would be a
			// directory of another image.
			name:   "images with the same file",
			golden: "collisions",
			scan: Scan{
				Scanner:        "grype",
				Version:        "0.124.0",
				KnownExploited: true,
				Images: []Image{
					{
						Reference: "quay.io/a/b@" + digest("88a0bd7f3e80"),
						OS:        "linux",
						Arch:      "arm64",
						Findings:  []scanner.Finding{perlFinding()},
					},
					{
						Reference: "quay.io/a/b/88a0bd7f3e80-linux-arm64.csv@" + digest("3f1572c6bb2b"),
						OS:        "linux",
						Arch:      "arm64",
						Findings:  []scanner.Finding{perlFinding()},
					},
					{
						Reference: "docker.io/valkey/valkey@sha256:1789cb9924bd" + strings.Repeat("1", 52),
						OS:        "linux",
						Arch:      "arm64",
						Findings:  []scanner.Finding{sqliteFinding()},
					},
					{
						Reference: valkeyImage,
						OS:        "linux",
						Arch:      "arm64",
						Findings:  []scanner.Finding{perlFinding()},
					},
				},
			},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 2, Failed: 2},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 2, LatestFirstSeen: firstSeenTime, LatestPublished: perlPublished},
					High:           &fluxcdv1.SeverityFindings{Count: 0},
					Medium:         &fluxcdv1.SeverityFindings{Count: 0},
					Low:            &fluxcdv1.SeverityFindings{Count: 0},
					Unknown:        &fluxcdv1.SeverityFindings{Count: 0},
					KnownExploited: new(0),
				},
			},
		},
		{
			// A reference is read as the container runtime reads it: the
			// tag is ignored, no registry is Docker Hub and the registry
			// is lower-cased. An image that got no file keeps its reference
			// as it was given.
			name:   "spellings of a reference",
			golden: "normalised",
			scan: Scan{
				Scanner:        "grype",
				Version:        "0.124.0",
				KnownExploited: true,
				Images: []Image{
					{
						Reference: "sha256:3f1572c6bb2b" + strings.Repeat("0", 52),
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{"Pod/debug"},
						Findings:  []scanner.Finding{perlFinding()},
					},
					{
						Reference: "GHCR.io/nubis-weather/nubis:v1@" + digest("1679b085581f"),
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{"Deployment/nubis"},
						Findings:  []scanner.Finding{stdlibFinding()},
					},
					{
						Reference:  "team/app@" + digest("5047a8649f16"),
						OS:         "linux",
						Arch:       "arm64",
						Workloads:  []string{"Deployment/app"},
						Suppressed: []Suppressed{sqliteSuppressed()},
					},
					{
						Reference: "busybox:1.37@" + digest("88a0bd7f3e80"),
						OS:        "linux",
						Arch:      "arm/v7",
						Workloads: []string{"DaemonSet/tools"},
						Findings:  []scanner.Finding{perlFinding()},
					},
					{
						Reference: "docker-pullable://" + valkeyImage,
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{cacheDeploy},
						Findings:  []scanner.Finding{perlFinding()},
					},
					{
						Reference: "Docker.io/Library/Git-Signer:trial",
						Workloads: []string{"Deployment/git-signer"},
						Error:     "image has no registry digest",
					},
				},
			},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 3, Failed: 3},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 1, LatestFirstSeen: firstSeenTime, LatestPublished: perlPublished},
					High:           &fluxcdv1.SeverityFindings{Count: 1, LatestFirstSeen: firstSeenTime, LatestPublished: stdlibPublished},
					Medium:         &fluxcdv1.SeverityFindings{Count: 0},
					Low:            &fluxcdv1.SeverityFindings{Count: 0},
					Unknown:        &fluxcdv1.SeverityFindings{Count: 0},
					Fixable:        1,
					KnownExploited: new(0),
					Suppressed:     1,
				},
			},
		},
		{
			// suppressed.csv follows the order of the index, and inside an
			// image the order of its file. A suppressed finding is in no
			// count but the suppressed one.
			name:   "suppressed findings of two images",
			golden: "suppressed",
			scan: Scan{
				Scanner:        "grype",
				Version:        "0.124.0",
				KnownExploited: true,
				Images: []Image{
					{
						Reference: nubisImage,
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{"Deployment/nubis"},
						Suppressed: []Suppressed{
							{
								Finding:       undatedStdlib,
								Status:        fluxcdv1.VEXStatusNotAffected,
								Justification: fluxcdv1.VEXComponentNotPresent,
							},
							{
								Finding:         stdlibFinding(),
								Status:          fluxcdv1.VEXStatusFixed,
								Document:        "vex/v2.8.json",
								ImpactStatement: "Patched in the base image",
							},
							{Finding: scanner.EndOfLifeFinding("debian", "10.13"), Status: fluxcdv1.VEXStatusFixed},
						},
					},
					{
						Reference: valkeyImage,
						OS:        "linux",
						Arch:      "arm64",
						Workloads: []string{cacheDeploy},
						Findings:  []scanner.Finding{perlFinding(), scanner.EndOfLifeFinding("debian", "10.13")},
						Suppressed: []Suppressed{
							sqliteSuppressed(),
							{
								Finding: scanner.Finding{
									ID:       "CVE-2026-60001",
									Severity: fluxcdv1.SeverityCritical,
									State:    scanner.FixStateFixed,
									Package:  "openssl",
									Version:  "3.5.1-1",
									Fix:      []string{"3.5.2-1"},
									Type:     "deb",
									Location: dpkgStatus,
									EPSS:     new(40.0),
									KEV:      true,
									Risk:     new(30.0),
								},
								Status: fluxcdv1.VEXStatusFixed,
							},
						},
					},
				},
			},
			want: Result{
				Coverage: fluxcdv1.Coverage{Scanned: 2},
				Findings: fluxcdv1.Findings{
					Critical:       &fluxcdv1.SeverityFindings{Count: 2, LatestFirstSeen: firstSeenTime, LatestPublished: perlPublished},
					High:           &fluxcdv1.SeverityFindings{Count: 0},
					Medium:         &fluxcdv1.SeverityFindings{Count: 0},
					Low:            &fluxcdv1.SeverityFindings{Count: 0},
					Unknown:        &fluxcdv1.SeverityFindings{Count: 0},
					KnownExploited: new(0),
					Suppressed:     5,
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			dir := filepath.Join(t.TempDir(), "artifact")
			got, err := Write(dir, tt.scan, firstSeen)
			g.Expect(err).ToNot(HaveOccurred())

			expectTree(g, readTree(t, dir), readTree(t, filepath.Join("testdata", tt.golden)))
			g.Expect(got).To(Equal(tt.want))
		})
	}
}

// randomScan returns a scan with every kind of image and finding, the
// same for the same seed: images that failed, images that cannot have a
// file, images that share a file, two platforms of one digest, findings
// that are equal or nearly so, and severities and states of an engine.
func randomScan(seed uint64) Scan {
	rng := rand.New(rand.NewPCG(seed, seed))
	pick := func(values ...string) string { return values[rng.IntN(len(values))] }

	finding := func() scanner.Finding {
		f := scanner.Finding{
			ID:       fmt.Sprintf("CVE-2026-%d", 1000+rng.IntN(40)),
			Severity: fluxcdv1.Severity(pick("critical", "high", "medium", "low", "unknown", "Negligible", "")),
			State:    scanner.FixState(pick("fixed", "fixed", "not-fixed", "wont-fix", "unknown", "affected")),
			Package:  pick("openssl", "zlib", "stdlib", "lib,comma", `lib"quote`),
			Version:  pick("1.0", "1.1", "2.0"),
			Type:     pick("deb", "apk", "golang", ""),
			Location: pick(dpkgStatus, "/usr/bin/app", "", "/a\nb"),
			KEV:      rng.IntN(5) == 0,
		}
		for range rng.IntN(3) {
			f.Aliases = append(f.Aliases, fmt.Sprintf("GHSA-%d", rng.IntN(5)))
		}
		for range rng.IntN(3) {
			f.Fix = append(f.Fix, fmt.Sprintf("1.%d", rng.IntN(5)))
		}
		if rng.IntN(4) > 0 {
			f.EPSS = new(float64(rng.IntN(1000)) / 37)
			f.Risk = new(float64(rng.IntN(20)) / 3)
		}
		return f
	}

	references := []string{
		valkeyImage,
		valkeyImage,
		"docker.io/valkey/valkey@sha256:1789cb9924bd" + strings.Repeat("1", 52),
		"docker.io/valkey/valkey@" + digest("88a0bd7f3e80"),
		nubisImage,
		"ghcr.io/nubis-weather/radar@" + digest("3f1572c6bb2b"),
		"ghcr.io/nubis-weather/../radar@" + digest("3f1572c6bb2b"),
		"ghcr.io/nubis-weather/radar\n@" + digest("3f1572c6bb2b"),
		"quay.io/Nubis/radar@" + digest("3f1572c6bb2b"),
		"docker.io/library/git-signer:trial",
		"localhost:5000/app:v1@" + digest("5047a8649f16"),
		"busybox@" + digest("7f0c64a2e203"),
		sandboxImage,
	}

	scan := Scan{Scanner: "grype", Version: "0.124.0", KnownExploited: true}
	for i, reference := range references {
		image := Image{Reference: reference, OS: "linux", Arch: "arm64"}
		if i == 1 {
			image.Arch = "amd64"
		}
		for range rng.IntN(4) {
			image.Workloads = append(image.Workloads, pick("Deployment/", "StatefulSet/", "Job/")+pick("a", "b", "c"))
		}
		if i == 5 || rng.IntN(8) == 0 {
			image.Error = pick("pull failed", "unauthorized,\ndenied", "timeout")
		}
		for range rng.IntN(60) {
			image.Findings = append(image.Findings, finding())
		}
		for range rng.IntN(6) {
			image.Suppressed = append(image.Suppressed, Suppressed{
				Finding:         finding(),
				Status:          fluxcdv1.VEXStatus(pick("not_affected", "fixed")),
				Justification:   fluxcdv1.VEXJustification(pick("", "component_not_present")),
				ImpactStatement: pick("", "Not used", "Not used,\nat all"),
			})
		}
		published := time.Date(2026, 12, i+1, 0, 0, 0, 0, time.UTC)
		for range rng.IntN(6) {
			image.Accepted = append(image.Accepted, Accepted{
				Finding: finding(), Document: "risks/apps.json", Author: "platform", Reason: "Pending upgrade",
				Timestamp: published, Expires: published.AddDate(0, 1, 0),
			})
		}
		// Even rows that differ only in publication day must survive a shuffle byte for byte.
		if len(image.Findings) > 0 {
			dated := image.Findings[0]
			dated.Published = &published
			image.Findings = append(image.Findings, dated)
		}
		if len(image.Suppressed) > 0 {
			dated := image.Suppressed[0]
			dated.Finding.Published = &published
			image.Suppressed = append(image.Suppressed, dated)
		}
		scan.Images = append(scan.Images, image)
	}
	return scan
}

// shuffled returns a copy of a slice in another order.
func shuffled[T any](rng *rand.Rand, in []T) []T {
	out := slices.Clone(in)
	rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// shuffleScan returns a copy of a scan with every slice in another order.
func shuffleScan(rng *rand.Rand, scan Scan) Scan {
	shuffleFinding := func(f scanner.Finding) scanner.Finding {
		f.Aliases = shuffled(rng, f.Aliases)
		f.Fix = shuffled(rng, f.Fix)
		return f
	}

	scan.Severities = shuffled(rng, scan.Severities)
	scan.Images = shuffled(rng, scan.Images)
	for i := range scan.Images {
		image := &scan.Images[i]
		image.Workloads = shuffled(rng, image.Workloads)
		image.Findings = shuffled(rng, image.Findings)
		for j := range image.Findings {
			image.Findings[j] = shuffleFinding(image.Findings[j])
		}
		image.Suppressed = shuffled(rng, image.Suppressed)
		for j := range image.Suppressed {
			image.Suppressed[j].Finding = shuffleFinding(image.Suppressed[j].Finding)
		}
		image.Accepted = shuffled(rng, image.Accepted)
		for j := range image.Accepted {
			image.Accepted[j].Finding = shuffleFinding(image.Accepted[j].Finding)
		}
	}
	return scan
}

// The same scan gives the same bytes and status, whatever the
// order of its slices, and Write leaves its input as it was.
func TestWrite_Deterministic(t *testing.T) {
	tests := []struct {
		name       string
		seed       uint64
		severities []fluxcdv1.Severity
	}{
		{name: "every severity", seed: 1},
		{name: "every severity, other findings", seed: 2},
		{
			name: "three severities",
			seed: 3,
			severities: []fluxcdv1.Severity{
				fluxcdv1.SeverityCritical, fluxcdv1.SeverityHigh, fluxcdv1.SeverityUnknown,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			scan := randomScan(tt.seed)
			scan.Severities = tt.severities
			base := t.TempDir()
			want, err := Write(filepath.Join(base, "first"), scan, firstSeen)
			g.Expect(err).ToNot(HaveOccurred())
			wantTree := readTree(t, filepath.Join(base, "first"))
			g.Expect(wantTree).To(HaveKey(SuppressedFile))
			g.Expect(want.Coverage.Scanned).To(BeNumerically(">", 3))
			g.Expect(want.Coverage.Failed).To(BeNumerically(">", 3))

			untouched := randomScan(tt.seed)
			untouched.Severities = tt.severities
			g.Expect(scan).To(Equal(untouched))

			rng := rand.New(rand.NewPCG(tt.seed, 42))
			for i := range 20 {
				dir := filepath.Join(base, strconv.Itoa(i))
				got, err := Write(dir, shuffleScan(rng, scan), firstSeen)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(got).To(Equal(want))
				expectTree(g, readTree(t, dir), wantTree)
			}
		})
	}
}

// TestWrite_CountsMatchFiles compares status and index counts with the rows
// in the image files, suppressed.csv and accepted.csv.
func TestWrite_CountsMatchFiles(t *testing.T) {
	tests := []struct {
		name           string
		seed           uint64
		knownExploited bool
		severities     []fluxcdv1.Severity
	}{
		{name: "every severity", seed: 11, knownExploited: true},
		{name: "every severity, no known-exploited list", seed: 12},
		{
			name:           "critical and high",
			seed:           13,
			knownExploited: true,
			severities:     []fluxcdv1.Severity{fluxcdv1.SeverityHigh, fluxcdv1.SeverityCritical},
		},
		{
			name:       "low and unknown, no known-exploited list",
			seed:       14,
			severities: []fluxcdv1.Severity{fluxcdv1.SeverityUnknown, fluxcdv1.SeverityLow},
		},
		{
			name:           "medium",
			seed:           15,
			knownExploited: true,
			severities:     []fluxcdv1.Severity{fluxcdv1.SeverityMedium},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			scan := randomScan(tt.seed)
			scan.KnownExploited = tt.knownExploited
			scan.Severities = tt.severities
			dir := filepath.Join(t.TempDir(), "artifact")
			got, err := Write(dir, scan, firstSeen)
			g.Expect(err).ToNot(HaveOccurred())
			tree := readTree(t, dir)

			// What a search of the image files finds.
			type fileCounts struct {
				severity             map[string]int
				fixed, kev, findings int
			}
			perFile := make(map[string]fileCounts)
			latestDay := make(map[string]string)
			all := fileCounts{severity: make(map[string]int)}
			for name, content := range tree {
				if !strings.HasPrefix(name, ImagesDir+"/") {
					continue
				}
				c := fileCounts{severity: make(map[string]int)}
				cells := records(g, content, findingHeader)
				for i, line := range lines(content) {
					for _, severity := range severities {
						if strings.HasPrefix(line, string(severity)+",") {
							c.severity[string(severity)]++
							all.severity[string(severity)]++
							latestDay[string(severity)] = max(latestDay[string(severity)], cells[i][colPublishedDate])
						}
					}
					if cells[i][colFix] != "" {
						c.fixed++
						all.fixed++
					}
					if cells[i][colKEV] == kevMark {
						c.kev++
						all.kev++
					}
					c.findings++
					all.findings++
				}
				perFile[name] = c
			}

			// The lines of suppressed.csv, by the file of their image.
			suppressed := make(map[string]int)
			if content, ok := tree[SuppressedFile]; ok {
				fileCol := slices.Index(suppressedHeader, "file")
				for _, cells := range records(g, content, suppressedHeader) {
					g.Expect(cells[0]).To(BeElementOf("not_affected", "fixed"))
					suppressed[cells[fileCol]]++
				}
				g.Expect(suppressed).ToNot(BeEmpty())
			}
			accepted := make(map[string]int)
			acceptedRows := records(g, tree[AcceptedFile], acceptedHeader)
			fileCol := slices.Index(acceptedHeader, "file")
			for _, cells := range acceptedRows {
				accepted[cells[fileCol]]++
			}

			// The status against the files.
			count := func(severity fluxcdv1.Severity) *fluxcdv1.SeverityFindings {
				if len(tt.severities) > 0 && !slices.Contains(tt.severities, severity) {
					g.Expect(all.severity).ToNot(HaveKey(string(severity)))
					return nil
				}
				s := &fluxcdv1.SeverityFindings{Count: all.severity[string(severity)]}
				if s.Count > 0 {
					s.LatestFirstSeen = firstSeenTime
				}
				if day := latestDay[string(severity)]; day != "" {
					published, err := time.Parse(time.DateOnly, day)
					g.Expect(err).NotTo(HaveOccurred())
					s.LatestPublished = new(metav1.NewTime(published))
				}
				return s
			}
			want := fluxcdv1.Findings{
				Critical: count(fluxcdv1.SeverityCritical),
				High:     count(fluxcdv1.SeverityHigh),
				Medium:   count(fluxcdv1.SeverityMedium),
				Low:      count(fluxcdv1.SeverityLow),
				Unknown:  count(fluxcdv1.SeverityUnknown),
				Fixable:  all.fixed,
				Accepted: len(acceptedRows),
			}
			for _, n := range suppressed {
				want.Suppressed += n
			}
			if tt.knownExploited {
				want.KnownExploited = new(all.kev)
				g.Expect(all.kev).To(BeNumerically(">", 0))
			} else {
				g.Expect(all.kev).To(BeZero())
			}
			g.Expect(got.Findings).To(Equal(want))
			g.Expect(all.findings).To(BeNumerically(">", 20))
			g.Expect(want.Suppressed).To(BeNumerically(">", 0))
			g.Expect(want.Accepted).To(BeNumerically(">", 0))

			// The index against the files.
			blankOr := func(applies bool, n int) string {
				if !applies {
					return ""
				}
				return strconv.Itoa(n)
			}
			scanned, failed := 0, 0
			var images []string
			for _, cells := range records(g, tree[IndexFile], indexHeader) {
				images = append(images, cells[1])
				if cells[17] != "" {
					failed++
					g.Expect(cells[0]).To(BeEmpty())
					g.Expect(cells[3:5]).To(HaveEach(BeEmpty()))
					g.Expect(cells[6:17]).To(HaveEach(BeEmpty()))
					continue
				}
				scanned++
				g.Expect(perFile).To(HaveKey(cells[0]))
				c := perFile[cells[0]]
				wantCells := make([]string, 0, 10)
				for _, severity := range severities {
					wantCells = append(wantCells, blankOr(count(severity) != nil, c.severity[string(severity)]))
				}
				wantCells = append(wantCells,
					strconv.Itoa(c.fixed),
					blankOr(tt.knownExploited, c.kev),
					strconv.Itoa(c.findings),
					strconv.Itoa(suppressed[cells[0]]),
					strconv.Itoa(accepted[cells[0]]),
				)
				g.Expect(cells[6:16]).To(Equal(wantCells), cells[0])
			}
			g.Expect(got.Coverage).To(Equal(fluxcdv1.Coverage{Scanned: scanned, Failed: failed}))
			g.Expect(scanned).To(Equal(len(perFile)))
			g.Expect(scanned + failed).To(Equal(len(scan.Images)))
			g.Expect(slices.IsSorted(images)).To(BeTrue())
		})
	}
}

// An image reference comes from a pod and is not trusted. One that is not the
// name of an image, or that cannot be turned into a safe path, gets no file:
// the image is written as failed, with its reference as it was given.
func TestWrite_UnsafeReferences(t *testing.T) {
	valid := digest("1789cb9924bd")

	tests := []struct {
		name      string
		reference string
		// platform is the os and the arch, linux and arm64 when not set.
		platform  []string
		wantError string
	}{
		{
			name:      "parent segments in the repository",
			reference: "docker.io/../../../etc/cron.d@" + valid,
			wantError: "image reference is not valid",
		},
		{
			name:      "backslashes",
			reference: `docker.io/valkey\..\..\etc@` + valid,
			wantError: "image reference is not valid",
		},
		{
			name:      "a line break in the name",
			reference: "docker.io/valkey\n/valkey@" + valid,
			wantError: "image reference is not valid",
		},
		{
			name:      "a zero byte in the name",
			reference: "docker.io/valkey\x00/valkey@" + valid,
			wantError: "image reference is not valid",
		},
		{
			name:      "a registry that is too long",
			reference: strings.Repeat("a.", 127) + "io/valkey@" + valid,
			wantError: "image name cannot be used as a file path",
		},
		{
			name:      "no digest",
			reference: "docker.io/valkey/valkey",
			wantError: "image reference has no digest",
		},
		{
			name:      "a path as the digest",
			reference: "docker.io/valkey/valkey@sha256:../../../../etc/passwd",
			wantError: "image digest is not a sha256 or sha512 digest",
		},
		{
			name:      "a line break in the digest",
			reference: "docker.io/valkey/valkey@sha256:1789cb9924bd\n" + strings.Repeat("0", 51),
			wantError: "image digest is not a sha256 or sha512 digest",
		},
		{
			name:      "a path as the operating system",
			reference: valkeyImage,
			platform:  []string{"../../linux", "arm64"},
			wantError: "image platform cannot be used as a file name",
		},
		{
			name:      "a path as the architecture",
			reference: valkeyImage,
			platform:  []string{"linux", "arm64/../../../etc"},
			wantError: "image platform cannot be used as a file name",
		},
		{
			name:      "a path as the variant",
			reference: valkeyImage,
			platform:  []string{"linux", "arm/.."},
			wantError: "image platform cannot be used as a file name",
		},
		{
			name:      "two variants",
			reference: valkeyImage,
			platform:  []string{"linux", "arm/v7/v8"},
			wantError: "image platform cannot be used as a file name",
		},
		{
			name:      "a dash in the architecture",
			reference: valkeyImage,
			platform:  []string{"linux", "arm-v7"},
			wantError: "image platform cannot be used as a file name",
		},
		{
			name:      "no operating system",
			reference: valkeyImage,
			platform:  []string{"", "arm64"},
			wantError: "image platform cannot be used as a file name",
		},
		{
			name:      "no architecture",
			reference: valkeyImage,
			platform:  []string{"linux", ""},
			wantError: "image platform cannot be used as a file name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			image := Image{
				Reference:       tt.reference,
				OS:              "linux",
				Arch:            "arm64",
				Distribution:    "debian 13",
				DistributionEOL: "2027-05-01",
				Workloads:       []string{cacheDeploy},
				Findings:        []scanner.Finding{perlFinding()},
				Suppressed:      []Suppressed{sqliteSuppressed()},
			}
			if tt.platform != nil {
				image.OS, image.Arch = tt.platform[0], tt.platform[1]
			}

			base := t.TempDir()
			dir := filepath.Join(base, "artifact")
			got, err := Write(dir, Scan{Scanner: "grype", Version: "0.124.0", Images: []Image{image}}, firstSeen)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(got.Coverage).To(Equal(fluxcdv1.Coverage{Failed: 1}))
			g.Expect(got.Findings.Critical).To(HaveField("Count", BeZero()))
			g.Expect(got.Findings.Suppressed).To(BeZero())

			// Nothing but the two files that are always there, and nothing
			// outside of the directory.
			g.Expect(fileNames(readTree(t, base))).To(Equal([]string{"artifact/index.csv", "artifact/scan.csv"}))

			index := records(g, readTree(t, dir)[IndexFile], indexHeader)
			g.Expect(index).To(HaveLen(1))
			want := make([]string, len(indexHeader))
			want[1] = cleanCell(tt.reference)
			if image.OS != "" && image.Arch != "" {
				want[2] = image.OS + "/" + image.Arch
			}
			want[5] = cacheDeploy
			want[17] = tt.wantError
			g.Expect(index[0]).To(Equal(want))
		})
	}
}

// Two references that are read as the same image on the same platform are
// a mistake of the caller, whatever their spelling. Nothing is written.
func TestWrite_SameImageTwice(t *testing.T) {
	d := digest("5047a8649f16")

	tests := []struct {
		name   string
		first  Image
		second Image
		// wantImage is the image as the error names it.
		wantImage string
	}{
		{
			name:      "one with an error and one with findings under another spelling",
			first:     Image{Reference: " busybox:1.37@" + d, OS: "linux", Arch: "arm64", Error: "pull failed"},
			second:    Image{Reference: "docker.io/busybox@" + d + "\n", OS: "linux", Arch: "arm64"},
			wantImage: "docker.io/library/busybox@" + d,
		},
		{
			name:      "a reference that is not the name of an image, with spaces around",
			first:     Image{Reference: "docker.io/library/git-signer:trial ", Error: "no digest"},
			second:    Image{Reference: "docker.io/library/git-signer:trial", Error: "no digest"},
			wantImage: "docker.io/library/git-signer:trial",
		},
		{
			name:      "an image listed twice",
			first:     Image{Reference: valkeyImage, OS: "linux", Arch: "arm64"},
			second:    Image{Reference: valkeyImage, OS: "linux", Arch: "arm64"},
			wantImage: valkeyImage,
		},
		{
			name:      "a failed image listed twice",
			first:     Image{Reference: "docker.io/library/git-signer:trial", Error: "no digest"},
			second:    Image{Reference: "docker.io/library/git-signer:trial", Error: "no digest"},
			wantImage: "docker.io/library/git-signer:trial",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			for _, images := range [][]Image{{tt.first, tt.second}, {tt.second, tt.first}} {
				dir := filepath.Join(t.TempDir(), "artifact")
				got, err := Write(dir, Scan{Scanner: "grype", Version: "0.124.0", Images: images}, firstSeen)
				g.Expect(err).To(MatchError(ContainSubstring(
					fmt.Sprintf("image %q is listed twice for platform %s/%s", tt.wantImage, tt.first.OS, tt.first.Arch))))
				g.Expect(got).To(Equal(Result{}))
				g.Expect(dir).ToNot(BeAnExistingFile())
			}

			// On two platforms the two are two lines of one image.
			tt.second.OS, tt.second.Arch = "linux", "amd64"
			dir := filepath.Join(t.TempDir(), "artifact")
			_, err := Write(dir, Scan{Scanner: "grype", Version: "0.124.0", Images: []Image{tt.first, tt.second}}, firstSeen)
			g.Expect(err).ToNot(HaveOccurred())
			index := records(g, readTree(t, dir)[IndexFile], indexHeader)
			g.Expect(index).To(HaveLen(2))
		})
	}
}

// The registry is a directory under images, in lower case.
func TestWrite_Registries(t *testing.T) {
	g := NewWithT(t)
	registry := strings.Repeat("a.", 126) + "com"

	reference := registry + "/team/app:v1@" + digest("5047a8649f16")
	scan := Scan{
		Scanner: "grype",
		Version: "0.124.0",
		Images: []Image{{
			Reference: reference,
			OS:        "linux",
			Arch:      "amd64",
			Workloads: []string{"Deployment/app"},
			Findings:  []scanner.Finding{perlFinding()},
		}},
	}
	dir := filepath.Join(t.TempDir(), "artifact")
	got, err := Write(dir, scan, firstSeen)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(got.Coverage).To(Equal(fluxcdv1.Coverage{Scanned: 1}))

	file := "images/" + registry + "/team/app/5047a8649f16-linux-amd64.csv"
	tree := readTree(t, dir)
	g.Expect(fileNames(tree)).To(ConsistOf(file, IndexFile, ScanFile, VulnerabilitiesFile))
	g.Expect(lines(tree[IndexFile])).To(Equal([]string{
		file + "," + registry + "/team/app@" + digest("5047a8649f16") + ",linux/amd64,,,Deployment/app,1,0,0,0,0,0,,1,0,0,,",
	}))
}

func TestWrite_InvalidScan(t *testing.T) {
	valid := func() Scan {
		return Scan{
			Scanner: "grype",
			Version: "0.124.0",
			Images: []Image{{
				Reference:  valkeyImage,
				OS:         "linux",
				Arch:       "arm64",
				Findings:   []scanner.Finding{perlFinding()},
				Suppressed: []Suppressed{sqliteSuppressed()},
			}},
		}
	}

	tests := []struct {
		name    string
		change  func(s *Scan)
		wantErr []string
	}{
		{
			name:    "no scanner name",
			change:  func(s *Scan) { s.Scanner = "" },
			wantErr: []string{"scanner name is empty"},
		},
		{
			name:    "a scanner name of spaces",
			change:  func(s *Scan) { s.Scanner = " \n" },
			wantErr: []string{"scanner name is empty"},
		},
		{
			name:    "no scanner version",
			change:  func(s *Scan) { s.Version = "" },
			wantErr: []string{"scanner version is empty"},
		},
		{
			name:    "a scanner version of spaces",
			change:  func(s *Scan) { s.Version = "\t " },
			wantErr: []string{"scanner version is empty"},
		},
		{
			name:    "a severity of an engine",
			change:  func(s *Scan) { s.Severities = []fluxcdv1.Severity{"high", "negligible"} },
			wantErr: []string{`severity "negligible" is not known`},
		},
		{
			name:   "a VEX status that suppresses nothing",
			change: func(s *Scan) { s.Images[0].Suppressed[0].Status = "affected" },
			wantErr: []string{
				`image "` + valkeyImage + `": VEX status "affected" of finding "CVE-2026-119586" is not known`,
			},
		},
		{
			name: "several errors",
			change: func(s *Scan) {
				s.Scanner = ""
				s.Severities = []fluxcdv1.Severity{"severe"}
				s.Images[0].Suppressed[0].Status = ""
			},
			wantErr: []string{
				"scanner name is empty",
				`severity "severe" is not known`,
				`VEX status "" of finding "CVE-2026-119586" is not known`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			scan := valid()
			tt.change(&scan)
			dir := filepath.Join(t.TempDir(), "artifact")
			got, err := Write(dir, scan, firstSeen)
			g.Expect(err).To(HaveOccurred())
			for _, want := range tt.wantErr {
				g.Expect(err.Error()).To(ContainSubstring(want))
			}
			g.Expect(got).To(Equal(Result{}))
			g.Expect(dir).ToNot(BeAnExistingFile(), "nothing is written for a scan that is not valid")
		})
	}
}

func TestWrite_Directory(t *testing.T) {
	scanned := Scan{
		Scanner: "grype",
		Version: "0.124.0",
		Images: []Image{{
			Reference: valkeyImage,
			OS:        "linux",
			Arch:      "arm64",
			Findings:  []scanner.Finding{perlFinding()},
		}},
	}
	wantFiles := []string{valkeyFile, IndexFile, ScanFile, VulnerabilitiesFile}

	tests := []struct {
		name string
		// prepare returns the directory to write to, under base.
		prepare   func(g Gomega, base string) string
		scan      Scan
		needsUser bool
		wantErr   string
		wantFiles []string
	}{
		{
			name:      "a directory that does not exist",
			prepare:   func(_ Gomega, base string) string { return filepath.Join(base, "a", "b", "artifact") },
			scan:      scanned,
			wantFiles: wantFiles,
		},
		{
			name:      "an empty directory",
			prepare:   func(_ Gomega, base string) string { return base },
			scan:      scanned,
			wantFiles: wantFiles,
		},
		{
			name: "a directory with a file",
			prepare: func(g Gomega, base string) string {
				g.Expect(os.WriteFile(filepath.Join(base, "scan.csv"), []byte("old"), 0o600)).To(Succeed())
				return base
			},
			scan:      scanned,
			wantErr:   "is not empty",
			wantFiles: []string{"scan.csv"},
		},
		{
			name: "a directory with an empty directory",
			prepare: func(g Gomega, base string) string {
				g.Expect(os.Mkdir(filepath.Join(base, "images"), 0o700)).To(Succeed())
				return base
			},
			scan:    scanned,
			wantErr: "is not empty",
		},
		{
			name: "a file",
			prepare: func(g Gomega, base string) string {
				file := filepath.Join(base, "artifact")
				g.Expect(os.WriteFile(file, []byte("old"), 0o600)).To(Succeed())
				return file
			},
			scan:      scanned,
			wantErr:   "failed to create the artifact directory",
			wantFiles: []string{"artifact"},
		},
		{
			name: "a directory that cannot be read",
			prepare: func(g Gomega, base string) string {
				dir := filepath.Join(base, "artifact")
				g.Expect(os.Mkdir(dir, 0o300)).To(Succeed())
				return dir
			},
			scan:      scanned,
			needsUser: true,
			wantErr:   "failed to read the artifact directory",
		},
		{
			name: "a directory that cannot be written, for the file of an image",
			prepare: func(g Gomega, base string) string {
				dir := filepath.Join(base, "artifact")
				g.Expect(os.Mkdir(dir, 0o500)).To(Succeed())
				return dir
			},
			scan:      scanned,
			needsUser: true,
			wantErr:   "failed to write " + valkeyFile,
		},
		{
			name: "a directory that cannot be written, for scan.csv",
			prepare: func(g Gomega, base string) string {
				dir := filepath.Join(base, "artifact")
				g.Expect(os.Mkdir(dir, 0o500)).To(Succeed())
				return dir
			},
			scan:      Scan{Scanner: "grype", Version: "0.124.0"},
			needsUser: true,
			wantErr:   "failed to write scan.csv",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			if tt.needsUser && os.Geteuid() == 0 {
				t.Skip("root reads and writes whatever the mode of a directory")
			}

			base := t.TempDir()
			dir := tt.prepare(g, base)
			got, err := Write(dir, tt.scan, firstSeen)
			if tt.wantErr != "" {
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring(tt.wantErr))
				g.Expect(got).To(Equal(Result{}))
				if tt.needsUser {
					g.Expect(os.Chmod(dir, 0o700)).To(Succeed())
				}
				g.Expect(fileNames(readTree(t, base))).To(Equal(slices.Sorted(slices.Values(tt.wantFiles))))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(got.Coverage).To(Equal(fluxcdv1.Coverage{Scanned: 1}))
			g.Expect(fileNames(readTree(t, dir))).To(Equal(tt.wantFiles))
		})
	}
}
