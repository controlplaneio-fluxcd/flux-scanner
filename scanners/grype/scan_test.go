// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/match"
	grypepkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/linux"
	syftpkg "github.com/anchore/syft/syft/pkg"
	. "github.com/onsi/gomega"
	"gorm.io/gorm"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// rounded returns findings with their scores rounded to four decimals,
// so that a test can write them down.
func rounded(findings []scanner.Finding) []scanner.Finding {
	round := func(score *float64) *float64 {
		if score == nil {
			return nil
		}
		return new(math.Round(*score*1e4) / 1e4)
	}
	out := make([]scanner.Finding, 0, len(findings))
	for _, finding := range findings {
		finding.EPSS, finding.Risk = round(finding.EPSS), round(finding.Risk)
		out = append(out, finding)
	}
	return out
}

// What the findings of the test SBOM say of its Debian packages.
const (
	opensslPURL = "pkg:deb/debian/openssl@3.5.0-1?arch=arm64&distro=debian-13"
	zlibPURL    = "pkg:deb/debian/zlib1g@1%3A1.3.1-1?arch=arm64&distro=debian-13&upstream=zlib"
	dpkgStatus  = "/var/lib/dpkg/status"
)

// testFindingsWithExtra returns the findings of the test SBOM with a
// test database that has the extra record of databaseOptions.
func testFindingsWithExtra() []scanner.Finding {
	findings := testFindings()
	// By its ID, the record comes after the four of Debian.
	return slices.Insert(findings, 4, scanner.Finding{
		ID:       extraFindingID,
		Severity: fluxcdv1.SeverityMedium,
		State:    scanner.FixStateNotFixed,
		Package:  "openssl",
		Version:  "3.5.0-1",
		PURL:     opensslPURL,
		Type:     "deb",
		Location: dpkgStatus,
		Risk:     new(0.0),
	})
}

// testFindings returns the findings of the test SBOM with the test
// database, in the order Grype sorts its matches: by the ID of the
// vulnerability.
func testFindings() []scanner.Finding {
	return []scanner.Finding{
		{
			// Fixed and known to be exploited, which counts as a
			// probability of 1 and raises the risk by 5%: 0.75 * 1.05.
			// Grype relates the record to the CVE of its own ID,
			// which is not an alias.
			ID:        "CVE-2099-0001",
			Severity:  fluxcdv1.SeverityHigh,
			State:     scanner.FixStateFixed,
			Package:   "openssl",
			Version:   "3.5.0-1",
			Fix:       []string{"3.5.1-1"},
			PURL:      opensslPURL,
			Type:      "deb",
			Location:  dpkgStatus,
			EPSS:      new(1.23),
			KEV:       true,
			Risk:      new(78.75),
			Published: new(time.Date(2026, 12, 20, 14, 5, 0, 0, time.UTC)),
		},
		{
			// Will not be fixed: 0.005 * 0.3.
			ID:        "CVE-2099-0002",
			Severity:  fluxcdv1.SeverityLow,
			State:     scanner.FixStateWontFix,
			Package:   "openssl",
			Version:   "3.5.0-1",
			PURL:      opensslPURL,
			Type:      "deb",
			Location:  dpkgStatus,
			EPSS:      new(0.5),
			Risk:      new(0.15),
			Published: new(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)),
		},
		{
			// Not fixed, of a severity that Grype calls negligible,
			// found through the source package of zlib1g. Without an
			// EPSS score there is none, and the risk is zero.
			ID:       "CVE-2099-0006",
			Severity: fluxcdv1.SeverityLow,
			State:    scanner.FixStateNotFixed,
			Package:  "zlib1g",
			Version:  "1:1.3.1-1",
			PURL:     zlibPURL,
			Type:     "deb",
			Location: dpkgStatus,
			Risk:     new(0.0),
		},
		{
			// No severity and nothing about a fix.
			ID:       "CVE-2099-0007",
			Severity: fluxcdv1.SeverityUnknown,
			State:    scanner.FixStateUnknown,
			Package:  "zlib1g",
			Version:  "1:1.3.1-1",
			PURL:     zlibPURL,
			Type:     "deb",
			Location: dpkgStatus,
			Risk:     new(0.0),
		},
		{
			// Fixed, with an EPSS score through the CVE of its alias.
			// The risk is the EPSS probability times the severity as
			// a number, 0.45678 * 0.5, on a scale of 100.
			ID:        "GHSA-mini-0003-aaaa",
			Aliases:   []string{"CVE-2099-0003"},
			Severity:  fluxcdv1.SeverityMedium,
			State:     scanner.FixStateFixed,
			Package:   "golang.org/x/net",
			Version:   "v0.10.0",
			Fix:       []string{"0.17.0"},
			PURL:      "pkg:golang/golang.org/x/net@v0.10.0",
			Type:      "golang",
			Location:  "/usr/local/bin/app",
			EPSS:      new(45.678),
			Risk:      new(22.839),
			Published: new(time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)),
		},
	}
}

func TestScan(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)
	sbomPath := writeTestSBOM(t)

	// The database is opened by the scan, with no check before it.
	findings, err := engine.scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(rounded(findings)).To(Equal(testFindings()))
	for _, finding := range findings {
		g.Expect(finding.Validate()).To(Succeed())
	}

	// The same SBOM gets the same findings in the same order.
	again, err := engine.scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(again).To(Equal(findings))

	scanned, err := engine.Scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(scanned).To(Equal(scanner.EngineScan{Distribution: "debian 13", Findings: findings, Vulnerabilities: testVulnerabilities()}))
}

func testVulnerabilities() []scanner.Vulnerability {
	return []scanner.Vulnerability{
		{ID: "CVE-2099-0001", CVSSVector: availabilityVector, CVSS: new(7.5), Description: "NVD description for 1", URL: "https://example.org/debian/1"},
		{ID: "CVE-2099-0002", CVSSVector: availabilityVector, CVSS: new(7.5), Description: "test record"},
		{ID: "CVE-2099-0006", CVSSVector: criticalVector, CVSS: new(9.8), Description: "test record"},
		{ID: "CVE-2099-0007", Description: "test record"},
		{ID: "GHSA-mini-0003-aaaa", CVSSVector: availabilityVector, CVSS: new(7.5), Description: "GitHub advisory summary", URL: "https://example.org/github/3"},
	}
}

// scan returns just the findings for tests of the package matchers.
func (e *Engine) scan(ctx context.Context, sbomPath, dir string) ([]scanner.Finding, error) {
	result, err := e.Scan(ctx, sbomPath, dir)
	return result.Findings, err
}

func TestScan_EndOfLife(t *testing.T) {
	for _, tt := range []struct {
		name       string
		date       *time.Time
		supportEnd string
		family     string
		wantDate   string
		eol        bool
	}{
		{"past", new(time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)), "", "debian", "1990-01-01", true},
		{"database date in UTC+2", new(time.Date(1990, 1, 1, 1, 0, 0, 0, time.FixedZone("UTC+2", 2*60*60))), "", "debian", "1989-12-31", true},
		{"future overrides os-release", new(time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)), "1990-01-01", "debian", "2200-01-01", false},
		{"os-release only", nil, "1990-01-01", "debian", "1990-01-01", true},
		{"derivative with SUPPORT_END", nil, "1990-01-01", "derived", "1990-01-01", true},
		{"no date", nil, "", "debian", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			p := newPublisher(t)
			p.publishDatabase(built, databaseOptions{eol: tt.date})
			engine := newTestEngine(p)
			s := testSBOM()
			if tt.family != "debian" {
				s.Artifacts.LinuxDistribution = &linux.Release{ID: tt.family, IDLike: []string{"debian"}, VersionID: "13"}
			}
			s.Artifacts.LinuxDistribution.SupportEnd = tt.supportEnd
			path := filepath.Join(t.TempDir(), "sbom.json")
			g.Expect(writeSBOM(path, &s)).To(Succeed())
			got, err := engine.Scan(ctx, path, download(t, engine))
			g.Expect(err).NotTo(HaveOccurred())
			want := testFindings()
			if tt.eol {
				want = slices.Insert(want, 0, scanner.Finding{
					ID: scanner.EndOfLifeID, Severity: fluxcdv1.SeverityCritical, State: scanner.FixStateWontFix,
					Package: tt.family, Version: "13",
				})
			}
			g.Expect(rounded(got.Findings)).To(Equal(want))
			g.Expect(got.DistributionEOL).To(Equal(tt.wantDate))
			g.Expect(got.UnsupportedOS).To(BeEmpty())
		})
	}
}

func TestScan_EndOfLifeMajorRelease(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	dbDir := curatorConfig(dir).DBDirectoryPath()
	g.Expect(os.MkdirAll(dbDir, 0o755)).To(Succeed())
	past := time.Date(2024, 6, 30, 0, 0, 0, 0, time.UTC)
	future := time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)
	writeTestDatabase(t, dbDir, built, databaseOptions{releases: []v6.OperatingSystem{
		{Name: "debian", MajorVersion: "7", Codename: "wheezy", EOLDate: &past},
		{Name: "debian", MajorVersion: "10", Codename: "buster", EOLDate: &past},
		{Name: "debian", MajorVersion: "11", EOLDate: &future},
		{Name: "debian", MajorVersion: "10", MinorVersion: "12", EOLDate: &future},
		{Name: "debian", MajorVersion: "10", MinorVersion: "11"},
		{Name: "alpine", MajorVersion: "3", MinorVersion: "18", EOLDate: &past},
	}})
	engine := mustEngine(Options{})
	t.Cleanup(func() { _ = engine.Database().Close(dir) })

	for _, tt := range []struct {
		name, family, version, codename, supportEnd, wantDate string
		eol                                                   bool
	}{
		{"expired major", "debian", "10.13", "", "", "2024-06-30", true},
		{"expired major with matching codename", "debian", "10.13", "buster", "", "2024-06-30", true},
		{"major with different codename", "debian", "10.13", "echo", "", "", false},
		{"derivative with own codename", "parrot", "7.0", "echo", "", "", false},
		{"derivative without codename", "parrot", "7.0", "", "", "", false},
		{"derivative with future SUPPORT_END", "parrot", "7.0", "echo", "2200-01-01", "2200-01-01", false},
		{"supported major", "debian", "11.1", "", "", "2200-01-01", false},
		{"minor date wins", "debian", "10.12", "", "1990-01-01", "2200-01-01", false},
		{"minor record without a date", "debian", "10.11", "", "", "", false},
		{"unknown minor", "alpine", "3.24", "", "", "", false},
		{"no database alias", "raspbian", "10.13", "", "", "", false},
		{"already expired by SUPPORT_END", "debian", "11.1", "", "1990-01-01", "1990-01-01", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			s := testSBOM()
			release := &linux.Release{ID: tt.family, VersionID: tt.version, VersionCodename: tt.codename, SupportEnd: tt.supportEnd}
			if tt.family == "parrot" {
				release.IDLike = []string{"debian"}
			}
			s.Artifacts.LinuxDistribution = release
			s.Artifacts.Packages = syftpkg.NewCollection(s.Artifacts.Packages.Sorted(syftpkg.GoModulePkg)...)
			path := filepath.Join(t.TempDir(), "sbom.json")
			g.Expect(writeSBOM(path, &s)).To(Succeed())
			result, err := engine.Scan(ctx, path, dir)
			g.Expect(err).NotTo(HaveOccurred())
			want := []scanner.Finding{testFindings()[4]} // The Go module.
			if tt.eol {
				want = slices.Insert(want, 0, scanner.EndOfLifeFinding(tt.family, tt.version))
			}
			g.Expect(rounded(result.Findings)).To(Equal(want))
			g.Expect(result.DistributionEOL).To(Equal(tt.wantDate))
		})
	}
	for _, version := range []string{"10", "10.13"} {
		t.Run("no packages on Debian "+version, func(t *testing.T) {
			g := NewWithT(t)
			s := testSBOM()
			s.Artifacts.LinuxDistribution = &linux.Release{ID: "debian", VersionID: version, VersionCodename: "buster"}
			s.Artifacts.Packages = syftpkg.NewCollection()
			path := filepath.Join(t.TempDir(), "sbom.json")
			g.Expect(writeSBOM(path, &s)).To(Succeed())
			result, err := engine.Scan(ctx, path, dir)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(result.Findings).To(BeEmpty())
			g.Expect(result.DistributionEOL).To(Equal("2024-06-30"))
		})
	}
}

func TestScan_Distribution(t *testing.T) {
	p := newPublisher(t)
	p.publish(built)
	engine := newTestEngine(p)
	dir := download(t, engine)
	long := strings.Repeat("x", 64)
	for _, tt := range []struct {
		name         string
		release      *linux.Release
		languageOnly bool
		unsupported  string
		distribution string
		osMatches    bool
	}{
		{"supported", &linux.Release{ID: "debian", VersionID: "13"}, false, "", "debian 13", true},
		{"aliased and major fallback", &linux.Release{ID: "raspbian", IDLike: []string{"debian"}, VersionID: "13.2"}, false, "", "raspbian 13.2", true},
		{"database ID_LIKE fallback", &linux.Release{ID: "ubuntu", IDLike: []string{"debian"}, VersionID: "13"}, false, "", "ubuntu 13", true},
		{"type from ID_LIKE", &linux.Release{ID: "derived", IDLike: []string{"debian"}, VersionID: "13"}, false, "", "derived 13", true},
		{"missing parent release", &linux.Release{ID: "kali", IDLike: []string{"debian"}, VersionID: "2026.1"}, false, "kali 2026.1", "kali 2026.1", false},
		{"missing release", &linux.Release{ID: "debian", VersionID: "18"}, false, "debian 18", "debian 18", false},
		{"unrecognized ID", &linux.Release{ID: long + "xxx", IDLike: []string{"debian"}, VersionID: long + "yyy"}, false, long + " " + long, long + " " + long, false},
		{"no distribution", nil, false, "unknown", "", false},
		{"scratch", nil, true, "", "", false},
		{"named without OS packages", &linux.Release{ID: "fedora", VersionID: "40"}, true, "", "fedora 40", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			s := testSBOM()
			s.Artifacts.LinuxDistribution = tt.release
			want := testFindings()
			if tt.languageOnly {
				s.Artifacts.Packages = syftpkg.NewCollection(s.Artifacts.Packages.Sorted(syftpkg.GoModulePkg)...)
			} else if r := tt.release; r != nil {
				// Syft uses the image's release even when Grype looks up Debian advisories.
				debURL := strings.NewReplacer("pkg:deb/debian/", "pkg:deb/"+r.ID+"/",
					"distro=debian-13", "distro="+r.ID+"-"+r.VersionID)
				packages := s.Artifacts.Packages.Sorted()
				for i := range packages {
					packages[i].PURL = debURL.Replace(packages[i].PURL)
				}
				s.Artifacts.Packages = syftpkg.NewCollection(packages...)
				for i := range want {
					want[i].PURL = debURL.Replace(want[i].PURL)
				}
			}
			path := filepath.Join(t.TempDir(), "sbom.json")
			g.Expect(writeSBOM(path, &s)).To(Succeed())
			result, err := engine.Scan(ctx, path, dir)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(result.UnsupportedOS).To(Equal(tt.unsupported))
			g.Expect(result.Distribution).To(Equal(tt.distribution))
			if !tt.osMatches {
				want = want[len(want)-1:] // The finding of the Go module survives.
			}
			g.Expect(rounded(result.Findings)).To(Equal(want))
		})
	}
	t.Run("supported release with no affected package", func(t *testing.T) {
		g := NewWithT(t)
		s := testSBOM()
		p := syftpkg.Package{Name: "no-advisory", Type: syftpkg.DebPkg, Version: "1.0", PURL: "pkg:deb/dhi/no-advisory@1.0"}
		p.SetID()
		s.Artifacts.Packages = syftpkg.NewCollection(p)
		path := filepath.Join(t.TempDir(), "sbom.json")
		g.Expect(writeSBOM(path, &s)).To(Succeed())
		result, err := engine.Scan(ctx, path, dir)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(result).To(Equal(scanner.EngineScan{Findings: []scanner.Finding{}, Distribution: "dhi 13"}))
	})
}

func TestScan_DistributionPackageNamespaces(t *testing.T) {
	p := newPublisher(t)
	p.publish(built)
	engine := newTestEngine(p)
	dir := download(t, engine)

	debs := testSBOM().Artifacts.Packages.Sorted(syftpkg.DebPkg)
	fedoraNote := syftpkg.Package{
		Name: "tool", Version: "1.0", Type: syftpkg.RpmPkg, PURL: "pkg:rpm/fedora/tool@1.0",
		Metadata: syftpkg.ELFBinaryPackageNoteJSONPayload{Type: "rpm", OS: "fedora"},
	}
	alpine := syftpkg.Package{
		Name: "musl", Version: "1.2.5-r0", Type: syftpkg.ApkPkg, PURL: "pkg:apk/alpine/musl@1.2.5-r0",
		Metadata: syftpkg.ApkDBEntry{Package: "musl", Version: "1.2.5-r0"},
	}
	for _, tt := range []struct {
		name     string
		release  linux.Release
		packages []syftpkg.Package
		want     string
	}{
		{"Debian packages and a Fedora ELF note", linux.Release{ID: "debian", VersionID: "13"},
			slices.Concat(debs, []syftpkg.Package{fedoraNote}), "debian 13"},
		{"only a Fedora ELF note on Ubuntu", linux.Release{ID: "ubuntu", VersionID: "24.04"},
			[]syftpkg.Package{fedoraNote}, "ubuntu 24.04"},
		{"majority of database packages", linux.Release{ID: "raspbian", VersionID: "13"},
			slices.Concat(debs, []syftpkg.Package{alpine}), "debian 13"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			s := testSBOM()
			s.Artifacts.LinuxDistribution = &tt.release
			s.Artifacts.Packages = syftpkg.NewCollection(tt.packages...)
			path := filepath.Join(t.TempDir(), "sbom.json")
			g.Expect(writeSBOM(path, &s)).To(Succeed())
			result, err := engine.Scan(ctx, path, dir)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(result.Distribution).To(Equal(tt.want))
		})
	}
}

func TestScan_ApkByCPE(t *testing.T) {
	p := newPublisher(t)
	p.publish(built)
	engine := newTestEngine(p)
	dir := download(t, engine)
	for _, release := range []linux.Release{{ID: "alpine", VersionID: "3.99.0"}, {ID: "foolinux", VersionID: "1"}} {
		t.Run(release.ID, func(t *testing.T) {
			g := NewWithT(t)
			s := testSBOM()
			s.Artifacts.LinuxDistribution = &release
			widget := syftpkg.Package{
				Name: "widget", Version: "1.0", Type: syftpkg.ApkPkg,
				CPEs: []cpe.CPE{cpe.Must("cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*", cpe.DeclaredSource)},
			}
			widget.SetID()
			s.Artifacts.Packages = syftpkg.NewCollection(widget)
			path := filepath.Join(t.TempDir(), "sbom.json")
			g.Expect(writeSBOM(path, &s)).To(Succeed())

			got, err := engine.Scan(ctx, path, dir)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(got.UnsupportedOS).To(Equal(release.ID + " " + release.VersionID))
			g.Expect(got.Findings).To(HaveLen(1))
			g.Expect(got.Findings[0].ID).To(Equal("CVE-2099-0003"))
			g.Expect(got.Findings[0].Package).To(Equal("widget"))
			g.Expect(got.Findings[0].Published).To(HaveValue(Equal(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC))))
		})
	}
}

// Grype retains an ownership-by-file-overlap edge onto a language
// package and drops it for an OS package. Exercise its unexported
// isOSPackage through FromPackages for every type Syft can write.
func TestDistributionPackage_AsGrype(t *testing.T) {
	owner := syftpkg.Package{Name: "owner", Type: syftpkg.DebPkg, Version: "1"}
	owner.SetID()
	for _, typ := range syftpkg.AllPkgs {
		t.Run(string(typ), func(t *testing.T) {
			g := NewWithT(t)
			child := syftpkg.Package{Name: "child", Type: typ, Version: "1"}
			child.SetID()
			overlap := artifact.OwnershipByFileOverlapRelationship
			ps := grypepkg.FromPackages([]syftpkg.Package{child, owner}, []artifact.Relationship{{
				From: owner, To: child, Type: overlap,
			}}, grypepkg.SynthesisConfig{})
			g.Expect(ps).To(HaveLen(2))
			g.Expect(ps[0].Name).To(Equal("child"))
			g.Expect(isDistributionPackage(typ)).To(Equal(len(ps[0].RelatedPackages[overlap]) == 0))
		})
	}
}

func TestScan_EndOfLifeReadFails(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(built)
	engine := newTestEngine(p)
	dir := download(t, engine)
	// Only the EOL lookup needs the OS table for this Go package.
	s := testSBOM()
	s.Artifacts.Packages = syftpkg.NewCollection(s.Artifacts.Packages.Sorted(syftpkg.GoModulePkg)...)
	path := filepath.Join(t.TempDir(), "sbom.json")
	g.Expect(writeSBOM(path, &s)).To(Succeed())
	db, err := sql.Open("sqlite", curatorConfig(dir).DBFilePath())
	g.Expect(err).NotTo(HaveOccurred())
	_, err = db.Exec("DROP TABLE operating_systems")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(db.Close()).To(Succeed())

	result, err := engine.Scan(ctx, path, dir)
	g.Expect(err).To(MatchError(ContainSubstring("no such table: operating_systems")))
	g.Expect(result).To(Equal(scanner.EngineScan{}))
}

func TestScan_InvalidSBOM(t *testing.T) {
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)

	tests := []struct {
		name    string
		content string
	}{
		{name: "empty file", content: ""},
		{name: "not JSON", content: "this is not an SBOM"},
		{name: "JSON of another kind", content: `{"image": "registry.example.com/app", "packages": []}`},
		{name: "cut off", content: `{"artifacts": [{"id": "1", "name": "openssl", "version": "3.5.0-1", "type": "deb"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			sbomPath := filepath.Join(t.TempDir(), "sbom.json")
			g.Expect(os.WriteFile(sbomPath, []byte(tt.content), 0o644)).To(Succeed())

			findings, err := engine.scan(ctx, sbomPath, dir)
			g.Expect(err).To(MatchError(scanner.ErrInvalidSBOM))
			g.Expect(findings).To(BeNil())
		})
	}
}

func TestScan_Errors(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)
	sbomPath := writeTestSBOM(t)

	// A file that is missing is not an SBOM that is not valid: the
	// scanner removes an SBOM that is not valid.
	_, err := engine.scan(ctx, filepath.Join(t.TempDir(), "missing.json"), dir)
	g.Expect(err).To(HaveOccurred())
	g.Expect(errors.Is(err, scanner.ErrInvalidSBOM)).To(BeFalse())
	g.Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue())

	// A file that cannot be read is not an SBOM that is not valid
	// either: a directory can be opened, and not read.
	_, err = engine.scan(ctx, t.TempDir(), dir)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the SBOM")))
	g.Expect(errors.Is(err, scanner.ErrInvalidSBOM)).To(BeFalse())

	// A directory without a database.
	_, err = engine.scan(ctx, sbomPath, t.TempDir())
	g.Expect(err).To(MatchError(ContainSubstring("no database in")))
	g.Expect(errors.Is(err, scanner.ErrInvalidSBOM)).To(BeFalse())

	// A context that is done.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = engine.scan(cancelled, sbomPath, dir)
	g.Expect(err).To(MatchError(context.Canceled))
}

func TestSBOMReader(t *testing.T) {
	g := NewWithT(t)
	// The end of a file is not an error of the file.
	reader := &sbomReader{ctx: ctx, file: strings.NewReader("{}")}
	content, err := io.ReadAll(reader)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(string(content)).To(Equal("{}"))
	g.Expect(reader.err).NotTo(HaveOccurred())
	position, err := reader.Seek(1, io.SeekStart)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(position).To(Equal(int64(1)))

	// The first error of a read or of a seek is kept.
	_, err = reader.Seek(-1, io.SeekStart)
	g.Expect(err).To(HaveOccurred())
	g.Expect(reader.err).To(Equal(err))
	closed, err := os.Open(writeTestSBOM(t))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(closed.Close()).To(Succeed())
	reader = &sbomReader{ctx: ctx, file: closed}
	_, err = reader.Read(make([]byte, 16))
	g.Expect(err).To(MatchError(os.ErrClosed))
	g.Expect(reader.err).To(MatchError(os.ErrClosed))
	_, err = reader.Seek(0, io.SeekStart)
	g.Expect(err).To(HaveOccurred())
	g.Expect(reader.err).To(MatchError(os.ErrClosed))

	// Once the context is done, nothing more is read from the file,
	// and the error is not one of the file.
	readCtx, cancel := context.WithCancel(ctx)
	content = []byte("abcdef")
	unread := bytes.NewReader(content)
	reader = &sbomReader{ctx: readCtx, file: unread}
	buffer := make([]byte, 2)
	g.Expect(reader.Read(buffer)).To(Equal(2))
	cancel()
	n, err := reader.Read(buffer)
	g.Expect(err).To(MatchError(context.Canceled))
	g.Expect(n).To(BeZero())
	g.Expect(unread.Len()).To(Equal(len(content) - 2))
	g.Expect(reader.err).NotTo(HaveOccurred())
}

func TestLoadSBOM_ContextEnds(t *testing.T) {
	path := writeTestSBOM(t)
	tests := []struct {
		name string
		// doneFrom is the time the context is asked from which it is
		// done: the reader asks once before every read.
		doneFrom int
	}{
		{name: "before the first read", doneFrom: 1},
		{name: "after the first read", doneFrom: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			packages, _, err := loadSBOM(&countedContext{Context: ctx, doneFrom: tt.doneFrom}, path)
			g.Expect(err).To(MatchError(context.DeadlineExceeded))
			g.Expect(errors.Is(err, scanner.ErrInvalidSBOM)).To(BeFalse())
			g.Expect(packages).To(BeNil())
		})
	}

	// The same file with a context that is not done.
	g := NewWithT(t)
	counted := &countedContext{Context: ctx}
	packages, _, err := loadSBOM(counted, path)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(packages).To(HaveLen(3))
	g.Expect(counted.calls).To(BeNumerically(">", 3))
}

func TestScan_DatabaseFailsWhileLoading(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)
	sbomPath := writeTestSBOM(t)
	build, err := engine.database.openBuild(dir)
	g.Expect(err).NotTo(HaveOccurred())
	handle, ok := build.reader.(interface{ GetDB() *gorm.DB })
	g.Expect(ok).To(BeTrue())

	// A statement on the build fails while the scan reads its SBOM, as
	// the statement of a scan that runs with it would: the reader of
	// the SBOM asks the context before each read, and the scan asked
	// it once before.
	loading := &countedContext{Context: ctx, onCall: func(call int) {
		if call == 3 {
			g.Expect(handle.GetDB().Exec("SELECT id FROM nowhere").Error).To(HaveOccurred())
		}
	}}
	findings, err := engine.scan(loading, sbomPath, dir)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the database: ")))
	g.Expect(err).To(MatchError(ContainSubstring("no such table: nowhere")))
	g.Expect(findings).To(BeNil())
	g.Expect(loading.calls).To(BeNumerically(">", 3))

	// The scan that follows is not failed by it.
	findings, err = engine.scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(findings).To(HaveLen(len(testFindings())))
}

func TestScan_Concurrent(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-2 * time.Hour))
	engine := newTestEngine(p)
	first := download(t, engine)
	// A second build, as during the rescan that follows an update. It
	// has one more record, so that the findings say which build a scan
	// has read.
	p.publishDatabase(time.Now().Add(-time.Hour), databaseOptions{extraRecord: true})
	second := download(t, engine)
	sbomPath := writeTestSBOM(t)
	s := testSBOM()
	s.Artifacts.LinuxDistribution = &linux.Release{ID: "debian", VersionID: "18"}
	unsupported := filepath.Join(t.TempDir(), "sbom.json")
	g.Expect(writeSBOM(unsupported, &s)).To(Succeed())

	// The scans start together on two builds that nothing has opened
	// yet. With the race detector, this is the test of what the reader
	// of Grype keeps between lookups.
	const scans = 16
	results := make([]scanner.EngineScan, scans)
	errs := make([]error, scans)
	var wg sync.WaitGroup
	for i := range scans {
		wg.Go(func() {
			dir := first
			if i%2 == 1 {
				dir = second
			}
			path := sbomPath
			if i%4 >= 2 {
				path = unsupported
			}
			results[i], errs[i] = engine.Scan(ctx, path, dir)
		})
	}
	wg.Wait()
	for i := range scans {
		g.Expect(errs[i]).NotTo(HaveOccurred())
		want := testFindings()
		if i%2 == 1 {
			want = testFindingsWithExtra()
		}
		if i%4 >= 2 {
			want = want[len(want)-1:]
			g.Expect(results[i].UnsupportedOS).To(Equal("debian 18"))
		} else {
			g.Expect(results[i].UnsupportedOS).To(BeEmpty())
		}
		g.Expect(rounded(results[i].Findings)).To(Equal(want))
	}
}

func TestReadFailures(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	build, err := engine.database.openBuild(download(t, engine))
	g.Expect(err).NotTo(HaveOccurred())
	handle, ok := build.reader.(interface{ GetDB() *gorm.DB })
	g.Expect(ok).To(BeTrue())
	db := handle.GetDB()

	tests := []struct {
		name string
		// read runs one statement on the database.
		read func() error
		// failure is in the error that is counted, when one is.
		failure string
	}{
		{
			name: "records that are there",
			read: func() error {
				var rows []v6.Provider
				return db.Find(&rows).Error
			},
		},
		{
			name: "no records for the question",
			read: func() error {
				var rows []v6.Provider
				return db.Where("id = ?", "nowhere").Find(&rows).Error
			},
		},
		{
			name: "one record that is not there",
			read: func() error {
				var row v6.Provider
				err := db.Where("id = ?", "nowhere").First(&row).Error
				g.Expect(err).To(MatchError(gorm.ErrRecordNotFound))
				return nil
			},
		},
		{
			name:    "records of a table that is not there",
			read:    func() error { return db.Table("nowhere").Find(&[]map[string]any{}).Error },
			failure: "no such table: nowhere",
		},
		{
			name:    "rows of a statement that fails",
			read:    func() error { return db.Raw("SELECT id FROM nowhere").Scan(&[]string{}).Error },
			failure: "no such table: nowhere",
		},
		{
			name:    "a statement that fails",
			read:    func() error { return db.Exec("SELECT id FROM nowhere").Error },
			failure: "no such table: nowhere",
		},
		{
			name: "one row of a statement that fails",
			read: func() error {
				var id string
				return db.Raw("SELECT id FROM nowhere").Row().Scan(&id)
			},
			failure: "no such table: nowhere",
		},
		{
			name: "one row of a statement that has none",
			read: func() error {
				var id string
				err := db.Raw("SELECT id FROM providers WHERE id = ?", "nowhere").Row().Scan(&id)
				g.Expect(err).To(MatchError(sql.ErrNoRows))
				return nil
			},
		},
		{
			name: "a table that is asked for and is there",
			read: func() error {
				g.Expect(db.Migrator().HasTable(&v6.Provider{})).To(BeTrue())
				return nil
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			before := build.failures.count()
			err := tt.read()
			if tt.failure == "" {
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(build.failures.count()).To(Equal(before))
				g.Expect(build.failures.since(before)).To(Succeed())
				return
			}
			g.Expect(err).To(MatchError(ContainSubstring(tt.failure)))
			g.Expect(build.failures.count()).To(Equal(before + 1))
			g.Expect(build.failures.since(before)).To(MatchError(err))
			// A scan that starts now has no failure of its own.
			g.Expect(build.failures.since(before + 1)).To(Succeed())
		})
	}

	// Another build has its own count.
	other := newPublisher(t)
	other.publish(time.Now().Add(-time.Hour))
	otherEngine := newTestEngine(other)
	otherBuild, err := otherEngine.database.openBuild(download(t, otherEngine))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(build.failures.count()).To(BeNumerically(">", 0))
	g.Expect(otherBuild.failures.count()).To(BeZero())

	// gorm takes a table for one that is not there when it cannot ask
	// for it. Grype then reads nothing from the table and uses what is
	// built into it. The question that failed is counted.
	g.Expect(otherBuild.reader.Close()).To(Succeed())
	otherHandle, ok := otherBuild.reader.(interface{ GetDB() *gorm.DB })
	g.Expect(ok).To(BeTrue())
	g.Expect(otherHandle.GetDB().Migrator().HasTable(&v6.Provider{})).To(BeFalse())
	g.Expect(otherBuild.failures.count()).To(Equal(1))
	g.Expect(otherBuild.failures.since(0)).To(MatchError(ContainSubstring("database is closed")))
}

func TestScan_ContextEndsWhileMatching(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	build, err := engine.database.openBuild(download(t, engine))
	g.Expect(err).NotTo(HaveOccurred())
	packages, pkgContext, err := loadSBOM(ctx, writeTestSBOM(t))
	g.Expect(err).NotTo(HaveOccurred())

	provider := build.providers.Get().(*skippedLookups)
	scanned, err := provider.findMatches(ctx, packages, pkgContext)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(rounded(scanned.Findings)).To(Equal(testFindings()))

	// A context that ends at the first lookup. Grype stops there and
	// returns what it has until then, as if it were all, with no error.
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	lookups := 0
	provider.scanProvider = &lookupHook{scanProvider: provider.scanProvider, onLookup: func() error {
		lookups++
		cancel()
		return nil
	}}
	scanned, err = provider.findMatches(scanCtx, packages, pkgContext)
	g.Expect(err).To(MatchError(context.Canceled))
	g.Expect(scanned).To(Equal(scanner.EngineScan{}))
	g.Expect(lookups).To(BeNumerically(">", 0))
}

// lookupHook is the provider of a build that tells the test of every
// search for records.
type lookupHook struct {
	scanProvider

	// onLookup can fail a search before it reaches the database.
	onLookup func() error
}

// FindVulnerabilities searches the build unless the hook returns an error.
func (h *lookupHook) FindVulnerabilities(criteria ...vulnerability.Criteria) ([]vulnerability.Vulnerability, error) {
	if err := h.onLookup(); err != nil {
		return nil, err
	}
	return h.scanProvider.FindVulnerabilities(criteria...)
}

func TestUnsupportedOS_SkipsPackage(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	dbDir := curatorConfig(dir).DBDirectoryPath()
	g.Expect(os.MkdirAll(dbDir, 0o755)).To(Succeed())
	writeTestDatabase(t, dbDir, built, databaseOptions{})
	engine := mustEngine(Options{})
	build, err := engine.database.openBuild(dir)
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { _ = engine.Database().Close(dir) })
	_, image, err := loadSBOM(ctx, writeTestSBOM(t))
	g.Expect(err).NotTo(HaveOccurred())
	packages := []grypepkg.Package{
		{Name: "broken", Type: syftpkg.DebPkg, Version: "1"},
		{Name: "openssl", Type: syftpkg.DebPkg, Version: "1"},
	}
	for _, tt := range []struct {
		name    string
		skipped int
	}{
		{"second lookup finds Debian 13", 1},
		{"neither lookup reaches the database", 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			var logs bytes.Buffer
			libraryLog.use(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { libraryLog.use(nil) })

			lookups := build.providers.Get().(*skippedLookups)
			calls := 0
			lookups.scanProvider = &lookupHook{scanProvider: lookups.scanProvider, onLookup: func() error {
				calls++
				if calls <= tt.skipped {
					return errors.New("invalid package record")
				}
				return nil
			}}
			got, err := lookups.unsupportedOS(ctx, packages, image)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(got).To(BeEmpty())
			g.Expect(calls).To(Equal(len(packages)))
			g.Expect(lookups.distribution.queried).To(Equal(tt.skipped < len(packages)))
			g.Expect(build.failures.since(lookups.started)).To(Succeed())

			decoder := json.NewDecoder(&logs)
			for _, p := range packages[:tt.skipped] {
				var warning map[string]any
				g.Expect(decoder.Decode(&warning)).To(Succeed())
				g.Expect(warning).To(HaveKeyWithValue("level", "WARN"))
				g.Expect(warning).To(HaveKeyWithValue("error", "invalid package record"))
				g.Expect(warning).To(HaveKeyWithValue("package", p.Name+"@1 (type=deb)"))
			}
			g.Expect(decoder.Decode(new(json.RawMessage))).To(MatchError(io.EOF))
		})
	}
}

func TestUnsupportedOS_ContextEnds(t *testing.T) {
	g := NewWithT(t)
	packages, image, err := loadSBOM(ctx, writeTestSBOM(t))
	g.Expect(err).NotTo(HaveOccurred())
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	calls := 0
	lookups := &skippedLookups{
		scanProvider: &lookupHook{onLookup: func() error {
			calls++
			cancel()
			return errors.New("invalid package record")
		}},
		distribution: &distributionReader{},
		failures:     &readFailures{},
	}
	got, err := lookups.unsupportedOS(scanCtx, packages, image)
	g.Expect(err).To(MatchError(context.Canceled))
	g.Expect(got).To(BeEmpty())
	g.Expect(calls).To(Equal(1))
}

func TestScan_DatabaseFails(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)
	sbomPath := writeTestSBOM(t)
	var logs bytes.Buffer
	libraryLog.use(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { libraryLog.use(nil) })

	findings, err := engine.scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(findings).To(HaveLen(len(testFindings())))
	g.Expect(logs.String()).NotTo(ContainSubstring("matcher returned error"))

	// The file of the database is closed behind the back of the engine:
	// every lookup of the scans that follow fails. Grype logs a warning
	// for each package and returns no findings and no error.
	g.Expect(engine.database.open[dir].reader.Close()).To(Succeed())
	findings, err = engine.scan(ctx, sbomPath, dir)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the database: ")))
	g.Expect(err).To(MatchError(ContainSubstring("database is closed")))
	g.Expect(errors.Is(err, scanner.ErrInvalidSBOM)).To(BeFalse())
	g.Expect(findings).To(BeNil())

	// The warnings of Grype are in the log of the program.
	var warning map[string]any
	for line := range strings.Lines(logs.String()) {
		var fields map[string]any
		g.Expect(json.Unmarshal([]byte(line), &fields)).To(Succeed())
		if fields["msg"] == "matcher returned error" {
			warning = fields
		}
	}
	g.Expect(warning).To(HaveKeyWithValue("level", "WARN"))
	g.Expect(warning).To(HaveKeyWithValue("library", "grype"))
	g.Expect(warning).To(HaveKeyWithValue("error", ContainSubstring("database is closed")))
	g.Expect(warning).To(HaveKey("package"))

	// The build is opened again by the scan that follows its close, and
	// the failures of before are not held against that scan.
	g.Expect(engine.Database().Close(dir)).To(Succeed())
	findings, err = engine.scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(findings).To(HaveLen(len(testFindings())))
}

func TestSkippedLookups(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	build, err := engine.database.openBuild(download(t, engine))
	g.Expect(err).NotTo(HaveOccurred())

	// The provider of a scan has every method of the provider of Grype:
	// a matcher that looks for one of them finds it.
	lookups := build.providers.Get().(*skippedLookups)
	wrapped, wrapper := reflect.TypeOf(lookups.scanProvider), reflect.TypeOf(lookups)
	g.Expect(wrapped.NumMethod()).To(BeNumerically(">", 0))
	for method := range wrapped.Methods() {
		_, found := wrapper.MethodByName(method.Name)
		g.Expect(found).To(BeTrue(), "method %s of the provider of Grype", method.Name)
	}

	// A scan does not close the build.
	g.Expect(lookups.Close()).To(Succeed())
	_, err = build.reader.GetDBMetadata()
	g.Expect(err).NotTo(HaveOccurred())

	widget := grypepkg.Package{Name: "widget", Version: "1.0", Type: syftpkg.BinaryPkg}
	withoutProduct := cpe.Must("cpe:2.3:a:acme:*:1.0:*:*:*:*:*:*:*", cpe.DeclaredSource)
	tests := []struct {
		name string
		// criteria are the ones of a search that fails.
		criteria []vulnerability.Criteria
		// wantErr is in the error of the search.
		wantErr string
		// broken says whether a statement on the database failed first.
		broken bool
		// logged is the package of the warning, when there is one.
		logged string
	}{
		{
			name:     "search of a package",
			criteria: []vulnerability.Criteria{search.ByCPE(withoutProduct), search.WithPackage(widget)},
			wantErr:  "must specify product to search by CPE",
			logged:   "widget@1.0 (type=binary)",
		},
		{
			name: "search with criteria that contradict each other",
			criteria: []vulnerability.Criteria{
				search.ByPackageName("widget"), search.ByPackageName("gadget"), search.WithPackage(widget),
			},
			wantErr: "multiple conflicting criteria specified",
			logged:  "widget@1.0 (type=binary)",
		},
		{
			name: "search of a package with a purl",
			criteria: []vulnerability.Criteria{search.ByCPE(withoutProduct), search.WithPackage(grypepkg.Package{
				Name: "widget", Version: "1.0", PURL: "pkg:generic/widget@1.0",
			})},
			wantErr: "must specify product to search by CPE",
			logged:  "pkg:generic/widget@1.0",
		},
		{
			name:     "search that names no package",
			criteria: []vulnerability.Criteria{search.ByCPE(withoutProduct)},
			wantErr:  "must specify product to search by CPE",
			logged:   "unknown, searched does not match CPE: cpe:2.3:a:acme:*:1.0",
		},
		{
			name:     "search in a database that failed a read",
			criteria: []vulnerability.Criteria{search.ByCPE(withoutProduct), search.WithPackage(widget)},
			wantErr:  "must specify product to search by CPE",
			broken:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			var logs bytes.Buffer
			libraryLog.use(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { libraryLog.use(nil) })

			lookups.started = build.failures.count()
			if tt.broken {
				build.failures.record(errors.New("disk I/O error"))
			}
			// A search that works logs nothing.
			_, err := lookups.FindVulnerabilities(search.ByPackageName("openssl"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(logs.String()).To(BeEmpty())

			_, err = lookups.FindVulnerabilities(tt.criteria...)
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			if tt.logged == "" {
				g.Expect(logs.String()).To(BeEmpty())
				return
			}
			var line map[string]any
			g.Expect(json.Unmarshal(logs.Bytes(), &line)).To(Succeed())
			g.Expect(line).To(HaveKeyWithValue("level", "WARN"))
			g.Expect(line).To(HaveKeyWithValue("library", "grype"))
			g.Expect(line).To(HaveKeyWithValue("msg", "search returned error, the matcher skips the package"))
			g.Expect(line).To(HaveKeyWithValue("error", ContainSubstring(tt.wantErr)))
			g.Expect(line).To(HaveKeyWithValue("package", HavePrefix(tt.logged)))
		})
	}
}

func TestScan_DatabaseFailsQuietly(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)
	sbomPath := writeTestSBOM(t)
	var logs bytes.Buffer
	libraryLog.use(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { libraryLog.use(nil) })

	// A build that lost the table of the known-exploited list. Grype
	// drops the error of that lookup inside its provider, and returns
	// the findings without the data, with no error and no warning.
	build, err := sql.Open("sqlite", filepath.Join(dir, "6", v6.VulnerabilityDBFileName))
	g.Expect(err).NotTo(HaveOccurred())
	_, err = build.Exec("DROP TABLE known_exploited_vulnerability_handles")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(build.Close()).To(Succeed())

	findings, err := engine.scan(ctx, sbomPath, dir)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the database: ")))
	g.Expect(err).To(MatchError(ContainSubstring("no such table: known_exploited_vulnerability_handles")))
	g.Expect(findings).To(BeNil())
	g.Expect(logs.String()).NotTo(ContainSubstring("matcher returned error"))
}

func TestScan_PackageSkipped(t *testing.T) {
	skipped := syftpkg.Package{
		Name: "widget", Version: "1.0", Type: syftpkg.BinaryPkg,
		CPEs: []cpe.CPE{cpe.Must("cpe:2.3:a:acme:*:1.0:*:*:*:*:*:*:*", cpe.DeclaredSource)},
	}
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)
	var logs bytes.Buffer
	libraryLog.use(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { libraryLog.use(nil) })

	skipped.Locations = file.NewLocationSet(file.NewLocation("/opt/" + skipped.Name))
	skipped.SetID()
	s := testSBOM()
	s.Artifacts.Packages.Add(skipped)
	var encoded bytes.Buffer
	g.Expect(syftjson.NewFormatEncoder().Encode(&encoded, s)).To(Succeed())
	sbomPath := filepath.Join(t.TempDir(), "sbom.json")
	g.Expect(os.WriteFile(sbomPath, encoded.Bytes(), 0o644)).To(Succeed())

	// A statement on the database that failed before the scan
	// is not held against it.
	build, err := engine.database.openBuild(dir)
	g.Expect(err).NotTo(HaveOccurred())
	handle, ok := build.reader.(interface{ GetDB() *gorm.DB })
	g.Expect(ok).To(BeTrue())
	g.Expect(handle.GetDB().Exec("SELECT id FROM nowhere").Error).To(HaveOccurred())
	g.Expect(build.failures.count()).To(Equal(1))

	findings, err := engine.scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(rounded(findings)).To(Equal(testFindings()))
	g.Expect(build.failures.count()).To(Equal(1))

	// The warning names the package and the error.
	var warning map[string]any
	for line := range strings.Lines(logs.String()) {
		var fields map[string]any
		g.Expect(json.Unmarshal([]byte(line), &fields)).To(Succeed())
		if fields["msg"] == "search returned error, the matcher skips the package" {
			warning = fields
		}
	}
	g.Expect(warning).To(HaveKeyWithValue("level", "WARN"))
	g.Expect(warning).To(HaveKeyWithValue("error", ContainSubstring("must specify product to search by CPE")))
	g.Expect(warning).To(HaveKeyWithValue("package", ContainSubstring(skipped.Name)))
}

func TestAddMatchRecord(t *testing.T) {
	const id = "CVE-2099-0001"
	for _, tt := range []struct {
		name        string
		want, other vulnerability.Metadata
	}{
		{"link over empty", vulnerability.Metadata{DataSource: "b"}, vulnerability.Metadata{}},
		{"description over link", vulnerability.Metadata{DataSource: "b", Description: "text"}, vulnerability.Metadata{DataSource: "a"}},
		{"smaller link", vulnerability.Metadata{DataSource: "a", Description: "z"}, vulnerability.Metadata{DataSource: "b", Description: "a"}},
		{"smaller description", vulnerability.Metadata{DataSource: "b", Description: "a"}, vulnerability.Metadata{DataSource: "b", Description: "z"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			tt.other.Cvss = []vulnerability.Cvss{
				{Vector: criticalVector, Type: "Primary"},
				{Vector: availabilityVector, Source: "nvd@nist.gov", Type: "Secondary"},
			}
			matches := []match.Match{
				{Vulnerability: vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: id, Namespace: "one"}, Metadata: &tt.want}},
				{Vulnerability: vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: id, Namespace: "two"}, Metadata: &tt.other}},
			}
			for range 2 {
				byID := make(map[string]scanner.Vulnerability)
				candidates := make(map[string][]scanner.CVSSCandidate)
				for _, m := range matches {
					addMatchRecord(byID, candidates, m)
				}
				g.Expect(scanner.VulnerabilityList(byID, candidates)).To(Equal([]scanner.Vulnerability{{
					ID: id, CVSSVector: availabilityVector, CVSS: new(7.5), Description: tt.want.Description, URL: tt.want.DataSource,
				}}))
				slices.Reverse(matches)
			}
		})
	}
}

func TestFillFromNVD(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(built)
	engine := newTestEngine(p)
	build, err := engine.database.openBuild(download(t, engine))
	g.Expect(err).NotTo(HaveOccurred())
	db := build.reader.(databaseReader).GetDB()
	queries := 0
	g.Expect(db.Callback().Query().After("gorm:query").Register("test:count", func(*gorm.DB) { queries++ })).To(Succeed())

	findings := []scanner.Finding{{ID: "GHSA-no-cve"}, {ID: "GO-2099-0001", Aliases: []string{"GHSA-no-cve"}}}
	byID := make(map[string]scanner.Vulnerability)
	candidates := make(map[string][]scanner.CVSSCandidate)
	g.Expect(fillFromNVD(ctx, db, findings, byID, candidates)).To(Succeed())
	g.Expect(queries).To(BeZero())
	g.Expect(findings[0].Published).To(BeNil())
	g.Expect(findings[1].Published).To(BeNil())

	const cveCount = 901
	findings = []scanner.Finding{{ID: "GHSA-mini-0003-aaaa", Aliases: []string{"cve-2099-0003"}}}
	findings = slices.Grow(findings, 2*cveCount)
	for i := range cveCount {
		finding := scanner.Finding{ID: fmt.Sprintf("CVE-2099-%04d", i)}
		findings = append(findings, finding, finding)
	}
	for _, f := range findings {
		byID[f.ID] = scanner.Vulnerability{ID: f.ID}
	}
	g.Expect(fillFromNVD(ctx, db, findings, byID, candidates)).To(Succeed())
	g.Expect(queries).To(Equal(2))
	want := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	for _, f := range findings {
		if f.ID == "GHSA-mini-0003-aaaa" || f.ID == "CVE-2099-0003" {
			g.Expect(f.Published).To(HaveValue(Equal(want)))
			g.Expect(byID[f.ID].Description).To(Equal("NVD description for 3"))
		}
	}
}

func TestFillFromNVDAdvisoryVectors(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(built)
	engine := newTestEngine(p)
	build, err := engine.database.openBuild(download(t, engine))
	g.Expect(err).NotTo(HaveOccurred())
	db := build.reader.(databaseReader).GetDB()

	const cve = "CVE-2099-0001"
	const cnaOnly = "CVE-2099-0002"
	const advisory = "GHSA-multi"
	for _, tt := range []struct {
		name        string
		findings    []scanner.Finding
		want        string
		score       float64
		description string
	}{
		{"CVE ID takes precedence over aliases", []scanner.Finding{{ID: cve, Aliases: []string{cnaOnly}}}, availabilityVector, 7.5, "NVD description for 1"},
		{"primary CNA competes with advisory", []scanner.Finding{{ID: cnaOnly}}, criticalVector, 9.8, "NVD description for 2"},
		{"single CVE among aliases", []scanner.Finding{{ID: advisory, Aliases: []string{"ALIAS", cve}}}, availabilityVector, 7.5, "NVD description for 1"},
		{"two CVE aliases", []scanner.Finding{{ID: advisory, Aliases: []string{cve, cnaOnly}}}, criticalVector, 9.8, "NVD description for 1"},
		{"two CVE aliases across matches, NVD vector first", []scanner.Finding{
			{ID: advisory, Aliases: []string{cve}}, {ID: advisory, Aliases: []string{cnaOnly}},
		}, criticalVector, 9.8, "NVD description for 1"},
		{"two CVE aliases across matches, NVD vector last", []scanner.Finding{
			{ID: advisory, Aliases: []string{cnaOnly}}, {ID: advisory, Aliases: []string{cve}},
		}, criticalVector, 9.8, "NVD description for 2"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			id := tt.findings[0].ID
			byID := map[string]scanner.Vulnerability{id: {ID: id}}
			candidates := map[string][]scanner.CVSSCandidate{id: {{Vector: criticalVector}}}
			g.Expect(fillFromNVD(ctx, db, tt.findings, byID, candidates)).To(Succeed())
			g.Expect(tt.findings[0].Published).NotTo(BeNil())
			v := scanner.VulnerabilityList(byID, candidates)[0]
			g.Expect(v.CVSSVector).To(Equal(tt.want))
			g.Expect(v.CVSS).To(HaveValue(Equal(tt.score)))
			g.Expect(v.Description).To(Equal(tt.description))
		})
	}
}

// nvdTestDB writes the NVD handles to a temporary Grype database.
func nvdTestDB(t *testing.T, handles ...*v6.VulnerabilityHandle) *gorm.DB {
	t.Helper()
	g := NewWithT(t)
	w, err := v6.NewWriter(v6.Config{DBDirPath: t.TempDir(), CacheSizeKiB: 4096})
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(func() { g.Expect(w.Close()).To(Succeed()) })
	g.Expect(w.AddVulnerabilities(handles...)).To(Succeed())
	return w.(databaseReader).GetDB()
}

func TestFillFromNVDInvalidSeverity(t *testing.T) {
	g := NewWithT(t)
	const id = "CVE-2099-0001"
	published := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	db := nvdTestDB(t, &v6.VulnerabilityHandle{
		Name: id, Provider: &v6.Provider{ID: "nvd"}, PublishedDate: &published,
		BlobValue: &v6.VulnerabilityBlob{ID: id, Description: "NVD description", Severities: []v6.Severity{
			cvss31("cna@example.org", 1, ""), cvss31("nvd@nist.gov", 2, availabilityVector),
		}},
	})
	findings := []scanner.Finding{{ID: id}}
	byID := map[string]scanner.Vulnerability{id: {ID: id}}
	candidates := make(map[string][]scanner.CVSSCandidate)
	g.Expect(fillFromNVD(ctx, db, findings, byID, candidates)).To(Succeed())
	g.Expect(findings[0].Published).To(HaveValue(Equal(published)))
	g.Expect(scanner.VulnerabilityList(byID, candidates)).To(Equal([]scanner.Vulnerability{{
		ID: id, Description: "NVD description", CVSSVector: availabilityVector, CVSS: new(7.5),
	}}))
}

func TestFillFromNVDDuplicateHandles(t *testing.T) {
	const id = "CVE-2099-0001"
	early := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	late := early.Add(time.Hour)
	for _, order := range []string{"early first", "late first"} {
		t.Run(order, func(t *testing.T) {
			g := NewWithT(t)
			nvd := &v6.Provider{ID: "nvd"}
			handles := []*v6.VulnerabilityHandle{
				{Name: id, Provider: nvd, PublishedDate: &early, BlobValue: &v6.VulnerabilityBlob{
					ID: id, Description: "Zulu", Severities: []v6.Severity{cvss31("nvd@nist.gov", 1, availabilityVector)},
				}},
				{Name: id, Provider: nvd, PublishedDate: &late, BlobValue: &v6.VulnerabilityBlob{
					ID: id, Description: "Alpha", Severities: []v6.Severity{cvss31("cna@example.org", 1, criticalVector)},
				}},
			}
			if order == "late first" {
				slices.Reverse(handles)
			}
			db := nvdTestDB(t, handles...)

			findings := []scanner.Finding{{ID: id}}
			byID := map[string]scanner.Vulnerability{id: {ID: id}}
			candidates := make(map[string][]scanner.CVSSCandidate)
			g.Expect(fillFromNVD(ctx, db, findings, byID, candidates)).To(Succeed())
			g.Expect(findings[0].Published).To(HaveValue(Equal(early)))
			g.Expect(scanner.VulnerabilityList(byID, candidates)).To(Equal([]scanner.Vulnerability{{
				ID: id, Description: "Alpha", CVSSVector: availabilityVector, CVSS: new(7.5),
			}}))
		})
	}
}

func TestToFinding(t *testing.T) {
	g := NewWithT(t)

	// A match without the metadata of its record, of a package that
	// Syft found nowhere and gave no package URL.
	finding := toFinding(match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2099-0100"},
			Fix:       vulnerability.Fix{State: vulnerability.FixState("not-affected")},
		},
		Package: grypepkg.Package{Name: "busybox", Version: "1.37.0"},
	})
	g.Expect(finding).To(Equal(scanner.Finding{
		ID:       "CVE-2099-0100",
		Severity: fluxcdv1.SeverityUnknown,
		State:    scanner.FixStateUnknown,
		Package:  "busybox",
		Version:  "1.37.0",
	}))
	g.Expect(finding.Validate()).To(Succeed())
}

func TestAliases(t *testing.T) {
	reference := func(id string) vulnerability.Reference {
		return vulnerability.Reference{ID: id, Namespace: "nvd:cpe"}
	}
	tests := []struct {
		name    string
		id      string
		related []vulnerability.Reference
		want    []string
	}{
		{name: "none", id: "CVE-2099-0001"},
		{name: "only itself", id: "CVE-2099-0001", related: []vulnerability.Reference{reference("CVE-2099-0001")}},
		{name: "itself in another case", id: "GHSA-mini-0003-aaaa", related: []vulnerability.Reference{reference("ghsa-mini-0003-aaaa")}},
		{
			name:    "sorted, without duplicates and empty IDs",
			id:      "GHSA-mini-0003-aaaa",
			related: []vulnerability.Reference{reference("GO-2099-0003"), reference("CVE-2099-0003"), reference(""), reference("GO-2099-0003")},
			want:    []string{"CVE-2099-0003", "GO-2099-0003"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(aliases(vulnerability.Vulnerability{
				ID:                     tt.id,
				RelatedVulnerabilities: tt.related,
			})).To(Equal(tt.want))
		})
	}
}

func TestPURLType(t *testing.T) {
	tests := []struct {
		purl string
		want string
	}{
		{purl: "pkg:deb/debian/openssl@3.5.0-1?arch=arm64&distro=debian-13", want: "deb"},
		{purl: "pkg:golang/golang.org/x/net@v0.10.0", want: "golang"},
		{purl: "pkg:Maven/org.apache.logging.log4j/log4j-core@2.14.1", want: "maven"},
		{purl: "pkg://rpm/redhat/openssl@3.5.1", want: "rpm"},
		{purl: "", want: ""},
		{purl: "openssl", want: ""},
		{purl: "pkg:deb", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.purl, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(purlType(tt.purl)).To(Equal(tt.want))
		})
	}
}

func TestLocation(t *testing.T) {
	primary := func(path string) file.Location {
		return file.NewLocation(path).WithAnnotation(syftpkg.EvidenceAnnotationKey, syftpkg.PrimaryEvidenceAnnotation)
	}
	supporting := func(path string) file.Location {
		return file.NewLocation(path).WithAnnotation(syftpkg.EvidenceAnnotationKey, syftpkg.SupportingEvidenceAnnotation)
	}
	tests := []struct {
		name      string
		locations []file.Location
		want      string
	}{
		{name: "none"},
		{name: "one", locations: []file.Location{file.NewLocation("/app")}, want: "/app"},
		{
			name:      "the primary evidence, not the first path",
			locations: []file.Location{supporting("/var/lib/dpkg/info/openssl.md5sums"), primary("/var/lib/dpkg/status")},
			want:      "/var/lib/dpkg/status",
		},
		{
			name:      "the first of two primary files",
			locations: []file.Location{primary("/usr/bin/b"), primary("/usr/bin/a")},
			want:      "/usr/bin/a",
		},
		{
			name:      "the first path when none is marked",
			locations: []file.Location{file.NewLocation("/opt/b.jar"), file.NewLocation("/opt/a.jar")},
			want:      "/opt/a.jar",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(location(file.NewLocationSet(tt.locations...))).To(Equal(tt.want))
		})
	}
}
