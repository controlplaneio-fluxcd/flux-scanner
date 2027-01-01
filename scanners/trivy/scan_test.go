// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	trivydb "github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/metadata"
	dbtypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/bucket"
	oval "github.com/aquasecurity/trivy-db/pkg/vulnsrc/redhat-oval"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
	. "github.com/onsi/gomega"
	"github.com/package-url/packageurl-go"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// sbomOf reads a mounted image and returns the file
// of the SBOM that the engine makes without Java lookups.
func sbomOf(t *testing.T, engine *Engine, root string) string {
	t.Helper()
	req := newRequest(t, root, linuxAMD64)
	if err := engine.CreateSBOM(ctx, req); err != nil {
		t.Fatal(err)
	}
	return req.Output
}

// beforeEndOfLife is a time at which the Alpine release of the test
// images gets security updates, and afterEndOfLife one at which it does
// not: Trivy has 2026-04-01 as the end of life of Alpine 3.20.
var (
	beforeEndOfLife = time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	afterEndOfLife  = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
)

// at returns a clock that stands still.
func at(now time.Time) func() time.Time {
	return func() time.Time { return now }
}

// The SBOM of an image, made by the engine, is scanned by the scan
// process of the program against the test database. Every field of every
// finding is compared.
func TestScan(t *testing.T) {
	const zlibPURL = "pkg:deb/debian/zlib1g@1.3.dfsg%2Breally1.3.1-1?arch=amd64&distro=debian-13.1&epoch=1"
	zlib := func(id string, severity fluxcdv1.Severity, state scanner.FixState) scanner.Finding {
		return scanner.Finding{
			ID:       id,
			Severity: severity,
			State:    state,
			Package:  "zlib1g",
			Version:  zlibVersion,
			PURL:     zlibPURL,
			Type:     "deb",
		}
	}
	fixed := zlib("CVE-2099-0001", fluxcdv1.SeverityMedium, scanner.FixStateFixed)
	fixed.Aliases = []string{"DSA-9999-1"}
	fixed.Fix = []string{"1:1.3.dfsg+really1.3.1-2"}
	fixed.Published = new(time.Date(2026, 12, 21, 17, 30, 0, 0, time.UTC))
	musl := func(fix string) scanner.Finding {
		return scanner.Finding{
			ID:       "CVE-2099-0020",
			Severity: fluxcdv1.SeverityHigh,
			State:    scanner.FixStateFixed,
			Package:  "musl",
			Version:  muslVersion,
			Fix:      []string{fix},
			PURL:     muslPURL,
			Type:     "apk",
		}
	}

	tests := []struct {
		name  string
		image func(t *testing.T) string
		want  []scanner.Finding
	}{
		{
			name:  "OS packages and a Go program",
			image: func(t *testing.T) string { return debianImage(t, linuxAMD64) },
			want: []scanner.Finding{
				// The severity is the one of Debian, not the one of NVD.
				fixed,
				// The severity is the one of the advisory.
				zlib("CVE-2099-0002", fluxcdv1.SeverityLow, scanner.FixStateWontFix),
				// The database has no details of it, so no severity.
				zlib("CVE-2099-0004", fluxcdv1.SeverityUnknown, scanner.FixStateNotFixed),
				// CVE-2099-0005 has the status not_affected, and
				// CVE-2099-0008 is fixed in an older version.
				zlib("CVE-2099-0006", fluxcdv1.SeverityHigh, scanner.FixStateUnknown),
				zlib("CVE-2099-0007", fluxcdv1.SeverityMedium, scanner.FixStateWontFix),
				{
					ID:        "CVE-2099-0003",
					Aliases:   []string{"GHSA-xxxx-yyyy-zzzz"},
					Severity:  fluxcdv1.SeverityCritical,
					State:     scanner.FixStateFixed,
					Package:   "example.com/flux/widget",
					Version:   "v1.2.0",
					Fix:       []string{"1.2.3", "2.0.1"},
					PURL:      "pkg:golang/example.com/flux/widget@v1.2.0",
					Type:      "golang",
					Location:  widgetBinary,
					Published: new(time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)),
				},
			},
		},
		{
			name: "an image with no packages",
			image: func(t *testing.T) string {
				return imageRoot(t, file{"etc/hostname", []byte("empty\n")})
			},
			want: []scanner.Finding{},
		},
		{
			name:  "Alpine with the package repositories of its release",
			image: func(t *testing.T) string { return alpineImage(t, "v3.20") },
			want:  []scanner.Finding{musl(alpine320Fix)},
		},
		{
			name:  "Alpine with no package repositories",
			image: func(t *testing.T) string { return alpineImage(t, "") },
			want:  []scanner.Finding{musl(alpine320Fix)},
		},
		{
			// The advisories are the ones of the release of the package
			// repositories, as they are when Trivy scans the image.
			name:  "Alpine with the package repositories of a newer release",
			image: func(t *testing.T) string { return alpineImage(t, "v3.21") },
			want:  []scanner.Finding{musl(alpine321Fix)},
		},
	}
	database := newDatabase(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{Now: at(beforeEndOfLife)})
			sbom := sbomOf(t, engine, tt.image(t))

			scanned, err := engine.Scan(ctx, sbom, database)

			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(scanned.Findings).ToNot(BeNil())
			g.Expect(scanned.Findings).To(ConsistOf(tt.want))
			g.Expect(scanned.UnsupportedOS).To(BeEmpty())
			for _, finding := range scanned.Findings {
				g.Expect(finding.Validate()).To(Succeed())
			}
		})
	}
}

func TestScan_KernelHeaders(t *testing.T) {
	const id = "CVE-2099-0001"
	pkg := func(name, source, version string) ftypes.Package {
		return ftypes.Package{Name: name, SrcName: source, Version: version, SrcVersion: version}
	}
	tests := []struct {
		system   ftypes.OS
		bucket   string
		packages []ftypes.Package
		want     []string
	}{
		{
			system: ftypes.OS{Family: ftypes.Debian, Name: "13.1"},
			bucket: debianBucket,
			packages: []ftypes.Package{
				pkg("linux-libc-dev", "linux", "1"),
				pkg("linux-libc-dev", "linux-tools", "2"),
				pkg("linux-headers-amd64", "linux", "1"),
				pkg("linux-cloud-headers-amd64", "linux-cloud", "1"),
				pkg("linux-kbuild-6.1", "linux-stable", "1"),
				pkg("linux-firmware", "linux", "1"),
				pkg("kernel-headers", "kernel", "1"),
				pkg("my-linux-headers-amd64", "linux", "1"),
				pkg("linux-kbuild-6.2", "my-linux", "1"),
			},
			want: []string{"linux-libc-dev@2", "linux-firmware@1", "kernel-headers@1",
				"my-linux-headers-amd64@1", "linux-kbuild-6.2@1"},
		},
		{
			system: ftypes.OS{Family: ftypes.Ubuntu, Name: "22.04"},
			bucket: "ubuntu 22.04",
			packages: []ftypes.Package{
				pkg("linux-hwe-6.8-headers-6.8.0-40", "linux-hwe-6.8", "1"),
				pkg("linux-modules-6.8.0-40-generic", "linux-hwe-6.8", "1"),
			},
			want: []string{"linux-modules-6.8.0-40-generic@1"},
		},
		{
			system: ftypes.OS{Family: ftypes.Azure, Name: "3.0"},
			bucket: "Azure Linux 3.0",
			packages: []ftypes.Package{
				pkg("kernel-headers", "kernel", "1"),
				pkg("kernel-headers", "kernel-tools", "2"),
				pkg("linux-libc-dev", "linux", "1"),
				pkg("kernel", "kernel", "1"),
			},
			want: []string{"kernel-headers@2", "linux-libc-dev@1", "kernel@1"},
		},
		{
			system: ftypes.OS{Family: ftypes.RedHat, Name: "9.4"},
			bucket: bucket.NewRedHat("").Name(),
			packages: []ftypes.Package{
				pkg("kernel-headers", "kernel", "1"),
				pkg("kernel-headers", "kernel-tools", "2"),
				pkg("kernel-core", "kernel", "1"),
			},
			want: []string{"kernel-headers@2", "kernel-core@1"},
		},
	}
	for _, tt := range tests {
		t.Run(string(tt.system.Family), func(t *testing.T) {
			g := NewWithT(t)
			logger, records := newLog(t)
			engine := newEngine(t, Options{Logger: logger, Now: at(beforeEndOfLife)})
			database := newDatabase(t)
			if tt.system.Family == ftypes.RedHat {
				putRedHatMappings(t, database, map[string][]int{"rhel-9-for-x86_64-baseos-rpms": {9}}, nil)
				advisory := &oval.Advisory{Entries: []oval.Entry{{
					AffectedCPEIndices: []int{9}, FixedVersion: "3", Cves: []oval.CveEntry{{Severity: dbtypes.SeverityHigh}},
				}}}
				for _, name := range []string{"kernel-headers", "kernel-core"} {
					putAdvisory(t, database, tt.bucket, name, id, advisory)
				}
				_, err := engine.Database().Check(ctx, database)
				g.Expect(err).ToNot(HaveOccurred())
			} else {
				for _, p := range tt.packages {
					putAdvisory(t, database, tt.bucket, p.SrcName, id, &dbtypes.Advisory{FixedVersion: "3"})
				}
			}
			if tt.system.Family == ftypes.Debian {
				// This advisory has details, but affects only a dropped header package.
				putAdvisory(t, database, tt.bucket, "linux-cloud", "CVE-2099-0003", &dbtypes.Advisory{FixedVersion: "3"})
				// A missing detail would log a warning if Trivy looked it up for the headers.
				putAdvisory(t, database, tt.bucket, "linux-cloud", "CVE-2099-0004", &dbtypes.Advisory{FixedVersion: "3"})
			}
			sbom := newSBOMDocument(t, tt.system, tt.packages...).write(t)

			scanned, err := engine.Scan(ctx, sbom, database)

			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(scanned.UnsupportedOS).To(BeEmpty())
			var got []string
			for _, f := range scanned.Findings {
				g.Expect(f.ID).To(Equal(id))
				got = append(got, f.Package+"@"+f.Version)
			}
			g.Expect(got).To(ConsistOf(tt.want))
			g.Expect(scanned.Vulnerabilities).To(Equal([]scanner.Vulnerability{{
				ID: id, Title: "zlib: test overflow", Description: "The test decoder overflows.",
				URL: "https://avd.aquasec.com/nvd/cve-2099-0001",
			}}))
			g.Expect(records()).To(BeEmpty())
		})
	}
}

func TestScan_KernelHeadersFromDpkg(t *testing.T) {
	g := NewWithT(t)
	engine := newEngine(t, Options{Now: at(beforeEndOfLife)})
	status := debianPackage("linux-libc-dev", "linux", "1", "amd64") +
		debianPackage("linux-image-6.12-amd64", "linux", "1", "amd64")
	sbom := sbomOf(t, engine, imageRoot(t,
		file{"etc/debian_version", []byte("13.1\n")},
		file{"var/lib/dpkg/status", []byte(status)}))
	decoded, err := readSBOM(ctx, sbom)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(decoded.Packages).To(HaveLen(1))
	g.Expect(decoded.Packages[0].Packages).To(ContainElement(And(
		HaveField("Name", "linux-libc-dev"), HaveField("SrcName", "linux"))))

	database := newDatabase(t)
	putAdvisory(t, database, debianBucket, "linux", "CVE-2099-0001", &dbtypes.Advisory{FixedVersion: "3"})
	scanned, err := engine.Scan(ctx, sbom, database)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(scanned.Findings).To(ConsistOf(HaveField("Package", "linux-image-6.12-amd64")))
}

// A distribution that is past its end of life is one finding, the first.
// The time it is past is the one of the clock of the engine.
func TestScan_EndOfLife(t *testing.T) {
	endOfLife := scanner.Finding{
		ID:       scanner.EndOfLifeID,
		Severity: fluxcdv1.SeverityCritical,
		State:    scanner.FixStateWontFix,
		Package:  "alpine",
		Version:  "3.20.3",
	}
	tests := []struct {
		name  string
		now   time.Time
		image func(t *testing.T) string
		// want says that the scan has the finding.
		want bool
		// others is the number of the other findings.
		others int
		// unsupported is the name of a distribution without advisories.
		unsupported string
		date        string
	}{
		{
			name:   "a release that gets security updates",
			date:   "2026-04-01",
			now:    beforeEndOfLife,
			image:  func(t *testing.T) string { return alpineImage(t, "v3.20") },
			others: 1,
		},
		{
			name:   "a release past its end of life",
			date:   "2026-04-01",
			now:    afterEndOfLife,
			image:  func(t *testing.T) string { return alpineImage(t, "v3.20") },
			want:   true,
			others: 1,
		},
		{
			// The release of the image counts, not the one of its
			// package repositories, which the test database has no
			// advisories for.
			name:        "a release past its end of life with the package repositories of edge",
			date:        "2026-04-01",
			now:         afterEndOfLife,
			image:       func(t *testing.T) string { return alpineImage(t, "edge") },
			want:        true,
			unsupported: "alpine edge",
		},
		{
			name:   "a release whose end of life Trivy does not know of",
			now:    afterEndOfLife,
			image:  func(t *testing.T) string { return debianImage(t, linuxAMD64) },
			others: 6,
		},
		{
			name: "an image with no packages",
			now:  afterEndOfLife,
			image: func(t *testing.T) string {
				return imageRoot(t, file{"etc/hostname", []byte("empty\n")})
			},
		},
	}
	database := newDatabase(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{Now: at(tt.now)})
			sbom := sbomOf(t, engine, tt.image(t))

			scanned, err := engine.Scan(ctx, sbom, database)

			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(scanned.UnsupportedOS).To(Equal(tt.unsupported))
			g.Expect(scanned.DistributionEOL).To(Equal(tt.date))
			if !tt.want {
				g.Expect(scanned.Findings).To(HaveLen(tt.others))
				g.Expect(scanned.Findings).ToNot(ContainElement(HaveField("ID", scanner.EndOfLifeID)))
				return
			}
			g.Expect(scanned.Findings).To(HaveLen(tt.others + 1))
			g.Expect(scanned.Findings[0]).To(Equal(endOfLife))
			g.Expect(scanned.Distribution).To(Equal("alpine 3.20.3"))
			g.Expect(scanned.Findings[0].Validate()).To(Succeed())
			g.Expect(scanned.Findings[1:]).ToNot(ContainElement(HaveField("ID", scanner.EndOfLifeID)))
		})
	}
}

func TestScan_UbuntuEndOfLife(t *testing.T) {
	const esmAdvisory = "CVE-2099-0001"
	database := newDatabase(t)
	putAdvisory(t, database, bucket.NewUbuntu("20.04-ESM").Name(), "flux-pkg", esmAdvisory, &dbtypes.Advisory{FixedVersion: "2"})
	endOfLife := scanner.EndOfLifeFinding("ubuntu", "20.04")
	esmFinding := HaveField("ID", esmAdvisory)
	afterESM := time.Date(2030, 5, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name     string
		version  string
		extended bool
		now      time.Time
		date     string
		findings []any
	}{
		{"plain", "1.0-1", false, afterEndOfLife, "2025-05-31", []any{endOfLife}},
		{"ESM attached", "1.0-1", true, afterEndOfLife, "2030-04-30", []any{esmFinding}},
		{"ESM expired", "1.0-1", true, afterESM, "2030-04-30", []any{endOfLife, esmFinding}},
		{"Root.io package", "1.0-1.root.io.1", false, afterEndOfLife, "", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{Now: at(tt.now)})
			root := imageRoot(t,
				file{"etc/lsb-release", []byte("DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=20.04\n")},
				file{"var/lib/dpkg/status", []byte(debianPackage("flux-pkg", "flux-pkg", tt.version, "amd64"))},
			)
			if tt.extended {
				writeFiles(t, root, file{"var/lib/ubuntu-advantage/status.json", []byte(`{"services":[{"name":"esm-infra","status":"enabled"}]}`)})
			}
			sbom := sbomOf(t, engine, root)
			for _, c := range componentsOf(t, sbom) {
				value, found := c.property(extendedProperty)
				if tt.extended && c.Type == "operating-system" {
					g.Expect(value).To(Equal("true"))
				} else {
					g.Expect(found).To(BeFalse())
				}
			}

			scanned, err := engine.Scan(ctx, sbom, database)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(scanned.Distribution).To(Equal("ubuntu 20.04"))
			g.Expect(scanned.DistributionEOL).To(Equal(tt.date))
			g.Expect(scanned.Findings).To(HaveExactElements(tt.findings...))
		})
	}
}

// Trivy has no advisories for the packages of a distribution that it has
// no detector for. It reports nothing for them, and the scan names the
// distribution. It names it too when the database has no advisories for
// it: TestScan_Advisories has every distribution.
func TestScan_UnsupportedOS(t *testing.T) {
	widget, err := widgetProgram()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		// image is the image whose SBOM is scanned, or sbom the SBOM.
		image        func(t *testing.T) string
		sbom         func(t *testing.T) string
		want         string
		distribution string
		// findings is the number of findings of the scan.
		findings int
	}{
		{
			name:         "a distribution that Trivy has no advisories for",
			image:        fedoraImage,
			want:         "fedora 40",
			distribution: "fedora 40",
		},
		{
			name: "package namespace differs from the family, with no findings",
			sbom: func(t *testing.T) string {
				return newSBOMDocument(t, ftypes.OS{Family: ftypes.SLES, Name: "99"}, rpmPackage).write(t)
			},
			want:         "sles 99",
			distribution: "suse 99",
		},
		{
			name: "packages of a distribution that the image does not name",
			image: func(t *testing.T) string {
				return imageRoot(t,
					file{"var/lib/dpkg/status", []byte(debianPackage("zlib1g", "zlib", zlibVersion, "amd64"))},
					file{widgetBinary, widget})
			},
			want: "unknown",
			// The Go program is scanned as in any image.
			findings: 1,
		},
		{
			// With no package of a distribution, an image is not
			// unsupported, whatever the SBOM says of its distribution.
			name: "a distribution that the SBOM does not name, with no packages",
			sbom: func(t *testing.T) string {
				return newSBOMDocument(t, ftypes.OS{Family: unknownFamily}).write(t)
			},
		},
		{
			name: "a distribution that Trivy has no advisories for, with no packages",
			sbom: func(t *testing.T) string {
				return newSBOMDocument(t, ftypes.OS{Family: ftypes.Fedora, Name: "40"}).write(t)
			},
			distribution: "fedora 40",
		},
		{
			name: "a distribution with no packages",
			image: func(t *testing.T) string {
				return imageRoot(t,
					file{"etc/fedora-release", []byte("Fedora release 40 (Forty)\n")},
					file{widgetBinary, widget})
			},
			distribution: "fedora 40",
			findings:     1,
		},
		{
			name: "no distribution and no packages of one",
			image: func(t *testing.T) string {
				return imageRoot(t, file{widgetBinary, widget})
			},
			findings: 1,
		},
	}
	database := newDatabase(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{Now: at(beforeEndOfLife)})
			var sbom string
			if tt.sbom != nil {
				sbom = tt.sbom(t)
			} else {
				sbom = sbomOf(t, engine, tt.image(t))
			}

			scanned, err := engine.Scan(ctx, sbom, database)

			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(scanned.UnsupportedOS).To(Equal(tt.want))
			g.Expect(scanned.Distribution).To(Equal(tt.distribution))
			g.Expect(scanned.DistributionEOL).To(BeEmpty())
			g.Expect(scanned.Findings).To(HaveLen(tt.findings))
			// No finding is of a package of the distribution.
			if tt.want != "" && tt.findings > 0 {
				g.Expect(scanned.Findings).To(HaveEach(HaveField("Type", "golang")))
			}
		})
	}
}

// noPackagesWarning is what Trivy warns of an image that has a
// distribution and no package of it.
const noPackagesWarning = "No OS package is detected. Make sure you haven't deleted any files that contain information about the installed packages."

// Scan warnings share one record with the image key. Hints and end-of-life notices are omitted.
func TestScan_Warnings(t *testing.T) {
	key := scanner.ImageKey{Digest: "sha256:" + string(bytes.Repeat([]byte("ab"), 32)), Platform: linuxAMD64}
	tests := []struct {
		name string
		// now is the time of the scan, beforeEndOfLife when not set.
		now   time.Time
		image func(t *testing.T) string
		// made is what Trivy warns about while the SBOM is made.
		made []string
		// want is the warning of Trivy, empty when it has none.
		want string
	}{
		{
			name:  "a scan that Trivy warns about",
			image: func(t *testing.T) string { return alpineImage(t, "v3.21") },
			want:  `Mixing Alpine versions is unsupported os="3.20" repository="3.21"`,
		},
		{
			name:  "a distribution that Trivy has no advisories for",
			image: fedoraImage,
			want:  `Unsupported os family="fedora"`,
		},
		{
			name:  "a scan that Trivy does not warn about",
			image: func(t *testing.T) string { return alpineImage(t, "v3.20") },
		},
		{
			// Trivy says once in a process that it takes severities
			// from other vendors, when a vulnerability has none of the
			// vendor of the package, as some of the Debian image. That
			// is left out. One of them has no details in the database,
			// which Trivy warns about.
			name:  "a scan with a hint of Trivy",
			image: func(t *testing.T) string { return debianImage(t, linuxAMD64) },
			want:  `Unable to get vulnerability details (CVE may be rejected) err="failed to get vulnerability: no vulnerability details"`,
		},
		{
			name:  "a release past its end of life",
			now:   afterEndOfLife,
			image: func(t *testing.T) string { return alpineImage(t, "v3.20") },
		},
		{
			// Trivy adds where the files of the packages would be,
			// when the SBOM is made and when it is scanned.
			name: "a distribution with no packages",
			image: func(t *testing.T) string {
				return imageRoot(t, file{"etc/alpine-release", []byte("3.20.3\n")})
			},
			made: []string{noPackagesWarning},
			want: noPackagesWarning,
		},
	}
	database := newDatabase(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			logger, records := newLog(t)
			if tt.now.IsZero() {
				tt.now = beforeEndOfLife
			}
			engine := newEngine(t, Options{Logger: logger, Now: at(tt.now)})
			sbom := sbomOf(t, engine, tt.image(t))
			creation := records()
			made := make([]string, 0, len(creation))
			for _, record := range creation {
				g.Expect(record.Level).To(Equal("WARN"))
				made = append(made, record.Msg)
			}
			g.Expect(made).To(HaveExactElements(tt.made))

			_, err := engine.Scan(scanner.WithImageKey(ctx, key), sbom, database)

			g.Expect(err).ToNot(HaveOccurred())
			scan := records()[len(made):]
			if tt.want == "" {
				g.Expect(scan).To(BeEmpty())
				return
			}
			g.Expect(scan).To(Equal([]logRecord{{
				Level:    "WARN",
				Msg:      "trivy warned during the scan",
				Key:      key.String(),
				Warnings: []string{tt.want},
			}}))
		})
	}
}

// Scans on two builds of the database run at the same time: each scan
// has a process of its own, so each has the one handle of trivy-db.
func TestScan_TwoDatabases(t *testing.T) {
	g := NewWithT(t)
	engine := newEngine(t, Options{})
	sbom := sbomOf(t, engine, debianImage(t, linuxAMD64))
	full := newDatabase(t)
	// A build with no advisory for the packages of the image.
	other := t.TempDir()
	writeDatabase(t, other, metadataTime)
	clearBucket(t, other, debianBucket)

	type result struct {
		scanned scanner.EngineScan
		err     error
	}
	results := make(chan result, 8)
	for i := range cap(results) {
		database := full
		if i%2 == 1 {
			database = other
		}
		go func() {
			scanned, err := engine.Scan(ctx, sbom, database)
			results <- result{scanned, err}
		}()
	}

	// The build without the advisories of Debian names the distribution.
	type outcome struct {
		findings    int
		unsupported string
	}
	counts := map[outcome]int{}
	for range cap(results) {
		r := <-results
		g.Expect(r.err).ToNot(HaveOccurred())
		counts[outcome{len(r.scanned.Findings), r.scanned.UnsupportedOS}]++
	}
	g.Expect(counts).To(Equal(map[outcome]int{{6, ""}: 4, {1, "debian 13.1"}: 4}))
}

func TestScan_Errors(t *testing.T) {
	engine := newEngine(t, Options{})
	sbom := sbomOf(t, engine, debianImage(t, linuxAMD64))
	database := newDatabase(t)
	write := func(content string) string {
		path := filepath.Join(t.TempDir(), "sbom.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	noFile := t.TempDir()
	writeDatabase(t, noFile, metadataTime)
	if err := os.Remove(trivydb.Path(noFile)); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		options  Options
		sbom     string
		database string
		// invalid says that the error is scanner.ErrInvalidSBOM.
		invalid bool
		wantErr string
	}{
		{
			name:     "an SBOM that is not JSON",
			sbom:     write("not an SBOM"),
			database: database,
			invalid:  true,
			wantErr:  "the SBOM is not CycloneDX JSON as Trivy writes it",
		},
		{
			name:     "an SBOM in another format",
			sbom:     write(`{"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "image", "packages": []}`),
			database: database,
			invalid:  true,
			wantErr:  `its format is "spdx-json"`,
		},
		{
			name:     "CycloneDX that cannot be decoded",
			sbom:     write(`{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": "none"}`),
			database: database,
			invalid:  true,
			wantErr:  "the SBOM is not CycloneDX JSON",
		},
		{
			// Trivy would scan it with one of the two, and not with the
			// same one every time.
			name: "an SBOM with two operating systems",
			sbom: newSBOMDocument(t, ftypes.OS{Family: ftypes.Alpine, Name: "3.20.3"}, apkPackage).
				addSystem("second", "debian", "13.1").write(t),
			database: database,
			invalid:  true,
			wantErr:  "the SBOM is not CycloneDX JSON as Trivy writes it: it has 2 operating system components and not one",
		},
		{
			name:     "an SBOM that is missing",
			sbom:     filepath.Join(t.TempDir(), "none.json"),
			database: database,
			wantErr:  "failed to open the SBOM",
		},
		{
			// The file could not be read: nothing says that the SBOM in
			// it is at fault.
			name:     "an SBOM that cannot be read",
			sbom:     t.TempDir(),
			database: database,
			wantErr:  "failed to read the SBOM",
		},
		{
			name:     "a database directory without the database file",
			sbom:     sbom,
			database: noFile,
			wantErr:  "the vulnerability database is missing",
		},
		{
			name:     "findings over the limit of the output",
			options:  Options{MaxScanOutput: 64},
			sbom:     sbom,
			database: database,
			wantErr:  "the output of the process is over the limit of 64 bytes",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, tt.options)

			scanned, err := engine.Scan(ctx, tt.sbom, tt.database)

			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			g.Expect(errors.Is(err, scanner.ErrInvalidSBOM)).To(Equal(tt.invalid))
			g.Expect(scanned).To(Equal(scanner.EngineScan{}))
			// A database that is missing is not created.
			if tt.database == noFile {
				_, statErr := os.Stat(trivydb.Path(tt.database))
				g.Expect(statErr).To(MatchError(os.ErrNotExist))
			}
		})
	}
}

func TestEngine_ChildCancellation(t *testing.T) {
	engine := newEngine(t, Options{})
	sbom := newSBOMDocument(t, ftypes.OS{Family: ftypes.Alpine, Name: "3.20.3"}, apkPackage).write(t)
	tests := []struct {
		name string
		run  func(context.Context, string) error
	}{
		{"scan", func(ctx context.Context, dir string) error {
			_, err := engine.Scan(ctx, sbom, dir)
			return err
		}},
		{"check-database", func(ctx context.Context, dir string) error {
			_, err := engine.Database().Check(ctx, dir)
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			dir := t.TempDir()
			path := metadata.Path(dir)
			g.Expect(syscall.Mkfifo(path, 0o600)).To(Succeed())
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- tt.run(ctx, dir) }()

			// A nonblocking writer opens only once the child is reading
			// metadata. Keep it open so the read cannot finish on its own.
			var writer *os.File
			g.Eventually(func() error {
				var err error
				writer, err = os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0)
				return err
			}, time.Minute).Should(Succeed())
			defer writer.Close()
			cancel()
			g.Eventually(done, time.Minute).Should(Receive(MatchError(context.Canceled)))
			_, err := writer.WriteString("{}")
			g.Expect(err).To(MatchError(syscall.EPIPE))
		})
	}
}

func TestMapReport_CVSS(t *testing.T) {
	const (
		id     = "CVE-2099-0001"
		v2     = "AV:N/AC:L/Au:N/C:C/I:C/A:C"
		high31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		low31  = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
		zero31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
		low40  = "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
	)
	for _, tt := range []struct {
		name    string
		sources dbtypes.VendorCVSS
		vector  string
		score   *float64
	}{
		{"NVD over a higher score", dbtypes.VendorCVSS{
			"nvd": {V3Vector: low31}, "redhat": {V3Vector: high31},
		}, low31, new(7.5)},
		{"newest NVD vector", dbtypes.VendorCVSS{
			"nvd": {V3Vector: low31, V2Vector: v2},
		}, low31, new(7.5)},
		{"invalid newer NVD vector", dbtypes.VendorCVSS{
			"nvd": {V40Vector: "CVSS:4.0/AV:N", V2Vector: v2}, "ghsa": {V3Vector: high31},
		}, v2, new(10.0)},
		{"newest version across other sources", dbtypes.VendorCVSS{
			"ghsa": {V40Vector: low40}, "redhat": {V3Vector: high31},
		}, low40, new(1.0)},
		{"highest base score across other sources", dbtypes.VendorCVSS{
			"ghsa": {V3Vector: high31, V3Score: 1}, "redhat": {V3Vector: low31, V3Score: 10},
		}, high31, new(9.8)},
		{"smallest vector on a tie", dbtypes.VendorCVSS{
			"ghsa": {V3Vector: high31 + "/E:U"}, "redhat": {V3Vector: high31},
		}, high31, new(9.8)},
		{"base score rather than stored environmental score", dbtypes.VendorCVSS{
			"ghsa": {V3Vector: high31 + "/MA:N", V3Score: 9.1},
		}, high31 + "/MA:N", new(9.8)},
		{"zero score on newest vector wins over positive v2 score", dbtypes.VendorCVSS{
			// Trivy's database keeps this source only because the v2 vector has a positive score.
			"ghsa": {V3Vector: zero31, V3Score: 0, V2Vector: v2, V2Score: 10.0},
		}, zero31, new(0.0)},
		{"trailing slash", dbtypes.VendorCVSS{"nvd": {V3Vector: high31 + "/"}}, high31, new(9.8)},
		{"empty map", dbtypes.VendorCVSS{}, "", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result := types.Result{Vulnerabilities: []types.DetectedVulnerability{{
				VulnerabilityID: id, Status: dbtypes.StatusAffected,
				CVSS: tt.sources,
			}}}

			scanned := mapReport(types.Report{Results: types.Results{result}})

			NewWithT(t).Expect(scanned.Vulnerabilities).To(Equal([]scanner.Vulnerability{{
				ID: id, CVSSVector: tt.vector, CVSS: tt.score,
			}}))
		})
	}
}

func TestMapReport_DuplicateVulnerability(t *testing.T) {
	const id = "CVE-2099-0001"
	const nvdVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
	nvd := dbtypes.VendorCVSS{"nvd": {V3Vector: nvdVector}}
	ghsa := dbtypes.VendorCVSS{"ghsa": {V3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
	result := func(v scanner.Vulnerability, cvss dbtypes.VendorCVSS) types.Result {
		return types.Result{Vulnerabilities: []types.DetectedVulnerability{{
			VulnerabilityID: id, PrimaryURL: v.URL, Status: dbtypes.StatusAffected,
			Title: v.Title, Description: v.Description, CVSS: cvss,
		}}}
	}
	for _, tt := range []struct {
		name        string
		want, other scanner.Vulnerability
	}{
		{"title over empty", scanner.Vulnerability{Title: "title"}, scanner.Vulnerability{}},
		{"description over title", scanner.Vulnerability{URL: "b", Description: "text"}, scanner.Vulnerability{Title: "title"}},
		{"smaller link", scanner.Vulnerability{URL: "a", Description: "z"}, scanner.Vulnerability{URL: "b", Description: "a"}},
		{"smaller description", scanner.Vulnerability{Description: "a"}, scanner.Vulnerability{Description: "z"}},
		{"smaller title", scanner.Vulnerability{Description: "text", Title: "a"}, scanner.Vulnerability{Description: "text", Title: "z"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			want := tt.want
			want.ID, want.CVSSVector, want.CVSS = id, nvdVector, new(7.5)
			for _, sources := range []struct {
				name          string
				winner, loser dbtypes.VendorCVSS
			}{
				{"NVD on text winner", nvd, ghsa},
				{"NVD on text loser", ghsa, nvd},
			} {
				t.Run(sources.name, func(t *testing.T) {
					g := NewWithT(t)
					report := types.Report{Results: types.Results{
						result(tt.want, sources.winner), result(tt.other, sources.loser),
					}}
					for range 2 {
						scanned := mapReport(report)
						g.Expect(scanned.Findings).To(HaveLen(2))
						g.Expect(scanned.Vulnerabilities).To(Equal([]scanner.Vulnerability{want}))
						slices.Reverse(report.Results)
					}
				})
			}
		})
	}
}

func TestMapVulnerability(t *testing.T) {
	purl := func(text string) *packageurl.PackageURL {
		parsed, err := packageurl.FromString(text)
		if err != nil {
			t.Fatal(err)
		}
		return &parsed
	}
	osResult := types.Result{Target: "sbom.json (debian 13.1)", Class: types.ClassOSPkg, Type: ftypes.Debian}
	goResult := types.Result{Target: "usr/local/bin/app", Class: types.ClassLangPkg, Type: ftypes.GoBinary}
	javaResult := types.Result{Target: "Java", Class: types.ClassLangPkg, Type: ftypes.Jar}
	detected := func(status dbtypes.Status) types.DetectedVulnerability {
		vulnerability := types.DetectedVulnerability{
			VulnerabilityID:  "CVE-2099-0001",
			VendorIDs:        []string{"DSA-9999-1", "DLA-1-1"},
			PkgName:          "zlib1g",
			PkgIdentifier:    ftypes.PkgIdentifier{PURL: purl("pkg:deb/debian/zlib1g@1.3.1-1?arch=amd64&distro=debian-13.1")},
			InstalledVersion: "1.3.1-1",
			FixedVersion:     "1.3.1-2, 1.3.2-1",
			Status:           status,

			Severity: "HIGH"} //nolint:staticcheck // the field that Trivy fills in
		return vulnerability
	}
	finding := func(state scanner.FixState) scanner.Finding {
		return scanner.Finding{
			ID:       "CVE-2099-0001",
			Aliases:  []string{"DSA-9999-1", "DLA-1-1"},
			Severity: fluxcdv1.SeverityHigh,
			State:    state,
			Package:  "zlib1g",
			Version:  "1.3.1-1",
			Fix:      []string{"1.3.1-2", "1.3.2-1"},
			PURL:     "pkg:deb/debian/zlib1g@1.3.1-1?arch=amd64&distro=debian-13.1",
			Type:     "deb",
		}
	}

	tests := []struct {
		name   string
		result types.Result
		change func(v *types.DetectedVulnerability)
		status dbtypes.Status
		want   func(f *scanner.Finding)
		state  scanner.FixState
		// dropped says that the vulnerability is not a finding.
		dropped bool
	}{
		{name: "fixed", result: osResult, status: dbtypes.StatusFixed, state: scanner.FixStateFixed},
		{name: "affected", result: osResult, status: dbtypes.StatusAffected, state: scanner.FixStateNotFixed},
		{name: "fix_deferred", result: osResult, status: dbtypes.StatusFixDeferred, state: scanner.FixStateNotFixed},
		{name: "will_not_fix", result: osResult, status: dbtypes.StatusWillNotFix, state: scanner.FixStateWontFix},
		{name: "end_of_life", result: osResult, status: dbtypes.StatusEndOfLife, state: scanner.FixStateWontFix},
		{name: "unknown", result: osResult, status: dbtypes.StatusUnknown, state: scanner.FixStateUnknown},
		{name: "under_investigation", result: osResult, status: dbtypes.StatusUnderInvestigation, state: scanner.FixStateUnknown},
		{name: "a status that trivy-db does not have yet", result: osResult, status: dbtypes.Status(99), state: scanner.FixStateUnknown},
		{name: "not_affected", result: osResult, status: dbtypes.StatusNotAffected, dropped: true},
		{
			name:   "no fixed version and no other IDs",
			result: osResult,
			status: dbtypes.StatusAffected,
			change: func(v *types.DetectedVulnerability) { v.FixedVersion, v.VendorIDs = "", nil },
			want:   func(f *scanner.Finding) { f.Fix, f.Aliases = nil, nil },
			state:  scanner.FixStateNotFixed,
		},
		{
			name:   "fixed versions with empty parts",
			result: osResult,
			status: dbtypes.StatusFixed,
			change: func(v *types.DetectedVulnerability) { v.FixedVersion = " 1.3.1-2 ,, 1.3.2-1," },
			state:  scanner.FixStateFixed,
		},
		{
			name:   "severities of Trivy",
			result: osResult,
			status: dbtypes.StatusFixed,
			change: func(v *types.DetectedVulnerability) { v.Severity = "UNKNOWN" }, //nolint:staticcheck // as above
			want:   func(f *scanner.Finding) { f.Severity = fluxcdv1.SeverityUnknown },
			state:  scanner.FixStateFixed,
		},
		{
			name:   "no package URL",
			result: osResult,
			status: dbtypes.StatusFixed,
			change: func(v *types.DetectedVulnerability) { v.PkgIdentifier.PURL = nil },
			want:   func(f *scanner.Finding) { f.PURL, f.Type = "", "" },
			state:  scanner.FixStateFixed,
		},
		{
			name:   "a language package of a file is at the target of its result",
			result: goResult,
			status: dbtypes.StatusFixed,
			want:   func(f *scanner.Finding) { f.Location = "usr/local/bin/app" },
			state:  scanner.FixStateFixed,
		},
		{
			name:   "a language package with a path is at its path",
			result: javaResult,
			status: dbtypes.StatusFixed,
			change: func(v *types.DetectedVulnerability) { v.PkgPath = "app/lib/a.jar" },
			want:   func(f *scanner.Finding) { f.Location = "app/lib/a.jar" },
			state:  scanner.FixStateFixed,
		},
		{
			name:   "a language package of a kind without a path has no location",
			result: javaResult,
			status: dbtypes.StatusFixed,
			state:  scanner.FixStateFixed,
		},
		{
			name:   "an OS package has no location, whatever its path",
			result: osResult,
			status: dbtypes.StatusFixed,
			change: func(v *types.DetectedVulnerability) { v.PkgPath = "var/lib/dpkg/status" },
			state:  scanner.FixStateFixed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			vulnerability := detected(tt.status)
			if tt.change != nil {
				tt.change(&vulnerability)
			}
			tt.result.Vulnerabilities = []types.DetectedVulnerability{vulnerability}

			scanned := mapReport(types.Report{Results: types.Results{tt.result}})
			findings := scanned.Findings

			if tt.dropped {
				g.Expect(scanned.Vulnerabilities).To(BeEmpty())
				g.Expect(findings).To(BeEmpty())
				g.Expect(findings).ToNot(BeNil())
				return
			}
			want := finding(tt.state)
			if tt.want != nil {
				tt.want(&want)
			}
			g.Expect(findings).To(Equal([]scanner.Finding{want}))
			g.Expect(findings[0].Validate()).To(Succeed())
		})
	}
}
