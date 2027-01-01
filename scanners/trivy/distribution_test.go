// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	trivydb "github.com/aquasecurity/trivy-db/pkg/db"
	dbtypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/bucket"
	oval "github.com/aquasecurity/trivy-db/pkg/vulnsrc/redhat-oval"
	"github.com/aquasecurity/trivy/pkg/clock"
	"github.com/aquasecurity/trivy/pkg/detector/ospkg/coreos"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/purl"
	"github.com/aquasecurity/trivy/pkg/scan/utils"
	"github.com/aquasecurity/trivy/pkg/types"
	. "github.com/onsi/gomega"
	bolt "go.etcd.io/bbolt"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

func TestDistributionEOL(t *testing.T) {
	restoreProcess(t)
	var stderr bytes.Buffer
	quietTrivy(&stderr)
	ctx := clock.With(t.Context(), time.Date(2027, 5, 1, 12, 0, 0, 0, time.UTC))
	for _, tt := range []struct {
		name   string
		system ftypes.OS
		eosl   bool
		want   string
	}{
		{"last supported day", ftypes.OS{Family: ftypes.Alpine, Name: "3.22.1"}, false, "2027-05-01"},
		{"expired Alpine", ftypes.OS{Family: ftypes.Alpine, Name: "3.21"}, true, "2026-11-01"},
		{"supported Debian", ftypes.OS{Family: ftypes.Debian, Name: "12.6"}, false, "2028-06-10"},
		{"expired Debian", ftypes.OS{Family: ftypes.Debian, Name: "11"}, true, "2026-08-14"},
		{"expired Ubuntu", ftypes.OS{Family: ftypes.Ubuntu, Name: "20.04"}, true, "2025-05-31"},
		{"supported Ubuntu ESM", ftypes.OS{Family: ftypes.Ubuntu, Name: "20.04", Extended: true}, false, "2030-04-30"},
		{"unlisted Ubuntu ESM", ftypes.OS{Family: ftypes.Ubuntu, Name: "22.04", Extended: true}, false, ""},
		{"supported Rocky", ftypes.OS{Family: ftypes.Rocky, Name: "9.4"}, false, "2032-05-31"},
		{"expired RHEL", ftypes.OS{Family: ftypes.RedHat, Name: "6.10"}, true, "2024-06-30"},
		{"supported Amazon", ftypes.OS{Family: ftypes.Amazon, Name: "2023"}, false, "2028-03-15"},
		{"expired Amazon", ftypes.OS{Family: ftypes.Amazon, Name: "2"}, true, "2026-06-30"},
		{"supported by supplier", ftypes.OS{Family: ftypes.Alpine, Name: "3.21"}, false, ""},
		{"unlisted release", ftypes.OS{Family: ftypes.Alpine, Name: "99.99"}, false, ""},
		{"rolling release", ftypes.OS{Family: ftypes.Wolfi}, false, ""},
		{"no OS", ftypes.OS{}, false, ""},
		{"unknown family", ftypes.OS{Family: unknownFamily}, false, ""},
		{"family without OS packages", ftypes.OS{Family: ftypes.ActiveState}, false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			date, err := distributionEOL(ctx, tt.system, tt.eosl)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(date).To(Equal(tt.want))
			g.Expect(stderr.String()).To(BeEmpty())
		})
	}
	t.Run("family without a detector", func(t *testing.T) {
		g := NewWithT(t)
		date, err := distributionEOL(ctx, ftypes.OS{Family: ftypes.Fedora, Name: "40"}, false)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(date).To(BeEmpty())
	})
}

func TestFindEOLDate(t *testing.T) {
	g := NewWithT(t)
	for _, want := range []time.Time{
		time.Date(2040, 2, 29, 23, 59, 59, 0, time.UTC),
		time.Date(2100, 1, 1, 23, 59, 59, 0, time.UTC),
	} {
		calls := 0
		date, err := findEOLDate(func(at time.Time) (bool, error) {
			calls++
			return !at.Before(want), nil
		})
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(date).To(Equal(want))
		g.Expect(calls).To(BeNumerically("<=", 17))
	}

	calls := 0
	date, err := findEOLDate(func(time.Time) (bool, error) {
		calls++
		return false, nil
	})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(date.IsZero()).To(BeTrue())
	g.Expect(calls).To(Equal(1))

	wantErr := errors.New("end-of-life lookup failed")
	for _, failAt := range []int{1, 2} {
		calls := 0
		date, err := findEOLDate(func(time.Time) (bool, error) {
			calls++
			if calls == failAt {
				return false, wantErr
			}
			return true, nil
		})
		g.Expect(err).To(MatchError(wantErr))
		g.Expect(date.IsZero()).To(BeTrue())
		g.Expect(calls).To(Equal(failAt))
	}
}

// sbomDocument is the SBOM of an image that a test writes by hand, as
// CycloneDX JSON in the form that Trivy writes: the tests of the scan
// need distributions that no test image is built of.
type sbomDocument map[string]any

// systemRef is the reference of the operating system of an sbomDocument.
const systemRef = "8f1b9d0a-6a57-4a3e-9c1d-000000000001"

// newSBOMDocument returns the SBOM of an image of a distribution with
// packages of it. The package URLs are made by Trivy. A package of the
// family that Trivy gives the packages of a distribution it cannot name
// has no package URL, as in the SBOMs of Trivy. RPM build information is
// written as the content set, NVR and architecture properties of Trivy.
func newSBOMDocument(t *testing.T, system ftypes.OS, packages ...ftypes.Package) sbomDocument {
	t.Helper()
	property := func(name, value string) map[string]any {
		return map[string]any{"name": name, "value": value}
	}
	const root = "pkg:oci/image@sha256:96df4850880683a3706d2234c033e5ab0514453451a189d7a3de0db2289d8ed2?arch=amd64"
	components := make([]any, 0, 1+len(packages))
	components = append(components, map[string]any{
		"bom-ref": systemRef,
		"type":    "operating-system",
		"name":    string(system.Family),
		"version": system.Name,
		"properties": []any{
			property("aquasecurity:trivy:Class", "os-pkgs"),
			property("aquasecurity:trivy:Type", string(system.Family)),
		},
	})
	refs := make([]any, 0, len(packages))
	for _, pkg := range packages {
		properties := []any{
			property("aquasecurity:trivy:PkgID", pkg.Name+"@"+utils.FormatVersion(pkg)),
			property("aquasecurity:trivy:PkgType", string(system.Family)),
			property("aquasecurity:trivy:SrcName", pkg.SrcName),
			property("aquasecurity:trivy:SrcVersion", pkg.SrcVersion),
			property("aquasecurity:trivy:SrcRelease", pkg.SrcRelease),
		}
		if info := pkg.BuildInfo; info != nil {
			for _, repo := range info.ContentSets {
				properties = append(properties, property("aquasecurity:trivy:ContentSet", repo))
			}
			if info.Nvr != "" {
				properties = append(properties, property("aquasecurity:trivy:NVR", info.Nvr))
			}
			if info.Arch != "" {
				properties = append(properties, property("aquasecurity:trivy:Arch", info.Arch))
			}
		}
		component := map[string]any{
			"type": "library", "name": pkg.Name, "version": utils.FormatVersion(pkg),
			"properties": properties,
		}
		ref := pkg.Name
		if system.Family != unknownFamily {
			packageURL, err := purl.New(system.Family, types.Metadata{OS: &system}, pkg)
			if err != nil {
				t.Fatal(err)
			}
			ref = packageURL.String()
			component["purl"] = ref
		}
		component["bom-ref"] = ref
		components = append(components, component)
		refs = append(refs, ref)
	}
	return sbomDocument{
		"$schema":      "http://cyclonedx.org/schema/bom-1.7.schema.json",
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.7",
		"serialNumber": "urn:uuid:b0fd8620-77f6-42ec-941b-28ec9f1c4088",
		"version":      1,
		"metadata": map[string]any{
			"tools": map[string]any{"components": []any{map[string]any{
				"type": "application", "group": "aquasecurity", "name": "trivy", "version": trivyVersion(),
			}}},
			"component": map[string]any{"bom-ref": root, "type": "container", "name": "image", "purl": root},
		},
		"components": components,
		"dependencies": []any{
			map[string]any{"ref": systemRef, "dependsOn": refs},
			map[string]any{"ref": root, "dependsOn": []any{systemRef}},
		},
	}
}

// setProperty sets a property of the operating system of the SBOM.
func (d sbomDocument) setProperty(name, value string) sbomDocument {
	system := d["components"].([]any)[0].(map[string]any)
	system["properties"] = append(system["properties"].([]any), map[string]any{"name": name, "value": value})
	return d
}

// addSystem adds one more operating system to the SBOM.
func (d sbomDocument) addSystem(ref, family, release string) sbomDocument {
	d["components"] = append(d["components"].([]any), map[string]any{
		"bom-ref": ref, "type": "operating-system", "name": family, "version": release,
	})
	return d
}

// write writes the SBOM to a file and returns its path.
func (d sbomDocument) write(t *testing.T) string {
	t.Helper()
	content, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sbom.json")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// putRedHatMappings maps the repositories and NVRs to their CPE indices
// in one transaction in the test database.
func putRedHatMappings(t *testing.T, dir string, repositories, nvrs map[string][]int) {
	t.Helper()
	updateDatabase(t, dir, func(tx *bolt.Tx) error {
		config := trivydb.Config{}
		for repo, indices := range repositories {
			if err := config.PutRedHatRepositories(tx, repo, indices); err != nil {
				return err
			}
		}
		for nvr, indices := range nvrs {
			if err := config.PutRedHatNVRs(tx, nvr, indices); err != nil {
				return err
			}
		}
		return nil
	})
}

// putAdvisory adds an advisory for a package to a bucket of the test
// database in dir, in the format of its source.
func putAdvisory(t *testing.T, dir, bucketName, pkg, id string, advisory any) {
	t.Helper()
	updateDatabase(t, dir, func(tx *bolt.Tx) error {
		return trivydb.Config{}.PutAdvisory(tx, []string{bucketName, pkg}, id, advisory)
	})
}

// Packages of the three kinds of distributions, each older than the
// version that the advisory of the tests fixes.
var (
	apkPackage = ftypes.Package{
		Name: "flux-pkg", Version: "1.0-r0", Arch: "x86_64", SrcName: "flux-pkg", SrcVersion: "1.0-r0",
	}
	debPackage = ftypes.Package{
		Name: "flux-pkg", Version: "1.0", Release: "1", Arch: "amd64",
		SrcName: "flux-pkg", SrcVersion: "1.0", SrcRelease: "1",
	}
	rpmPackage = ftypes.Package{
		Name: "flux-pkg", Version: "1.0", Release: "1.el9", Arch: "x86_64",
		SrcName: "flux-pkg", SrcVersion: "1.0", SrcRelease: "1.el9",
	}
)

// An image whose packages the database has no advisories for looks like
// an image without a vulnerability. The scan names its distribution when
// the bucket that Trivy reads the advisories of that distribution and
// release from holds none.
//
// This test pins the names of those buckets. Every case is scanned with a
// database that has an advisory for the package in the bucket of the
// case, and Trivy has to find it: an upgrade of Trivy or of trivy-db that
// reads another bucket for a family fails here, and advisoryBucket is
// then changed with it. The same SBOM is scanned with a database without
// the bucket. Red Hat uses products instead of release buckets and is
// tested in TestScan_RedHatAdvisories.
func TestScan_Advisories(t *testing.T) {
	const id = "CVE-2099-0100"
	tests := []struct {
		name   string
		system ftypes.OS
		// repository is the release of the package repositories of an
		// Alpine image.
		repository string
		pkg        ftypes.Package
		// fixed is the version that the advisory fixes the package in.
		fixed string
		// bucket is the bucket that Trivy reads the advisories of the
		// distribution from, and empty when it reads none by its
		// release.
		bucket string
		// uncovered says that the scan does not know the bucket.
		uncovered bool
		// unsupported is the name of the distribution in the scan with
		// the database that lacks the bucket, and empty when the scan
		// does not look the bucket up.
		unsupported string
		// always says that the distribution is unsupported with any
		// database.
		always bool
	}{
		{
			name:   "Alpine",
			system: ftypes.OS{Family: ftypes.Alpine, Name: "3.19.4"},
			pkg:    apkPackage, fixed: "9.9-r0",
			bucket: "alpine 3.19", unsupported: "alpine 3.19.4",
		},
		{
			name:   "Alpine with the package repositories of edge",
			system: ftypes.OS{Family: ftypes.Alpine, Name: "3.19.4"}, repository: "edge",
			pkg: apkPackage, fixed: "9.9-r0",
			bucket: "alpine edge", unsupported: "alpine edge",
		},
		{
			name:   "Alpine with the package repositories of another release",
			system: ftypes.OS{Family: ftypes.Alpine, Name: "3.19.4"}, repository: "3.18",
			pkg: apkPackage, fixed: "9.9-r0",
			bucket: "alpine 3.18", unsupported: "alpine 3.18",
		},
		{
			// Trivy has no end-of-life date for it, and matches it.
			name:   "a release of Alpine that Trivy does not know of",
			system: ftypes.OS{Family: ftypes.Alpine, Name: "9.99.0"},
			pkg:    apkPackage, fixed: "9.9-r0",
			bucket: "alpine 9.99", unsupported: "alpine 9.99.0",
		},
		{
			name:   "AlmaLinux",
			system: ftypes.OS{Family: ftypes.Alma, Name: "9.4"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "alma 9", unsupported: "alma 9.4",
		},
		{
			name:   "Amazon Linux 2",
			system: ftypes.OS{Family: ftypes.Amazon, Name: "2 (Karoo)"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "amazon linux 2", unsupported: "amazon 2 (Karoo)",
		},
		{
			name:   "Amazon Linux 2023",
			system: ftypes.OS{Family: ftypes.Amazon, Name: "2023.6.20241010"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "amazon linux 2023", unsupported: "amazon 2023.6.20241010",
		},
		{
			name:   "Amazon Linux 1",
			system: ftypes.OS{Family: ftypes.Amazon, Name: "2018.03"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "amazon linux 1", unsupported: "amazon 2018.03",
		},
		{
			name:   "Azure Linux",
			system: ftypes.OS{Family: ftypes.Azure, Name: "3.0.20240727"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "Azure Linux 3.0", unsupported: "azurelinux 3.0.20240727",
		},
		{
			name:   "CBL-Mariner",
			system: ftypes.OS{Family: ftypes.CBLMariner, Name: "2.0.20240609"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "CBL-Mariner 2.0", unsupported: "cbl-mariner 2.0.20240609",
		},
		{
			name:   "Debian",
			system: ftypes.OS{Family: ftypes.Debian, Name: "12.5"},
			pkg:    debPackage, fixed: "9.9-1",
			bucket: "debian 12", unsupported: "debian 12.5",
		},
		{
			name:   "Ubuntu",
			system: ftypes.OS{Family: ftypes.Ubuntu, Name: "22.04"},
			pkg:    debPackage, fixed: "9.9-1",
			bucket: "ubuntu 22.04", unsupported: "ubuntu 22.04",
		},
		{
			name:   "Rocky Linux",
			system: ftypes.OS{Family: ftypes.Rocky, Name: "9.3"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "rocky 9", unsupported: "rocky 9.3",
		},
		{
			name:   "Oracle Linux",
			system: ftypes.OS{Family: ftypes.Oracle, Name: "8.9"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "Oracle Linux 8", unsupported: "oracle 8.9",
		},
		{
			name:   "Photon OS",
			system: ftypes.OS{Family: ftypes.Photon, Name: "4.0"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "Photon OS 4.0", unsupported: "photon 4.0",
		},
		{
			name:   "SUSE Linux Enterprise",
			system: ftypes.OS{Family: ftypes.SLES, Name: "15.5"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "SUSE Linux Enterprise 15.5", unsupported: "sles 15.5",
		},
		{
			name:   "SUSE Linux Enterprise Micro",
			system: ftypes.OS{Family: ftypes.SLEMicro, Name: "5.5"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "SUSE Linux Enterprise Micro 5.5", unsupported: "slem 5.5",
		},
		{
			name:   "openSUSE Leap",
			system: ftypes.OS{Family: ftypes.OpenSUSELeap, Name: "15.5"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "openSUSE Leap 15.5", unsupported: "opensuse-leap 15.5",
		},
		{
			name:   "openSUSE Tumbleweed",
			system: ftypes.OS{Family: ftypes.OpenSUSETumbleweed, Name: "20240901"},
			pkg:    rpmPackage, fixed: "9.9-1.el9",
			bucket: "openSUSE Tumbleweed", unsupported: "opensuse-tumbleweed 20240901",
		},
		{
			name:   "Wolfi",
			system: ftypes.OS{Family: ftypes.Wolfi, Name: "20230201"},
			pkg:    apkPackage, fixed: "9.9-r0",
			bucket: "wolfi", unsupported: "wolfi 20230201",
		},
		{
			name:   "Chainguard",
			system: ftypes.OS{Family: ftypes.Chainguard, Name: "20230214"},
			pkg:    apkPackage, fixed: "9.9-r0",
			bucket: "chainguard", unsupported: "chainguard 20230214",
		},
		{
			name:   "MinimOS",
			system: ftypes.OS{Family: ftypes.MinimOS, Name: "20241031"},
			pkg:    apkPackage, fixed: "9.9-r0",
			bucket: "minimos", unsupported: "minimos 20241031",
		},
		{
			name:   "Echo",
			system: ftypes.OS{Family: ftypes.Echo, Name: "1"},
			pkg:    debPackage, fixed: "9.9-1",
			bucket: "echo", unsupported: "echo 1",
		},
		{
			name:   "Bottlerocket",
			system: ftypes.OS{Family: ftypes.Bottlerocket, Name: "1.20.0"},
			pkg:    ftypes.Package{Name: "flux-pkg", Version: "1.0"}, fixed: "9.9",
			bucket: "bottlerocket", unsupported: "bottlerocket 1.20.0",
		},
		{
			name:   "CentOS",
			system: ftypes.OS{Family: ftypes.CentOS, Name: "7.9.2009"},
			pkg:    rpmPackage, uncovered: true,
		},
		{
			// Trivy asks for this release or for the one without the
			// suffix, by a list that it does not export.
			name:   "Ubuntu with extended security maintenance",
			system: ftypes.OS{Family: ftypes.Ubuntu, Name: "16.04-ESM"},
			pkg:    debPackage, uncovered: true,
		},
		{
			// Root.io patches the package. Trivy reads its advisories
			// from the buckets of Root.io and from the one of Debian,
			// and the scan does not look them up.
			name:   "Debian with a package of a supplier",
			system: ftypes.OS{Family: ftypes.Debian, Name: "12.6"},
			pkg: ftypes.Package{
				Name: "flux-pkg", Version: "1.0", Release: "1.root.io.1", Arch: "amd64",
				SrcName: "flux-pkg", SrcVersion: "1.0", SrcRelease: "1.root.io.1",
			},
			bucket: "debian 12",
		},
		{
			// Trivy has a detector for it that matches nothing.
			name:   "CoreOS",
			system: ftypes.OS{Family: ftypes.CoreOS, Name: "40.20240519.3.0"},
			pkg:    rpmPackage, unsupported: "coreos 40.20240519.3.0", always: true,
		},
	}

	without := newDatabase(t)
	with := newDatabase(t)
	for _, tt := range tests {
		if tt.fixed != "" {
			putAdvisory(t, with, tt.bucket, tt.pkg.Name, id, &dbtypes.Advisory{FixedVersion: tt.fixed})
		}
	}
	// Trivy's CentOS detector needs a mapping for its default repository.
	for _, dir := range []string{with, without} {
		putRedHatMappings(t, dir, map[string][]int{"rhel-7-server-rpms": {0}}, nil)
	}
	finds := func(scanned scanner.EngineScan) bool {
		for _, finding := range scanned.Findings {
			if finding.ID == id {
				return true
			}
		}
		return false
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{Now: at(beforeEndOfLife)})
			document := newSBOMDocument(t, tt.system, tt.pkg)
			var repository *ftypes.Repository
			if tt.repository != "" {
				document.setProperty(alpineReleaseProperty, tt.repository)
				repository = &ftypes.Repository{Family: ftypes.Alpine, Release: tt.repository}
			}
			sbom := document.write(t)

			name, _, covered := advisoryBucket(tt.system, repository)
			g.Expect(covered).To(Equal(!tt.uncovered && !tt.always))
			if covered {
				g.Expect(name).To(Equal(tt.bucket))
			}

			// With the advisories of the distribution.
			scanned, err := engine.Scan(ctx, sbom, with)
			g.Expect(err).ToNot(HaveOccurred())
			if tt.always {
				g.Expect(scanned.UnsupportedOS).To(Equal(tt.unsupported))
			} else {
				g.Expect(scanned.UnsupportedOS).To(BeEmpty())
			}
			// Trivy reads the advisory from the bucket of the case.
			g.Expect(finds(scanned)).To(Equal(tt.bucket != ""))

			// Without them.
			scanned, err = engine.Scan(ctx, sbom, without)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(scanned.UnsupportedOS).To(Equal(tt.unsupported))
			g.Expect(finds(scanned)).To(BeFalse())
		})
	}
}

// A Red Hat product is supported when any advisory uses its CPE index,
// even if that advisory is for another package. The real detector must
// find the advisory when its package and version do match.
func TestScan_RedHatAdvisories(t *testing.T) {
	const (
		repo8  = "rhel-8-for-x86_64-appstream-rpms"
		repo9  = "rhel-9-for-x86_64-baseos-rpms"
		repo10 = "rhel-10-for-aarch64-baseos-rpms"
		id     = "CVE-2099-0100"
	)
	engine := newEngine(t, Options{Now: at(beforeEndOfLife)})
	dir := newDatabase(t)
	putRedHatMappings(t, dir, map[string][]int{repo8: {8}, repo9: {9}, repo10: {10}},
		map[string][]int{"image-1-2-aarch64": {9}})
	putAdvisory(t, dir, bucket.NewRedHat("").Name(), rpmPackage.Name, id, &oval.Advisory{
		Entries: []oval.Entry{
			{AffectedCPEIndices: []int{8}, FixedVersion: "9.9", Cves: []oval.CveEntry{{Severity: dbtypes.SeverityHigh}}},
			{AffectedCPEIndices: []int{9}, FixedVersion: "9.9", Cves: []oval.CveEntry{{Severity: dbtypes.SeverityHigh}}},
		},
	})
	_, err := engine.Database().Check(ctx, dir)
	NewWithT(t).Expect(err).ToNot(HaveOccurred())

	t.Run("reopening the build reuses its index", func(t *testing.T) {
		g := NewWithT(t)
		path := filepath.Join(dir, redHatIndexFile)
		before, err := os.Stat(path)
		g.Expect(err).ToNot(HaveOccurred())
		_, err = engine.Database().Check(ctx, dir)
		g.Expect(err).ToNot(HaveOccurred())
		after, err := os.Stat(path)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(os.SameFile(before, after)).To(BeTrue())
	})

	tests := []struct {
		name, release string
		info          *ftypes.BuildInfo
		otherPackage  bool
		unsupported   string
		finding       bool
	}{
		{name: "used content set", release: "9.4", info: &ftypes.BuildInfo{ContentSets: []string{repo10, repo9 + "__9"}}, finding: true},
		{name: "advisory for another package", release: "9.4", info: &ftypes.BuildInfo{ContentSets: []string{repo9}}, otherPackage: true},
		{name: "unused CPE", release: "10.3", info: &ftypes.BuildInfo{ContentSets: []string{repo10}}, unsupported: "redhat 10.3"},
		{name: "no mapping", release: "10.3", info: &ftypes.BuildInfo{ContentSets: []string{"unmapped"}}, unsupported: "redhat 10.3"},
		{name: "EUS suffix is significant", release: "9.2", info: &ftypes.BuildInfo{ContentSets: []string{repo9 + "__9_DOT_2"}}, unsupported: "redhat 9.2"},
		{name: "NVR and build architecture", release: "9.4", info: &ftypes.BuildInfo{Nvr: "image-1-2", Arch: "aarch64"}, finding: true},
		{name: "unmapped NVR has no default content sets", release: "9.4", info: &ftypes.BuildInfo{Nvr: "other", Arch: "aarch64"}, unsupported: "redhat 9.4"},
		{name: "default RHEL 8 AppStream", release: "8.10", finding: true},
		{name: "default RHEL 9 BaseOS", release: "9.4", finding: true},
		{name: "unaffected package on RHEL 8", release: "8.10", otherPackage: true},
		{name: "no default for RHEL 10", release: "10.3", unsupported: "redhat 10.3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			pkg := rpmPackage
			if tt.otherPackage {
				pkg.Name = "other"
			}
			pkg.BuildInfo = tt.info
			system := ftypes.OS{Family: ftypes.RedHat, Name: tt.release}
			scanned, err := engine.Scan(ctx, newSBOMDocument(t, system, pkg).write(t), dir)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(scanned.UnsupportedOS).To(Equal(tt.unsupported))
			if tt.finding {
				g.Expect(scanned.Findings).To(HaveLen(1))
				g.Expect(scanned.Findings[0].ID).To(Equal(id))
			} else {
				g.Expect(scanned.Findings).To(BeEmpty())
			}
		})
	}

	t.Run("a later build has advisories for the same RHEL 10 product", func(t *testing.T) {
		g := NewWithT(t)
		next := newDatabase(t)
		putRedHatMappings(t, next, map[string][]int{repo10: {10}}, nil)
		putAdvisory(t, next, bucket.NewRedHat("").Name(), "other", id, &oval.Advisory{
			Entries: []oval.Entry{{AffectedCPEIndices: []int{10}, Cves: []oval.CveEntry{{Severity: dbtypes.SeverityHigh}}}},
		})
		_, err := engine.Database().Check(ctx, next)
		g.Expect(err).ToNot(HaveOccurred())
		pkg := rpmPackage
		pkg.BuildInfo = &ftypes.BuildInfo{ContentSets: []string{repo10}}
		sbom := newSBOMDocument(t, ftypes.OS{Family: ftypes.RedHat, Name: "10.3"}, pkg).write(t)

		scanned, err := engine.Scan(ctx, sbom, next)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(scanned.Findings).To(BeEmpty())
		g.Expect(scanned.UnsupportedOS).To(BeEmpty())
		scanned, err = engine.Scan(ctx, sbom, dir)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(scanned.UnsupportedOS).To(Equal("redhat 10.3"))
	})
}

// A bucket of a distribution that holds no advisory is as good as none.
func TestScan_EmptyAdvisories(t *testing.T) {
	g := NewWithT(t)
	engine := newEngine(t, Options{Now: at(beforeEndOfLife)})
	sbom := newSBOMDocument(t, ftypes.OS{Family: ftypes.Debian, Name: "12.5"}, debPackage).write(t)
	database := newDatabase(t)
	createBucket(t, database, "debian 12")

	scanned, err := engine.Scan(ctx, sbom, database)

	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(scanned.UnsupportedOS).To(Equal("debian 12.5"))
	g.Expect(scanned.Findings).To(BeEmpty())
}

// Trivy's detector for CoreOS matches nothing and says so, which is why
// a scan names CoreOS as a distribution without advisories. This test
// fails when an upgrade of Trivy gives CoreOS advisories: withoutAdvisories
// is then changed with it.
func TestCoreOSHasNoDetection(t *testing.T) {
	g := NewWithT(t)
	restoreProcess(t)
	var messages []string
	slog.SetDefault(slog.New(messageHandler{messages: &messages}))

	found, err := coreos.NewScanner().Detect(ctx, "40.20240519.3.0", nil, []ftypes.Package{rpmPackage})

	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(found).To(BeEmpty())
	g.Expect(messages).To(Equal([]string{"Vulnerability detection of CoreOS packages is currently not supported."}))
}

func TestReadDistribution(t *testing.T) {
	alpine := ftypes.OS{Family: ftypes.Alpine, Name: "3.20.3"}
	tests := []struct {
		name     string
		document sbomDocument
		want     distribution
		wantErr  string
	}{
		{
			name:     "an operating system with packages",
			document: newSBOMDocument(t, alpine, apkPackage, ftypes.Package{Name: "other", Version: "2.0-r1"}),
			want:     distribution{packages: 2, namespace: "alpine"},
		},
		{
			name:     "an operating system with no packages",
			document: newSBOMDocument(t, alpine),
		},
		{
			name:     "the package repositories of an Alpine image",
			document: newSBOMDocument(t, alpine, apkPackage).setProperty(alpineReleaseProperty, "edge"),
			want: distribution{
				namespace:  "alpine",
				packages:   1,
				repository: &ftypes.Repository{Family: ftypes.Alpine, Release: "edge"},
			},
		},
		{
			// The packages have no package URL, and are counted.
			name:     "packages of a distribution that Trivy could not name",
			document: newSBOMDocument(t, ftypes.OS{Family: unknownFamily}, debPackage),
			want:     distribution{packages: 1},
		},
		{
			name:     "two operating systems",
			document: newSBOMDocument(t, alpine, apkPackage).addSystem("second", "debian", "12.5"),
			wantErr:  "the SBOM is not CycloneDX JSON as Trivy writes it: it has 2 operating system components and not one",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			decoded, err := readSBOM(ctx, tt.document.write(t))
			g.Expect(err).ToNot(HaveOccurred())

			got, err := readDistribution(decoded)

			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				g.Expect(err).To(MatchError(errUnreadableSBOM))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(got).To(Equal(tt.want))
		})
	}

	t.Run("no operating system", func(t *testing.T) {
		g := NewWithT(t)
		got, err := readDistribution(types.SBOM{})
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(got).To(Equal(distribution{}))
	})
}

func TestDistributionName(t *testing.T) {
	g := NewWithT(t)
	g.Expect(distributionName(unknownFamily, "1")).To(Equal("unknown"))
}

// messageHandler is a log handler that keeps the message of every record.
type messageHandler struct {
	messages *[]string
}

// Enabled takes every level.
func (h messageHandler) Enabled(context.Context, slog.Level) bool { return true }

// Handle keeps the message of a record.
func (h messageHandler) Handle(_ context.Context, record slog.Record) error {
	*h.messages = append(*h.messages, record.Message)
	return nil
}

// WithAttrs returns the handler.
func (h messageHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

// WithGroup returns the handler.
func (h messageHandler) WithGroup(string) slog.Handler { return h }
