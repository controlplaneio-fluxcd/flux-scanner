// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"fmt"
	"strings"

	trivydb "github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/bucket"
	"github.com/aquasecurity/trivy/pkg/detector/ospkg/rapidfort"
	"github.com/aquasecurity/trivy/pkg/detector/ospkg/rootio"
	"github.com/aquasecurity/trivy/pkg/detector/ospkg/seal"
	osver "github.com/aquasecurity/trivy/pkg/detector/ospkg/version"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	"github.com/aquasecurity/trivy/pkg/types"
	bolt "go.etcd.io/bbolt"
)

const (
	// unknownFamily is the family that Trivy gives the packages of a
	// distribution that it could not name.
	unknownFamily = "none"

	// maxDistributionField is how much of the family and of the release
	// of a distribution is kept where a scan names them, in bytes: in
	// the finding of a distribution past its end of life and in the name
	// of a distribution without advisories. Both are what the image says
	// of itself, and the longest of the distributions that Trivy knows
	// have under 20 bytes.
	maxDistributionField = 64
)

// distribution is what the SBOM of an image says of its operating system
// that Trivy's decoder does not keep.
type distribution struct {
	// repository is the family and the release of the package
	// repositories of an Alpine image, as the SBOM names them in
	// alpineReleaseProperty, and nil when it names none.
	repository *ftypes.Repository

	// packages is the number of packages that the SBOM lists for the
	// operating system. Trivy's decoder leaves out the ones without a
	// package URL, which are the packages of a distribution that Trivy
	// could not name.
	packages int
}

// readDistribution reads the operating system component of an SBOM. An
// SBOM of this program has one or none. Trivy scans an SBOM with several
// with the one that the iteration of a map gives it first, so two scans
// of that SBOM can have two results: it is not an SBOM that this program
// scans, and the error wraps errUnreadableSBOM.
func readDistribution(decoded types.SBOM) (distribution, error) {
	if decoded.BOM == nil {
		return distribution{}, nil
	}
	components := decoded.BOM.Components()
	var system *core.Component
	var found distribution
	count := 0
	for id, component := range components {
		if component.Type != core.TypeOS {
			continue
		}
		if count++; count > 1 {
			continue
		}
		system = component
		for _, relationship := range decoded.BOM.Relationships()[id] {
			if dependency, ok := components[relationship.Dependency]; ok && dependency.Type == core.TypeLibrary {
				found.packages++
			}
		}
	}
	if count > 1 {
		return distribution{}, fmt.Errorf("%w: it has %d operating system components and not one", errUnreadableSBOM, count)
	}
	if system == nil {
		return distribution{}, nil
	}
	for _, property := range system.Properties {
		if property.Name == alpineReleaseProperty && property.Value != "" {
			found.repository = &ftypes.Repository{Family: ftypes.Alpine, Release: property.Value}
		}
	}
	return found, nil
}

// cutName returns the family or the release of a distribution, and the
// start of one that is longer than maxDistributionField. A name is cut
// and its SBOM is not refused: the family and the release are labels of
// the scan, and an image with a long one has findings as any other, for
// its language packages at least.
func cutName(name string) string {
	if len(name) <= maxDistributionField {
		return name
	}
	// A character that the cut splits is left out.
	return strings.ToValidUTF8(name[:maxDistributionField], "")
}

// distributionName returns the name of a distribution as its family and
// its release, such as "fedora 40", and "unknown" for packages whose
// distribution Trivy could not name.
func distributionName(family ftypes.OSType, release string) string {
	if family == unknownFamily || family == "" {
		return "unknown"
	}
	return strings.TrimSpace(cutName(string(family)) + " " + cutName(release))
}

// suppliedBy says whether Trivy matches the packages of an image with
// the advisories of a supplier of patched packages and not with the ones
// of the distribution. These are the suppliers of Trivy's detector
// (pkg/detector/ospkg/detect.go), which tries them before the
// distribution, in its own functions.
func suppliedBy(system ftypes.OS, packages []ftypes.Package) bool {
	return rapidfort.Supplier(system, packages) != nil ||
		rootio.Supplier(system, packages) != nil ||
		seal.Supplier(system, packages) != nil
}

// advisoryBucket returns the name of the bucket of the vulnerability
// database that Trivy reads the advisories of a distribution from, and
// the release that the name is of. It returns false for a distribution
// that Trivy matches in another way, or in a way that this function does
// not know.
//
// The name of a bucket is made by trivy-db's own functions. The release
// that Trivy asks for is the one that the detector of the family makes of
// the release of the image (pkg/detector/ospkg/<family>), copied here:
// the major version, the major and the minor, or the release as it is.
// TestScan_Advisories scans a package of every family with an advisory in
// the bucket that this function names, and fails when Trivy does not find
// it there.
func advisoryBucket(system ftypes.OS, repository *ftypes.Repository) (name, release string, ok bool) {
	release = system.Name
	var named bucket.Bucket
	switch system.Family {
	case ftypes.Alpine:
		release = alpineStream(release, repository)
		named = bucket.NewAlpine(release)
	case ftypes.Alma:
		named = bucket.NewAlma(osver.Major(release))
	case ftypes.Amazon:
		named = bucket.NewAmazon(amazonRelease(release))
	case ftypes.Azure:
		named = bucket.NewAzureLinux(osver.Minor(release))
	case ftypes.CBLMariner:
		named = bucket.NewMariner(osver.Minor(release))
	case ftypes.Debian:
		named = bucket.NewDebian(osver.Major(release))
	case ftypes.Ubuntu:
		// Trivy asks for the release of an image with extended security
		// maintenance or for the one without, by a list of end-of-life
		// dates that it does not export. Any other release it asks for
		// as it is: the one that its own trim of the suffix leaves as
		// it is (versionFromEolDates).
		if system.Extended || strings.TrimRight(release, "-ESM") != release {
			return "", "", false
		}
		named = bucket.NewUbuntu(release)
	case ftypes.Rocky:
		named = bucket.NewRocky(osver.Major(release))
	case ftypes.Oracle:
		named = bucket.NewOracle(osver.Major(release))
	case ftypes.Photon:
		named = bucket.NewPhoton(release)
	case ftypes.SLES:
		named = bucket.NewSUSELinuxEnterprise(release)
	case ftypes.SLEMicro:
		named = bucket.NewSUSELinuxEnterpriseMicro(release)
	case ftypes.OpenSUSELeap:
		named = bucket.NewOpenSUSE(release)
	case ftypes.OpenSUSETumbleweed:
		named = bucket.NewOpenSUSETumbleweed()
	// The distributions with one bucket for every release.
	case ftypes.Wolfi:
		named = bucket.NewWolfi("")
	case ftypes.Chainguard:
		named = bucket.NewChainguard("")
	case ftypes.Echo:
		named = bucket.NewEcho("")
	case ftypes.MinimOS:
		named = bucket.NewMinimOS("")
	case ftypes.Bottlerocket:
		named = bucket.NewBottlerocket()
	default:
		// Red Hat and CentOS are matched by the repositories and the
		// products of Red Hat, not by a release.
		return "", "", false
	}
	return named.Name(), release, true
}

// alpineStream returns the release of Alpine that Trivy asks the
// advisories of: the one of the package repositories of the image when
// the image names one that is not its own, as an image of Alpine 3.20
// with the packages of edge does (alpine.Scanner.Detect).
func alpineStream(release string, repository *ftypes.Repository) string {
	release = osver.Minor(release)
	if repository == nil {
		return release
	}
	stream := repository.Release
	if strings.Count(stream, ".") > 1 {
		stream = stream[:strings.LastIndex(stream, ".")]
	}
	if stream == "" {
		return release
	}
	return stream
}

// amazonRelease returns the release of Amazon Linux that Trivy asks the
// advisories of: 2, 2022, 2023, and 1 for any other (majorVersion in
// pkg/detector/ospkg/amazon).
func amazonRelease(release string) string {
	fields := strings.Fields(release)
	if len(fields) == 0 {
		return "1"
	}
	switch major := osver.Major(fields[0]); major {
	case "2", "2022", "2023":
		return major
	default:
		return "1"
	}
}

// withoutAdvisories returns the name of the distribution of a target
// whose packages Trivy has matched, when the vulnerability database
// holds no advisory for the packages of that distribution and release:
// a build of the database that is older than the release, or one of a
// mirror that leaves distributions out. Trivy finds nothing then and says
// nothing, as for an image without a vulnerability. The name is empty
// when the database has advisories, and when the way Trivy matches the
// packages is not one that advisoryBucket knows.
//
// It reads the database that the process has open.
func withoutAdvisories(target types.ScanTarget) (string, error) {
	if suppliedBy(target.OS, target.Packages) {
		return "", nil
	}
	if target.OS.Family == ftypes.CoreOS {
		// Trivy has a detector for CoreOS that matches nothing
		// (pkg/detector/ospkg/coreos).
		return distributionName(target.OS.Family, target.OS.Name), nil
	}
	name, release, ok := advisoryBucket(target.OS, target.Repository)
	if !ok {
		return "", nil
	}
	found := false
	err := trivydb.Config{}.Connection().View(func(tx *bolt.Tx) error {
		found = hasAdvisory(tx.Bucket([]byte(name)))
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("failed to read the advisories of %q in the vulnerability database: %w", name, err)
	}
	if found {
		return "", nil
	}
	if target.OS.Family != ftypes.Alpine || release == osver.Minor(target.OS.Name) {
		// The release as the image names it, such as 12.5 of Debian.
		release = target.OS.Name
	}
	return distributionName(target.OS.Family, release), nil
}
