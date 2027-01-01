// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	trivydb "github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/bucket"
	"github.com/aquasecurity/trivy/pkg/clock"
	ospkgdetector "github.com/aquasecurity/trivy/pkg/detector/ospkg"
	"github.com/aquasecurity/trivy/pkg/detector/ospkg/rapidfort"
	"github.com/aquasecurity/trivy/pkg/detector/ospkg/rootio"
	"github.com/aquasecurity/trivy/pkg/detector/ospkg/seal"
	osver "github.com/aquasecurity/trivy/pkg/detector/ospkg/version"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	"github.com/aquasecurity/trivy/pkg/types"
	bolt "go.etcd.io/bbolt"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// unknownFamily is the family that Trivy gives the packages of a
// distribution that it could not name.
const unknownFamily = "none"

// distribution holds the OS package namespace, package count and OS properties from the SBOM.
type distribution struct {
	namespace string
	extended  bool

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
	var purls []string
	count := 0
	for id, component := range components {
		if p := component.PkgIdentifier.PURL; component.Type == core.TypeLibrary && p != nil {
			purls = append(purls, p.String())
		}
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
	found.namespace = scanner.DistributionNamespace(purls)
	for _, property := range system.Properties {
		switch {
		case property.Name == alpineReleaseProperty && property.Value != "":
			found.repository = &ftypes.Repository{Family: ftypes.Alpine, Release: property.Value}
		case property.Name == extendedProperty && property.Value == "true":
			found.extended = true
		}
	}
	return found, nil
}

// distributionName returns the name of a distribution as its family and
// its release, such as "fedora 40", and "unknown" for packages whose
// distribution Trivy could not name. Both engines use the same field limits.
func distributionName(family ftypes.OSType, release string) string {
	if family == unknownFamily {
		family = ""
	}
	return scanner.DistributionName(string(family), release)
}

// distributionEOL returns the distribution driver's end-of-life day, unless
// it has passed and the driver used by the real scan still reports support.
func distributionEOL(ctx context.Context, system ftypes.OS, eosl bool) (string, error) {
	if !system.Detected() || system.Family == unknownFamily || !system.Family.HasOSPackages() {
		return "", nil
	}
	// ospkg.Scan adds this suffix before choosing a driver. Leave the supplier
	// and packages off the target so the distribution itself answers.
	release := system.Name
	if system.Extended {
		release += "-ESM"
	}
	detector, err := ospkgdetector.NewDetector(types.ScanTarget{OS: ftypes.OS{Family: system.Family, Name: release}})
	if errors.Is(err, ospkgdetector.ErrUnsupportedOS) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("failed to create the end-of-life detector for %s %s: %w", system.Family, release, err)
	}
	date, err := findEOLDate(func(at time.Time) (bool, error) {
		_, ended, err := detector.Detect(clock.With(ctx, at))
		return ended, err
	})
	if err != nil {
		return "", fmt.Errorf("failed to find the end of life of %s %s: %w", system.Family, release, err)
	}
	if date.IsZero() || (!eosl && !clock.Now(ctx).Before(date)) {
		return "", nil
	}
	return date.Format(time.DateOnly), nil
}

// findEOLDate finds the first UTC day on which support ends in Trivy's date
// tables. Releases still supported at the upper bound have no known date.
func findEOLDate(ended func(time.Time) (bool, error)) (time.Time, error) {
	const day = 24 * time.Hour
	// The lower bound predates the tables. The upper bound excludes placeholder
	// dates such as Debian 13's year 3000. Trivy compares at 23:59:59 UTC.
	low := time.Date(1970, 1, 1, 23, 59, 59, 0, time.UTC)
	high := time.Date(2100, 1, 1, 23, 59, 59, 0, time.UTC)
	if expired, err := ended(high); err != nil || !expired {
		return time.Time{}, err
	}
	for high.Sub(low) > day {
		days := int(high.Sub(low) / day)
		mid := low.AddDate(0, 0, days/2)
		expired, err := ended(mid)
		if err != nil {
			return time.Time{}, err
		}
		if expired {
			high = mid
		} else {
			low = mid
		}
	}
	return high, nil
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
