// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	trivydb "github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/bucket"
	oval "github.com/aquasecurity/trivy-db/pkg/vulnsrc/redhat-oval"
	"github.com/aquasecurity/trivy/pkg/detector/ospkg/redhat"
	osver "github.com/aquasecurity/trivy/pkg/detector/ospkg/version"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
	bolt "go.etcd.io/bbolt"
)

// redHatIndexFile holds the sorted CPE indices used by Red Hat advisories
// in this build. Only the scanner can write the subdirectory: the
// downloaded archive can contain only files with plain names.
const redHatIndexFile = "index/redhat-advisory-cpes.json"

// ensureRedHatIndex indexes an immutable database build before any scan
// can use it. The index travels with the database when its directory is
// renamed. On startup a checked build reuses its index, and a build from
// an older scanner or with an unreadable index gets a new one.
func ensureRedHatIndex(dir string) error {
	path := filepath.Join(dir, redHatIndexFile)
	if _, err := readRedHatIndex(path); err == nil {
		return nil
	}
	used := make(map[int]struct{})
	err := trivydb.Config{}.Connection().View(func(tx *bolt.Tx) error {
		advisories := tx.Bucket([]byte(bucket.NewRedHat("").Name()))
		if advisories == nil {
			return nil
		}
		return advisories.ForEachBucket(func(pkg []byte) error {
			return advisories.Bucket(pkg).ForEach(func(id, value []byte) error {
				var advisory oval.Advisory
				if err := json.Unmarshal(value, &advisory); err != nil {
					return fmt.Errorf("advisory %s of %s: %w", id, pkg, err)
				}
				for _, entry := range advisory.Entries {
					for _, index := range entry.AffectedCPEIndices {
						used[index] = struct{}{}
					}
				}
				return nil
			})
		})
	})
	if err != nil {
		return err
	}
	data, err := json.Marshal(slices.Sorted(maps.Keys(used)))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// Checks of a build are serialized. A check interrupted before the
	// rename leaves only the temporary file, overwritten on the next check.
	temp := path + ".tmp"
	if err := os.WriteFile(temp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(temp, path)
}

// readRedHatIndex reads the sorted CPE indices that a scan searches.
func readRedHatIndex(path string) ([]int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var used []int
	if err := json.Unmarshal(data, &used); err != nil {
		return nil, fmt.Errorf("failed to read the Red Hat advisory CPE indices: %w", err)
	}
	if !slices.IsSorted(used) {
		return nil, errors.New("the Red Hat advisory CPE indices are not sorted")
	}
	return used, nil
}

// redHatScanner wraps Trivy's Red Hat driver. Trivy chooses suppliers and
// filters out third-party packages and gpg-pubkey before calling Detect.
type redHatScanner struct {
	*redhat.Scanner
	dir         string
	unsupported string
}

// Detect matches the packages when the database has advisories for at
// least one of their products. With no such advisory Trivy can find
// nothing; it would also fail on a package with no CPE mapping at all.
// Its end-of-life check runs independently of Detect.
func (s *redHatScanner) Detect(ctx context.Context, release string, repository *ftypes.Repository, packages []ftypes.Package) ([]types.DetectedVulnerability, error) {
	if len(packages) == 0 {
		return nil, nil
	}
	used, err := readRedHatIndex(filepath.Join(s.dir, redHatIndexFile))
	if err != nil {
		return nil, err
	}

	repos, nvrs := redHatProducts(release, packages)
	db := trivydb.Config{}
	covered, err := usesRedHatProduct(used, repos, db.RedHatRepoToCPEs)
	if !covered && err == nil {
		covered, err = usesRedHatProduct(used, nvrs, db.RedHatNVRToCPEs)
	}
	if err != nil {
		return nil, err
	}
	if !covered {
		s.unsupported = distributionName(ftypes.RedHat, release)
		return nil, nil
	}
	return s.Scanner.Detect(ctx, release, repository, packages)
}

// redHatContentSuffix is the generic version suffix that Trivy strips
// from repositories. An EUS suffix such as __9_DOT_2 stays.
var redHatContentSuffix = regexp.MustCompile(`__\d+$`)

// redHatProducts collects the distinct repository and NVR keys that
// Trivy's redhat.Scanner looks up. Only a package without BuildInfo uses
// the detector's default content sets; there are none for RHEL 10.
func redHatProducts(release string, packages []ftypes.Package) (repos, nvrs map[string]struct{}) {
	repos, nvrs = make(map[string]struct{}), make(map[string]struct{})
	major := osver.Major(release)
	for _, pkg := range packages {
		if info := pkg.BuildInfo; info != nil {
			for _, repo := range info.ContentSets {
				repos[redHatContentSuffix.ReplaceAllString(repo, "")] = struct{}{}
			}
			nvrs[info.Nvr+"-"+info.Arch] = struct{}{}
			continue
		}
		nvrs[""] = struct{}{}
		switch major {
		case "6", "7":
			repos["rhel-"+major+"-server-rpms"] = struct{}{}
			repos["rhel-"+major+"-server-extras-rpms"] = struct{}{}
		case "8", "9":
			repos["rhel-"+major+"-for-x86_64-baseos-rpms"] = struct{}{}
			repos["rhel-"+major+"-for-x86_64-appstream-rpms"] = struct{}{}
		}
	}
	return repos, nvrs
}

// usesRedHatProduct reports whether any key maps to an index used by an
// advisory, regardless of whether the image contains the affected package.
func usesRedHatProduct(used []int, keys map[string]struct{}, lookup func(string) ([]int, error)) (bool, error) {
	for key := range keys {
		indices, err := lookup(key)
		if err != nil {
			return false, err
		}
		for _, index := range indices {
			if _, found := slices.BinarySearch(used, index); found {
				return true, nil
			}
		}
	}
	return false, nil
}
