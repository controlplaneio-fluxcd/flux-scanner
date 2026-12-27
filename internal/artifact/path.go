// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package artifact

import (
	// The reference package accepts a digest only when its hash is linked
	// into the program, so the two that get a file are linked here.
	_ "crypto/sha256"
	_ "crypto/sha512"
	"errors"
	"path"
	"regexp"
	"strings"

	"github.com/distribution/reference"
)

const (
	// maxNameLength is the longest registry and the longest repository,
	// in bytes, that get a file. It is the limit of a file name on Linux
	// and of a repository in the registries.
	maxNameLength = 255

	// digestFileLength is the number of hex characters
	// of the digest in the name of a file.
	digestFileLength = 12

	// dockerHubLegacy is the old name of Docker Hub,
	// which the reference package writes as docker.io.
	dockerHubLegacy = "index.docker.io"
)

var (
	// digestRegexp matches a digest of the two algorithms that get a file.
	digestRegexp = regexp.MustCompile(`^(?:sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128})$`)

	// platformRegexp matches an operating system, an architecture or the
	// variant of an architecture. It has no dash, so the name of a file
	// splits into digest, os, arch and variant, and it is short, so the
	// name of a file stays under the limit of Linux.
	platformRegexp = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
)

// The reasons why a scanned image gets no file. They are written to the
// error column of the index and never repeat the reference, which is in
// the image column.
var (
	errBadReference = errors.New("image reference is not valid")
	errNoDigest     = errors.New("image reference has no digest")
	errBadDigest    = errors.New("image digest is not a sha256 or sha512 digest")
	errBadName      = errors.New("image name cannot be used as a file path")
	errBadPlatform  = errors.New("image platform cannot be used as a file name")
	errFileTaken    = errors.New("file name is taken by another image")
)

// imageName is an image in the form every reference to it is brought to:
// the registry in lower case, the repository and the digest.
type imageName struct {
	registry   string
	repository string
	digest     string
}

// String returns the name as it is written to the index:
// <registry>/<repository>@<digest>.
func (n imageName) String() string {
	return n.registry + "/" + n.repository + "@" + n.digest
}

// parseImageName reads an image reference with the grammar of the container
// runtimes and returns the name of the image, or the reason why it has none.
//
// The reference must have a digest. A tag is ignored. A reference without a
// registry is one of Docker Hub, and an official image of Docker Hub is under
// library: busybox is docker.io/library/busybox. A digest on its own and a
// reference with a scheme are not image names.
//
// The registry is lower-cased, as host names do not depend on the letter
// case, and the name is read a second time in that spelling, so that the
// rules of Docker Hub apply to it too: Docker.IO/busybox is the same image
// as busybox. The second reading must leave the registry where it is. It
// does not for a first segment that is a registry by its upper-case letter
// only, such as Team in Team/app: team/app is an image of Docker Hub. Such
// a reference gets no name, since its name would be the one of another image.
//
// The reference comes from a pod and is not trusted. What the grammar of
// the reference package (v0.6.0, regexp.go) guarantees about a name it
// accepts was read there and is checked by the tests of this package:
//
//   - The whole reference is matched by one anchored expression, so nothing
//     comes before or after the name, the tag and the digest.
//   - The repository is one or more segments joined by a forward slash. A
//     segment is lower-case letters and digits, with a dot, one or two
//     underscores or dashes only between them. No segment is empty, a dot
//     or two dots, and none holds a backslash. The repository is at most
//     255 characters.
//   - The registry is a host name of letters, digits, dashes and dots that
//     starts and ends with a letter or a digit, or an IPv6 address in
//     brackets, with an optional port. It has no slash. Its length has no
//     limit, which is why it is checked here.
//
// The package does not rely on that alone: safeSegments checks the segments
// of the name again, and the files are created through an os.Root.
func parseImageName(ref string) (imageName, error) {
	if digestRegexp.MatchString(ref) {
		return imageName{}, errBadReference
	}

	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		if _, digest, found := strings.Cut(ref, "@"); found && !digestRegexp.MatchString(digest) {
			return imageName{}, errBadDigest
		}
		return imageName{}, errBadReference
	}
	digested, ok := named.(reference.Digested)
	if !ok {
		return imageName{}, errNoDigest
	}
	digest := digested.Digest().String()
	if !digestRegexp.MatchString(digest) {
		return imageName{}, errBadDigest
	}

	lower := strings.ToLower(reference.Domain(named))
	again, err := reference.ParseNormalizedNamed(lower + "/" + reference.Path(named))
	if err != nil || (reference.Domain(again) != lower && lower != dockerHubLegacy) {
		return imageName{}, errBadName
	}
	registry, repository := reference.Domain(again), reference.Path(again)

	if len(registry) > maxNameLength || len(repository) > maxNameLength || !safeSegments(registry+"/"+repository) {
		return imageName{}, errBadName
	}
	return imageName{registry: registry, repository: repository, digest: digest}, nil
}

// safeSegments says whether every segment of a name can be a directory
// under the images directory: none is empty, a dot or two dots, and none
// holds a backslash or a zero byte.
func safeSegments(name string) bool {
	for segment := range strings.SplitSeq(name, "/") {
		if segment == "" || segment == "." || segment == ".." || strings.ContainsAny(segment, "\\\x00") {
			return false
		}
	}
	return true
}

// imageFile returns the path in the archive of the file of an image:
// images/<registry>/<repository>/<first 12 hex of the digest>-<os>-<arch>.csv.
// An architecture with a variant, such as arm/v7, is written as arm-v7.
// It fails when the platform cannot be part of a file name.
func imageFile(name imageName, osName, arch string) (string, error) {
	arch, variant, hasVariant := strings.Cut(arch, "/")
	if !platformRegexp.MatchString(osName) || !platformRegexp.MatchString(arch) {
		return "", errBadPlatform
	}
	platform := osName + "-" + arch
	if hasVariant {
		if !platformRegexp.MatchString(variant) {
			return "", errBadPlatform
		}
		platform += "-" + variant
	}

	_, hex, _ := strings.Cut(name.digest, ":")
	return path.Join(ImagesDir, name.registry, name.repository, hex[:digestFileLength]+"-"+platform+".csv"), nil
}

// fileSet holds the paths given to the images so far,
// so that two images never share a file.
type fileSet struct {
	files map[string]struct{}
	dirs  map[string]struct{}
}

// newFileSet returns an empty set.
func newFileSet() *fileSet {
	return &fileSet{
		files: make(map[string]struct{}),
		dirs:  make(map[string]struct{}),
	}
}

// add takes a path for an image and returns false when it cannot be taken:
// another image has it, or one of the two paths is a directory of the other.
// The paths are compared as they are: a path made by imageFile has no
// upper-case letter.
func (s *fileSet) add(file string) bool {
	if _, ok := s.files[file]; ok {
		return false
	}
	if _, ok := s.dirs[file]; ok {
		return false
	}
	for dir := path.Dir(file); dir != "."; dir = path.Dir(dir) {
		if _, ok := s.files[dir]; ok {
			return false
		}
	}

	s.files[file] = struct{}{}
	for dir := path.Dir(file); dir != "."; dir = path.Dir(dir) {
		s.dirs[dir] = struct{}{}
	}
	return true
}
