// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"errors"
	"strings"

	"github.com/distribution/reference"
	"github.com/package-url/packageurl-go"
)

const (
	// qualifierRepositoryURL is the qualifier of an image package URL
	// that holds the registry and the repository of the image.
	qualifierRepositoryURL = "repository_url"

	// dockerHub is the name under which the registry of Docker Hub is compared.
	dockerHub = "docker.io"
)

// imagePURL returns the package URL of the image a pod names, which is what
// an image product of a statement is matched against. It returns false when
// the reference cannot be parsed, and when it is a digest without a
// repository, such as the image ID sha256:... of a container runtime, which
// would otherwise read as the image sha256 of Docker Hub with a tag.
//
// The name is the last element of the repository, so that an image keeps its
// name in every registry and under every path. The version is the digest,
// when the reference has one. The repository_url qualifier holds the registry
// and the repository. A reference without a registry is one of Docker Hub, as
// it is for the container runtime: valkey is docker.io/library/valkey.
//
// The tag is left out on purpose. In app:patched@sha256:... the runtime runs
// the digest and the tag says nothing about the content, so a statement must
// not be able to match on it. A statement with a tag qualifier asks for more
// than the image shows and never matches.
func imagePURL(ref string) (packageurl.PackageURL, bool) {
	if isDigest(ref) {
		return packageurl.PackageURL{}, false
	}
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return packageurl.PackageURL{}, false
	}

	path := reference.Path(named)
	purl := packageurl.PackageURL{
		Type: packageurl.TypeOCI,
		Name: path[strings.LastIndex(path, "/")+1:],
		Qualifiers: packageurl.Qualifiers{
			{Key: qualifierRepositoryURL, Value: repository(named)},
		},
	}
	if digested, ok := named.(reference.Digested); ok {
		purl.Version = digested.Digest().String()
	}
	return purl, true
}

// isDigest says whether an image reference is only a digest: the name of a
// hash algorithm, a colon and hex digits of any length and letter case.
func isDigest(ref string) bool {
	algorithm, hex, ok := strings.Cut(ref, ":")
	if !ok {
		return false
	}
	switch algorithm {
	case "sha256", "sha384", "sha512":
	default:
		return false
	}
	for _, c := range hex {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}

// matchImage says whether the package URL of an image product of a statement
// matches the package URL of the image a pod names. The rule is the one of
// matchPURL, except for the version, which is a digest and is compared as it
// is written.
func matchImage(statement, image *packageurl.PackageURL) bool {
	if statement.Version != "" && statement.Version != image.Version {
		return false
	}
	return matchPURL(statement, image)
}

// normalizeRepository returns the value of a repository_url qualifier in the
// form in which imagePURL writes it, so that the two compare as strings:
// docker.io/valkey, index.docker.io/library/valkey and valkey all become
// docker.io/library/valkey. It fails when the value is not a registry and
// repository, or when it carries a tag or a digest.
func normalizeRepository(value string) (string, error) {
	named, err := reference.ParseNormalizedNamed(value)
	if err != nil {
		return "", err
	}
	if !reference.IsNameOnly(named) {
		return "", errors.New("it must not have a tag or a digest")
	}
	return repository(named), nil
}

// repository returns the registry and the repository of an image reference.
// The registry is lower-cased, as host names do not depend on the letter
// case. The three names of Docker Hub become docker.io, and its official
// images are under library, as Grype writes them.
func repository(named reference.Named) string {
	registry, path := strings.ToLower(reference.Domain(named)), reference.Path(named)
	switch registry {
	case dockerHub, "index.docker.io", "registry-1.docker.io":
		registry = dockerHub
		if !strings.Contains(path, "/") {
			path = "library/" + path
		}
	}
	return registry + "/" + path
}
