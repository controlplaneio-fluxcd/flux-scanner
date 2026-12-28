// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"errors"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// qualifierRepositoryURL is the qualifier of an image package URL
// that holds the registry and the repository of the image.
const qualifierRepositoryURL = "repository_url"

// imagePURL returns the package URL of the image a pod names, which is what
// an image product of a statement is matched against. The reference is read
// by scanner.ParseImageName, and false is returned for one it refuses, such
// as the image ID sha256:... of a container runtime.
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
	name, err := scanner.ParseImageName(ref)
	if err != nil {
		return packageurl.PackageURL{}, false
	}

	return packageurl.PackageURL{
		Type:    packageurl.TypeOCI,
		Name:    name.Repository[strings.LastIndex(name.Repository, "/")+1:],
		Version: name.Digest,
		Qualifiers: packageurl.Qualifiers{
			{Key: qualifierRepositoryURL, Value: name.Name()},
		},
	}, true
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
	name, err := scanner.ParseImageName(value)
	if err != nil {
		return "", err
	}
	if name.Tag != "" || name.Digest != "" {
		return "", errors.New("it must not have a tag or a digest")
	}
	return name.Name(), nil
}
