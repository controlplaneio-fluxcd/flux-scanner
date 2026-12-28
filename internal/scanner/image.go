// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	// The reference package accepts a digest only when its hash is linked
	// into the program, so the hashes of the digests are linked here.
	_ "crypto/sha256"
	_ "crypto/sha512"
	"errors"
	"fmt"
	"strings"

	"github.com/distribution/reference"
)

// DockerHub is the registry of Docker Hub in an ImageName,
// whatever name the reference had for it.
const DockerHub = "docker.io"

var (
	// ErrImageReference is the error of a text that is not an image
	// reference: it does not follow the grammar of the container runtimes,
	// it has a scheme, or it is a digest without a repository.
	ErrImageReference = errors.New("image reference is not valid")

	// ErrImageName is the error of an image reference that has no name of
	// its own in lower case: its name would be the one of another image.
	ErrImageName = errors.New("image name is not valid in lower case")
)

// ImageName is an image reference in the one form every spelling of it is
// brought to, so that two references to the same image compare as equal.
type ImageName struct {
	// Registry is the host of the registry in lower case,
	// with its port when it has one. Docker Hub is docker.io.
	Registry string

	// Repository is the path of the image in the registry. An official
	// image of Docker Hub is under library, such as library/busybox.
	Repository string

	// Tag is the tag of the reference, empty when it has none. It is not
	// part of the name of the image: a tag says nothing certain about the
	// content, so Name and String leave it out.
	Tag string

	// Digest is the digest of the reference, such as sha256:1789cb99...,
	// empty when it has none.
	Digest string
}

// Name returns the registry and the repository of the image,
// such as docker.io/library/busybox.
func (n ImageName) Name() string {
	return n.Registry + "/" + n.Repository
}

// String returns the image as <registry>/<repository>@<digest>,
// and as <registry>/<repository> when it has no digest.
func (n ImageName) String() string {
	if n.Digest == "" {
		return n.Name()
	}
	return n.Name() + "@" + n.Digest
}

// ParseImageName reads an image reference with the grammar of the container
// runtimes and returns it in the one form in which images are compared.
// It is the only place where an image reference is read.
//
// A reference without a registry is one of Docker Hub, and an official image
// of Docker Hub is under library: busybox is docker.io/library/busybox. The
// three names of Docker Hub, docker.io, index.docker.io and
// registry-1.docker.io, are one registry. The tag and the digest are
// optional and are returned apart from the name.
//
// The registry is lower-cased, as host names do not depend on the letter
// case, and the name is read a second time in that spelling, so that the
// rules of Docker Hub apply to it too: Docker.IO/busybox is the same image
// as busybox. The second reading must leave the registry where it is. It
// does not for a first segment that is a registry by its upper-case letter
// only, such as Team in Team/app: team/app is an image of Docker Hub. Such
// a reference fails with ErrImageName, since its name would be the one of
// another image.
//
// What is not an image reference fails with ErrImageReference, which wraps
// the reason the grammar gives. That holds for a digest on its own, such as
// the sha256:... a container runtime reports for an image it did not pull,
// which the grammar would read as the image sha256 of Docker Hub with a tag.
// It also holds for a reference with a scheme, such as docker://... and
// docker-pullable://..., which the grammar refuses, and for a reference with
// a space around it.
func ParseImageName(ref string) (ImageName, error) {
	if isDigest(ref) {
		return ImageName{}, ErrImageReference
	}
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return ImageName{}, fmt.Errorf("%w: %w", ErrImageReference, err)
	}

	registry := strings.ToLower(reference.Domain(named))
	switch registry {
	case "index.docker.io", "registry-1.docker.io":
		registry = DockerHub
	}
	again, err := reference.ParseNormalizedNamed(registry + "/" + reference.Path(named))
	if err != nil || reference.Domain(again) != registry {
		return ImageName{}, ErrImageName
	}

	name := ImageName{Registry: registry, Repository: reference.Path(again)}
	if tagged, ok := named.(reference.Tagged); ok {
		name.Tag = tagged.Tag()
	}
	if digested, ok := named.(reference.Digested); ok {
		name.Digest = digested.Digest().String()
	}
	return name, nil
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
