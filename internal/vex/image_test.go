// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"testing"

	. "github.com/onsi/gomega"
)

const (
	// testDigest is the digest of the image in the tests.
	testDigest = "sha256:" + testDigestHex

	// testDigestHex is the hex part of testDigest.
	testDigestHex = "9c1f2d6e0b7a4c3d8e5f60718293a4b5c6d7e8f9011223344556677889900aab"

	// valkeyImage is the reference of the image in the tests, as a pod names it.
	valkeyImage = "docker.io/valkey/valkey@" + testDigest
)

func TestImagePURL(t *testing.T) {
	tests := []struct {
		name   string
		ref    string
		want   string
		wantOK bool
	}{
		{
			name:   "a digest",
			ref:    valkeyImage,
			want:   "pkg:oci/valkey@sha256:" + testDigestHex + "?repository_url=docker.io%2Fvalkey%2Fvalkey",
			wantOK: true,
		},
		{
			name:   "a sha512 digest",
			ref:    "docker.io/valkey/valkey@sha512:" + testDigestHex + testDigestHex,
			want:   "pkg:oci/valkey@sha512:" + testDigestHex + testDigestHex + "?repository_url=docker.io%2Fvalkey%2Fvalkey",
			wantOK: true,
		},
		{
			name:   "a tag",
			ref:    "docker.io/valkey/valkey:8.1",
			want:   "pkg:oci/valkey?repository_url=docker.io%2Fvalkey%2Fvalkey",
			wantOK: true,
		},
		{
			name:   "a tag and a digest",
			ref:    "docker.io/valkey/valkey:8.1@" + testDigest,
			want:   "pkg:oci/valkey@sha256:" + testDigestHex + "?repository_url=docker.io%2Fvalkey%2Fvalkey",
			wantOK: true,
		},
		{
			name:   "no tag and no digest",
			ref:    "ghcr.io/fluxcd/source-controller",
			want:   "pkg:oci/source-controller?repository_url=ghcr.io%2Ffluxcd%2Fsource-controller",
			wantOK: true,
		},
		{
			name:   "no registry",
			ref:    "valkey/valkey:8.1",
			want:   "pkg:oci/valkey?repository_url=docker.io%2Fvalkey%2Fvalkey",
			wantOK: true,
		},
		{
			name:   "no registry and no path",
			ref:    "valkey:8.1",
			want:   "pkg:oci/valkey?repository_url=docker.io%2Flibrary%2Fvalkey",
			wantOK: true,
		},
		{
			name:   "the old name of Docker Hub",
			ref:    "index.docker.io/valkey/valkey:8.1",
			want:   "pkg:oci/valkey?repository_url=docker.io%2Fvalkey%2Fvalkey",
			wantOK: true,
		},
		{
			name:   "the registry of Docker Hub",
			ref:    "registry-1.docker.io/valkey/valkey:8.1",
			want:   "pkg:oci/valkey?repository_url=docker.io%2Fvalkey%2Fvalkey",
			wantOK: true,
		},
		{
			name:   "the registry of Docker Hub and an official image",
			ref:    "registry-1.docker.io/valkey:8.1",
			want:   "pkg:oci/valkey?repository_url=docker.io%2Flibrary%2Fvalkey",
			wantOK: true,
		},
		{
			name:   "a registry with a port and a long path",
			ref:    "registry.example.com:5000/mirror/docker.io/valkey/valkey:8.1",
			want:   "pkg:oci/valkey?repository_url=registry.example.com:5000%2Fmirror%2Fdocker.io%2Fvalkey%2Fvalkey",
			wantOK: true,
		},
		{
			name:   "a registry in upper case",
			ref:    "GHCR.io/fluxcd/source-controller:v1.8.0",
			want:   "pkg:oci/source-controller?repository_url=ghcr.io%2Ffluxcd%2Fsource-controller",
			wantOK: true,
		},
		{
			name: "empty",
			ref:  "",
		},
		{
			name: "a space",
			ref:  "docker.io/valkey/valkey :8.1",
		},
		{
			name: "a repository in upper case",
			ref:  "ghcr.io/FluxCD/source-controller",
		},
		{
			name: "a digest that is too short",
			ref:  "docker.io/valkey/valkey@sha256:9c1f2d6e",
		},
		{
			name: "the hex of a digest without a repository",
			ref:  testDigestHex,
		},
		{
			name: "a sha256 digest without a repository",
			ref:  testDigest,
		},
		{
			name: "a sha256 digest in upper case without a repository",
			ref:  "sha256:9C1F2D6E0B7A4C3D8E5F60718293A4B5C6D7E8F9011223344556677889900AAB",
		},
		{
			name: "a short sha256 digest without a repository",
			ref:  "sha256:9c1f2d6e0b7a",
		},
		{
			name: "a sha384 digest without a repository",
			ref:  "sha384:" + testDigestHex + testDigestHex[:32],
		},
		{
			name: "a sha512 digest without a repository",
			ref:  "sha512:" + testDigestHex + testDigestHex,
		},
		{
			name: "the name of an algorithm and a colon",
			ref:  "sha256:",
		},
		{
			name:   "an image named sha256 with a tag that is not hex",
			ref:    "sha256:latest",
			want:   "pkg:oci/sha256?repository_url=docker.io%2Flibrary%2Fsha256",
			wantOK: true,
		},
		{
			name:   "an image with the hex of a commit as its tag",
			ref:    "ghcr.io/example/app:3f2a9c1d0e4b5a6978877665544332211000ffee",
			want:   "pkg:oci/app?repository_url=ghcr.io%2Fexample%2Fapp",
			wantOK: true,
		},
		{
			name:   "an image without a registry with the hex of a commit as its tag",
			ref:    "app:3f2a9c1d0e4b5a6978877665544332211000ffee",
			want:   "pkg:oci/app?repository_url=docker.io%2Flibrary%2Fapp",
			wantOK: true,
		},
		{
			name: "the scheme of a container ID",
			ref:  "containerd://" + testDigestHex,
		},
		{
			name: "the scheme of a registry",
			ref:  "docker://docker.io/valkey/valkey:8.1",
		},
		{
			name: "a tag without a value",
			ref:  "docker.io/valkey/valkey:",
		},
		{
			name: "a URL",
			ref:  "https://docker.io/valkey/valkey",
		},
		{
			name: "the image ID of the Docker runtime",
			ref:  "docker-pullable://docker.io/valkey/valkey@" + testDigest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			got, ok := imagePURL(tt.ref)
			g.Expect(ok).To(Equal(tt.wantOK))
			if !tt.wantOK {
				return
			}
			g.Expect(got.String()).To(Equal(tt.want))
		})
	}
}

func TestNormalizeRepository(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    string
		wantErr string
	}{
		{
			name:  "a registry and a repository",
			value: "docker.io/valkey/valkey",
			want:  "docker.io/valkey/valkey",
		},
		{
			name:  "the old name of Docker Hub",
			value: "index.docker.io/valkey/valkey",
			want:  "docker.io/valkey/valkey",
		},
		{
			name:  "an official image of Docker Hub",
			value: "docker.io/valkey",
			want:  "docker.io/library/valkey",
		},
		{
			name:  "no registry",
			value: "valkey/valkey",
			want:  "docker.io/valkey/valkey",
		},
		{
			name:  "the registry of Docker Hub",
			value: "registry-1.docker.io/library/valkey",
			want:  "docker.io/library/valkey",
		},
		{
			name:  "the old name of Docker Hub in upper case and an official image",
			value: "Index.Docker.IO/valkey",
			want:  "docker.io/library/valkey",
		},
		{
			name:  "no registry and no path",
			value: "valkey",
			want:  "docker.io/library/valkey",
		},
		{
			name:  "a registry in upper case",
			value: "GHCR.IO/fluxcd/source-controller",
			want:  "ghcr.io/fluxcd/source-controller",
		},
		{
			name:  "a registry with a port",
			value: "localhost:5000/valkey",
			want:  "localhost:5000/valkey",
		},
		{
			name:    "a tag",
			value:   "docker.io/valkey/valkey:8.1",
			wantErr: "it must not have a tag or a digest",
		},
		{
			name:    "a digest",
			value:   valkeyImage,
			wantErr: "it must not have a tag or a digest",
		},
		{
			name:    "a URL",
			value:   "https://docker.io/valkey/valkey",
			wantErr: "invalid reference format",
		},
		{
			name:    "a repository in upper case",
			value:   "docker.io/Valkey/valkey",
			wantErr: "must be lowercase",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			got, err := normalizeRepository(tt.value)
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				g.Expect(got).To(BeEmpty())
				return
			}
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(got).To(Equal(tt.want))
		})
	}
}
