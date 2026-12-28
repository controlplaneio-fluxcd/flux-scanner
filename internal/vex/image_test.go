// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"testing"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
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
			name:   "no registry and no path",
			ref:    "valkey:8.1",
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
			name: "a sha256 digest without a repository",
			ref:  testDigest,
		},
		{
			name: "a repository in upper case",
			ref:  "ghcr.io/FluxCD/source-controller",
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
	g := NewWithT(t)
	g.Expect(normalizeRepository("docker.io/valkey")).To(Equal("docker.io/library/valkey"))

	for _, ref := range []string{"docker.io/valkey/valkey:8.1", valkeyImage} {
		got, err := normalizeRepository(ref)
		g.Expect(err).To(MatchError("it must not have a tag or a digest"), ref)
		g.Expect(got).To(BeEmpty())
	}
	got, err := normalizeRepository("https://docker.io/valkey/valkey")
	g.Expect(err).To(MatchError(scanner.ErrImageReference))
	g.Expect(got).To(BeEmpty())
}
