// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"strings"
	"testing"

	. "github.com/onsi/gomega"
)

func TestParseImageName(t *testing.T) {
	const hex = "1789cb9924bd" + "0000000000000000000000000000000000000000000000000000"
	d := "sha256:" + hex
	sha384 := "sha384:" + hex + hex[:32]
	sha512 := "sha512:" + hex + hex
	longRepository := strings.Repeat("a", 255)
	longRegistry := strings.Repeat("a.", 126) + "com"

	tests := []struct {
		name string
		ref  string
		want ImageName
		// wantErr is the error the reference fails with.
		wantErr error
		// wantReason is a part of the reason the grammar gives.
		wantReason string
	}{
		{
			name: "a registry, a repository and a digest",
			ref:  "docker.io/valkey/valkey@" + d,
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Digest: d},
		},
		{
			name: "a tag",
			ref:  "ghcr.io/nubis-weather/nubis:v1",
			want: ImageName{Registry: "ghcr.io", Repository: "nubis-weather/nubis", Tag: "v1"},
		},
		{
			name: "a tag and a digest",
			ref:  "docker.io/valkey/valkey:9.2.2@" + d,
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Tag: "9.2.2", Digest: d},
		},
		{
			name: "no tag and no digest",
			ref:  "ghcr.io/fluxcd/source-controller",
			want: ImageName{Registry: "ghcr.io", Repository: "fluxcd/source-controller"},
		},
		{
			name: "no registry is Docker Hub, and its official images are under library",
			ref:  "busybox",
			want: ImageName{Registry: "docker.io", Repository: "library/busybox"},
		},
		{
			name: "no registry and a tag",
			ref:  "busybox:1.37",
			want: ImageName{Registry: "docker.io", Repository: "library/busybox", Tag: "1.37"},
		},
		{
			name: "no registry and a repository of two segments",
			ref:  "valkey/valkey:8.1",
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Tag: "8.1"},
		},
		{
			name: "an official image of Docker Hub without library",
			ref:  "docker.io/busybox@" + d,
			want: ImageName{Registry: "docker.io", Repository: "library/busybox", Digest: d},
		},
		{
			name: "the old name of Docker Hub",
			ref:  "index.docker.io/valkey/valkey:8.1",
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Tag: "8.1"},
		},
		{
			name: "the old name of Docker Hub and an official image",
			ref:  "index.docker.io/busybox",
			want: ImageName{Registry: "docker.io", Repository: "library/busybox"},
		},
		{
			name: "the registry of Docker Hub",
			ref:  "registry-1.docker.io/valkey/valkey:8.1",
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Tag: "8.1"},
		},
		{
			name: "the registry of Docker Hub and an official image",
			ref:  "registry-1.docker.io/busybox@" + d,
			want: ImageName{Registry: "docker.io", Repository: "library/busybox", Digest: d},
		},
		{
			name: "Docker Hub in another letter case",
			ref:  "Docker.IO/busybox",
			want: ImageName{Registry: "docker.io", Repository: "library/busybox"},
		},
		{
			name: "the old name of Docker Hub in another letter case",
			ref:  "INDEX.Docker.io/team/app:v1@" + d,
			want: ImageName{Registry: "docker.io", Repository: "team/app", Tag: "v1", Digest: d},
		},
		{
			name: "the registry of Docker Hub in another letter case",
			ref:  "Registry-1.Docker.IO/busybox",
			want: ImageName{Registry: "docker.io", Repository: "library/busybox"},
		},
		{
			name: "a name that looks like a host is a repository of Docker Hub",
			ref:  "docker.io@" + d,
			want: ImageName{Registry: "docker.io", Repository: "library/docker.io", Digest: d},
		},
		{
			name: "the registry is lower-cased",
			ref:  "GHCR.io/nubis-weather/nubis:v1@" + d,
			want: ImageName{Registry: "ghcr.io", Repository: "nubis-weather/nubis", Tag: "v1", Digest: d},
		},
		{
			name: "localhost is a registry",
			ref:  "localhost/app",
			want: ImageName{Registry: "localhost", Repository: "app"},
		},
		{
			name: "a registry with a port",
			ref:  "registry:5000/app:v1",
			want: ImageName{Registry: "registry:5000", Repository: "app", Tag: "v1"},
		},
		{
			name: "a registry by IPv4 address",
			ref:  "10.0.0.1:5000/app@" + d,
			want: ImageName{Registry: "10.0.0.1:5000", Repository: "app", Digest: d},
		},
		{
			name: "a registry by IPv6 address",
			ref:  "[FD00::1]:5000/app@" + d,
			want: ImageName{Registry: "[fd00::1]:5000", Repository: "app", Digest: d},
		},
		{
			name: "a registry with a port and a long path",
			ref:  "registry.example.com:5000/mirror/docker.io/valkey/valkey:8.1",
			want: ImageName{Registry: "registry.example.com:5000", Repository: "mirror/docker.io/valkey/valkey", Tag: "8.1"},
		},
		{
			name: "the separators of a repository",
			ref:  "quay.io/a.b/c_d/e__f/g--h@" + d,
			want: ImageName{Registry: "quay.io", Repository: "a.b/c_d/e__f/g--h", Digest: d},
		},
		{
			name: "a 255-byte repository",
			ref:  "ghcr.io/" + longRepository + "@" + d,
			want: ImageName{Registry: "ghcr.io", Repository: longRepository, Digest: d},
		},
		{
			name: "a 255-byte registry",
			ref:  longRegistry + "/app@" + d,
			want: ImageName{Registry: longRegistry, Repository: "app", Digest: d},
		},
		{
			name: "a sha384 digest",
			ref:  "docker.io/valkey/valkey@" + sha384,
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Digest: sha384},
		},
		{
			name: "a sha512 digest",
			ref:  "docker.io/valkey/valkey@" + sha512,
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Digest: sha512},
		},
		{
			name: "an image named sha256 with a tag that is not hex",
			ref:  "sha256:latest",
			want: ImageName{Registry: "docker.io", Repository: "library/sha256", Tag: "latest"},
		},
		{
			name: "an image with the hex of a commit as its tag",
			ref:  "app:3f2a9c1d0e4b5a6978877665544332211000ffee",
			want: ImageName{Registry: "docker.io", Repository: "library/app", Tag: "3f2a9c1d0e4b5a6978877665544332211000ffee"},
		},
		{
			name:    "no reference",
			ref:     "",
			wantErr: ErrImageReference,
		},
		{
			name:    "a sha256 digest on its own",
			ref:     d,
			wantErr: ErrImageReference,
		},
		{
			name:    "a sha256 digest on its own in upper case",
			ref:     "sha256:" + strings.ToUpper(hex),
			wantErr: ErrImageReference,
		},
		{
			name:    "a short sha256 digest on its own",
			ref:     "sha256:1789cb9924bd",
			wantErr: ErrImageReference,
		},
		{
			name:    "a sha384 digest on its own",
			ref:     sha384,
			wantErr: ErrImageReference,
		},
		{
			name:    "a sha512 digest on its own",
			ref:     sha512,
			wantErr: ErrImageReference,
		},
		{
			name:    "the name of an algorithm and a colon",
			ref:     "sha256:",
			wantErr: ErrImageReference,
		},
		{
			name:       "the hex of a digest on its own",
			ref:        hex,
			wantErr:    ErrImageReference,
			wantReason: "64-byte hexadecimal",
		},
		{
			name:       "the scheme of the container runtime",
			ref:        "docker://docker.io/valkey/valkey@" + d,
			wantErr:    ErrImageReference,
			wantReason: "invalid reference format",
		},
		{
			name:       "the scheme of the Docker runtime",
			ref:        "docker-pullable://docker.io/valkey/valkey@" + d,
			wantErr:    ErrImageReference,
			wantReason: "invalid reference format",
		},
		{
			name:       "the scheme of a container ID",
			ref:        "containerd://" + hex,
			wantErr:    ErrImageReference,
			wantReason: "invalid reference format",
		},
		{
			name:       "the scheme of a web address",
			ref:        "https://docker.io/valkey/valkey",
			wantErr:    ErrImageReference,
			wantReason: "invalid reference format",
		},
		{
			name:       "the scheme of an OCI artifact",
			ref:        "oci://ghcr.io/nubis-weather/nubis:v1",
			wantErr:    ErrImageReference,
			wantReason: "invalid reference format",
		},
		{
			name:       "a space in front",
			ref:        " busybox",
			wantErr:    ErrImageReference,
			wantReason: "invalid reference format",
		},
		{
			name:       "a space inside",
			ref:        "docker.io/valkey/valkey :8.1",
			wantErr:    ErrImageReference,
			wantReason: "invalid reference format",
		},
		{
			name:       "a repository with an upper-case letter",
			ref:        "docker.io/Valkey/valkey",
			wantErr:    ErrImageReference,
			wantReason: "must be lowercase",
		},
		{
			name:       "a repository that leaves the directory",
			ref:        "docker.io/../valkey@" + d,
			wantErr:    ErrImageReference,
			wantReason: "invalid reference format",
		},
		{
			name:       "a tag without a value",
			ref:        "docker.io/valkey/valkey:",
			wantErr:    ErrImageReference,
			wantReason: "invalid reference format",
		},
		{
			name:       "a digest that is too short",
			ref:        "docker.io/valkey/valkey@sha256:1789cb99",
			wantErr:    ErrImageReference,
			wantReason: "invalid reference format",
		},
		{
			name:       "a digest of an algorithm that is not known",
			ref:        "docker.io/valkey/valkey@md5:" + hex[:32],
			wantErr:    ErrImageReference,
			wantReason: "unsupported digest algorithm",
		},
		{
			name:       "a repository that is too long",
			ref:        "ghcr.io/" + strings.Repeat("a", 256),
			wantErr:    ErrImageReference,
			wantReason: "must not be more than 255 characters",
		},
		{
			name:    "a registry by its upper-case letter only",
			ref:     "Team/app@" + d,
			wantErr: ErrImageName,
		},
		{
			name:    "a registry by its upper-case letter only, and a tag",
			ref:     "Registry/team/app:v1",
			wantErr: ErrImageName,
		},
		{
			name:    "a repository that is too long under library",
			ref:     "Docker.IO/" + strings.Repeat("a", 255),
			wantErr: ErrImageName,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			got, err := ParseImageName(tt.ref)
			if tt.wantErr != nil {
				g.Expect(err).To(MatchError(tt.wantErr))
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantReason)))
				g.Expect(got).To(Equal(ImageName{}))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(got).To(Equal(tt.want))

			// A name is read as itself, without its tag:
			// it is the one spelling of the image.
			tt.want.Tag = ""
			again, err := ParseImageName(got.String())
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(again).To(Equal(tt.want))
		})
	}
}

func TestImageName_String(t *testing.T) {
	tests := []struct {
		name       string
		image      ImageName
		wantName   string
		wantString string
	}{
		{
			name: "a digest",
			image: ImageName{
				Registry:   "docker.io",
				Repository: "valkey/valkey",
				Digest:     "sha256:1789cb9924bd",
			},
			wantName:   "docker.io/valkey/valkey",
			wantString: "docker.io/valkey/valkey@sha256:1789cb9924bd",
		},
		{
			name: "the tag is left out",
			image: ImageName{
				Registry:   "docker.io",
				Repository: "valkey/valkey",
				Tag:        "9.2.2",
				Digest:     "sha256:1789cb9924bd",
			},
			wantName:   "docker.io/valkey/valkey",
			wantString: "docker.io/valkey/valkey@sha256:1789cb9924bd",
		},
		{
			name:       "no digest",
			image:      ImageName{Registry: "localhost:5000", Repository: "app", Tag: "v1"},
			wantName:   "localhost:5000/app",
			wantString: "localhost:5000/app",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(tt.image.Name()).To(Equal(tt.wantName))
			g.Expect(tt.image.String()).To(Equal(tt.wantString))
		})
	}
}
