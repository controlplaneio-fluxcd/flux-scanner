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
	const vexHex = "9c1f2d6e0b7a4c3d8e5f60718293a4b5c6d7e8f9011223344556677889900aab"
	const vexDigest = "sha256:" + vexHex
	busyboxDigest := "sha256:5047a8649f16" + strings.Repeat("0", 52)
	longRepository := strings.Repeat("a", 255)
	longRegistry := strings.Repeat("a.", 126) + "com"

	for _, tt := range []struct {
		refs []string
		want ImageName
	}{
		{
			refs: []string{"docker.io/valkey/valkey@" + d},
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Digest: d},
		},
		{
			refs: []string{"ghcr.io/nubis-weather/nubis:v1"},
			want: ImageName{Registry: "ghcr.io", Repository: "nubis-weather/nubis", Tag: "v1"},
		},
		{
			refs: []string{"docker.io/valkey/valkey:9.2.2@" + d},
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Tag: "9.2.2", Digest: d},
		},
		{
			refs: []string{
				"ghcr.io/fluxcd/source-controller",
				"GHCR.IO/fluxcd/source-controller",
				"GHCR.io/fluxcd/source-controller",
			},
			want: ImageName{Registry: "ghcr.io", Repository: "fluxcd/source-controller"},
		},
		{
			refs: []string{
				"busybox",
				"index.docker.io/busybox",
				"Docker.IO/busybox",
				"Registry-1.Docker.IO/busybox",
			},
			want: ImageName{Registry: "docker.io", Repository: "library/busybox"},
		},
		{
			refs: []string{"busybox:1.37"},
			want: ImageName{Registry: "docker.io", Repository: "library/busybox", Tag: "1.37"},
		},
		{
			refs: []string{
				"valkey/valkey:8.1",
				"index.docker.io/valkey/valkey:8.1",
				"registry-1.docker.io/valkey/valkey:8.1",
			},
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Tag: "8.1"},
		},
		{
			refs: []string{
				"docker.io/busybox@" + d,
				"registry-1.docker.io/busybox@" + d,
			},
			want: ImageName{Registry: "docker.io", Repository: "library/busybox", Digest: d},
		},
		{
			refs: []string{"INDEX.Docker.io/team/app:v1@" + d},
			want: ImageName{Registry: "docker.io", Repository: "team/app", Tag: "v1", Digest: d},
		},
		{
			refs: []string{"docker.io@" + d},
			want: ImageName{Registry: "docker.io", Repository: "library/docker.io", Digest: d},
		},
		{
			refs: []string{"GHCR.io/nubis-weather/nubis:v1@" + d},
			want: ImageName{Registry: "ghcr.io", Repository: "nubis-weather/nubis", Tag: "v1", Digest: d},
		},
		{
			refs: []string{"localhost/app"},
			want: ImageName{Registry: "localhost", Repository: "app"},
		},
		{
			refs: []string{"registry:5000/app:v1"},
			want: ImageName{Registry: "registry:5000", Repository: "app", Tag: "v1"},
		},
		{
			refs: []string{"10.0.0.1:5000/app@" + d},
			want: ImageName{Registry: "10.0.0.1:5000", Repository: "app", Digest: d},
		},
		{
			refs: []string{"[FD00::1]:5000/app@" + d},
			want: ImageName{Registry: "[fd00::1]:5000", Repository: "app", Digest: d},
		},
		{
			refs: []string{"registry.example.com:5000/mirror/docker.io/valkey/valkey:8.1"},
			want: ImageName{Registry: "registry.example.com:5000", Repository: "mirror/docker.io/valkey/valkey", Tag: "8.1"},
		},
		{
			refs: []string{"quay.io/a.b/c_d/e__f/g--h@" + d},
			want: ImageName{Registry: "quay.io", Repository: "a.b/c_d/e__f/g--h", Digest: d},
		},
		{
			refs: []string{"ghcr.io/" + longRepository + "@" + d},
			want: ImageName{Registry: "ghcr.io", Repository: longRepository, Digest: d},
		},
		{
			refs: []string{longRegistry + "/app@" + d},
			want: ImageName{Registry: longRegistry, Repository: "app", Digest: d},
		},
		{
			refs: []string{"docker.io/valkey/valkey@" + sha384},
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Digest: sha384},
		},
		{
			refs: []string{"docker.io/valkey/valkey@" + sha512},
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Digest: sha512},
		},
		{
			refs: []string{"sha256:latest"},
			want: ImageName{Registry: "docker.io", Repository: "library/sha256", Tag: "latest"},
		},
		{
			refs: []string{"app:3f2a9c1d0e4b5a6978877665544332211000ffee"},
			want: ImageName{Registry: "docker.io", Repository: "library/app", Tag: "3f2a9c1d0e4b5a6978877665544332211000ffee"},
		},
		{
			refs: []string{"docker.io/valkey/valkey@sha512:" + vexHex + vexHex},
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Digest: "sha512:" + vexHex + vexHex},
		},
		{
			refs: []string{
				"registry-1.docker.io/valkey:8.1",
				"valkey:8.1",
				"registry-1.docker.io/library/valkey:8.1",
			},
			want: ImageName{Registry: "docker.io", Repository: "library/valkey", Tag: "8.1"},
		},
		{
			refs: []string{
				"GHCR.io/fluxcd/source-controller:v1.8.0",
				"ghcr.io/fluxcd/source-controller:v1.8.0",
			},
			want: ImageName{Registry: "ghcr.io", Repository: "fluxcd/source-controller", Tag: "v1.8.0"},
		},
		{
			refs: []string{"ghcr.io/example/app:3f2a9c1d0e4b5a6978877665544332211000ffee"},
			want: ImageName{Registry: "ghcr.io", Repository: "example/app", Tag: "3f2a9c1d0e4b5a6978877665544332211000ffee"},
		},
		{
			refs: []string{
				"docker.io/valkey/valkey",
				"index.docker.io/valkey/valkey",
				"valkey/valkey",
			},
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey"},
		},
		{
			refs: []string{
				"registry-1.docker.io/library/valkey",
				"Index.Docker.IO/valkey",
				"valkey",
				"docker.io/library/valkey",
				"docker.io/valkey",
			},
			want: ImageName{Registry: "docker.io", Repository: "library/valkey"},
		},
		{
			refs: []string{"localhost:5000/valkey"},
			want: ImageName{Registry: "localhost:5000", Repository: "valkey"},
		},
		{
			refs: []string{"docker.io/valkey/valkey@" + vexDigest},
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Digest: vexDigest},
		},
		{
			refs: []string{"docker.io/valkey/valkey:8.1@" + vexDigest},
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Tag: "8.1", Digest: vexDigest},
		},
		{
			refs: []string{"ghcr.io/other/valkey"},
			want: ImageName{Registry: "ghcr.io", Repository: "other/valkey"},
		},
		{
			refs: []string{"ghcr.io/valkey/valkey"},
			want: ImageName{Registry: "ghcr.io", Repository: "valkey/valkey"},
		},
		{
			refs: []string{
				"busybox@" + busyboxDigest,
				"docker.io/busybox@" + busyboxDigest,
				"index.docker.io/busybox@" + busyboxDigest,
				"registry-1.docker.io/busybox@" + busyboxDigest,
				"Docker.IO/busybox@" + busyboxDigest,
			},
			want: ImageName{Registry: "docker.io", Repository: "library/busybox", Digest: busyboxDigest},
		},
		{
			refs: []string{"busybox:1.37@" + busyboxDigest},
			want: ImageName{Registry: "docker.io", Repository: "library/busybox", Tag: "1.37", Digest: busyboxDigest},
		},
		{
			refs: []string{"team/app@" + busyboxDigest},
			want: ImageName{Registry: "docker.io", Repository: "team/app", Digest: busyboxDigest},
		},
		{
			refs: []string{
				"registry-1.docker.io/team/app:v1@" + busyboxDigest,
				"INDEX.Docker.io/team/app:v1@" + busyboxDigest,
				"index.docker.io/team/app:v1@" + busyboxDigest,
				"Registry-1.Docker.IO/team/app:v1@" + busyboxDigest,
			},
			want: ImageName{Registry: "docker.io", Repository: "team/app", Tag: "v1", Digest: busyboxDigest},
		},
		{
			refs: []string{"docker.io@" + busyboxDigest},
			want: ImageName{Registry: "docker.io", Repository: "library/docker.io", Digest: busyboxDigest},
		},
		{
			refs: []string{"GHCR.io/nubis-weather/nubis:v1@" + busyboxDigest},
			want: ImageName{Registry: "ghcr.io", Repository: "nubis-weather/nubis", Tag: "v1", Digest: busyboxDigest},
		},
		{
			refs: []string{"localhost/app@" + busyboxDigest},
			want: ImageName{Registry: "localhost", Repository: "app", Digest: busyboxDigest},
		},
		{
			refs: []string{"registry:5000/app@" + busyboxDigest},
			want: ImageName{Registry: "registry:5000", Repository: "app", Digest: busyboxDigest},
		},
		{
			refs: []string{"10.0.0.1:5000/app@" + busyboxDigest},
			want: ImageName{Registry: "10.0.0.1:5000", Repository: "app", Digest: busyboxDigest},
		},
		{
			refs: []string{"[FD00::1]:5000/app@" + busyboxDigest},
			want: ImageName{Registry: "[fd00::1]:5000", Repository: "app", Digest: busyboxDigest},
		},
		{
			refs: []string{"quay.io/a.b/c_d/e__f/g--h@" + busyboxDigest},
			want: ImageName{Registry: "quay.io", Repository: "a.b/c_d/e__f/g--h", Digest: busyboxDigest},
		},
		{
			refs: []string{"docker.io/valkey/valkey:9.2.2"},
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Tag: "9.2.2"},
		},
		{
			refs: []string{"docker.io/valkey/valkey@sha384:" + strings.Repeat("a", 96)},
			want: ImageName{Registry: "docker.io", Repository: "valkey/valkey", Digest: "sha384:" + strings.Repeat("a", 96)},
		},
		{
			refs: []string{
				"registry.example.com/team/app:v1@" + busyboxDigest,
				"Registry.Example.COM/team/app:v1@" + busyboxDigest,
			},
			want: ImageName{Registry: "registry.example.com", Repository: "team/app", Tag: "v1", Digest: busyboxDigest},
		},
		{
			refs: []string{"localhost:5000/team/app:v1@" + busyboxDigest},
			want: ImageName{Registry: "localhost:5000", Repository: "team/app", Tag: "v1", Digest: busyboxDigest},
		},
		{
			refs: []string{"registry:5000/team/app:v1@" + busyboxDigest},
			want: ImageName{Registry: "registry:5000", Repository: "team/app", Tag: "v1", Digest: busyboxDigest},
		},
		{
			refs: []string{"10.0.0.1:5000/team/app:v1@" + busyboxDigest},
			want: ImageName{Registry: "10.0.0.1:5000", Repository: "team/app", Tag: "v1", Digest: busyboxDigest},
		},
		{
			refs: []string{"[FD00::1]:5000/team/app:v1@" + busyboxDigest},
			want: ImageName{Registry: "[fd00::1]:5000", Repository: "team/app", Tag: "v1", Digest: busyboxDigest},
		},
	} {
		for _, ref := range tt.refs {
			t.Run(ref, func(t *testing.T) {
				g := NewWithT(t)
				got, err := ParseImageName(ref)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(got).To(Equal(tt.want))
				name := tt.want.Registry + "/" + tt.want.Repository
				g.Expect(got.Name()).To(Equal(name))
				if tt.want.Digest != "" {
					name += "@" + tt.want.Digest
				}
				g.Expect(got.String()).To(Equal(name))

				// The canonical spelling reads back as the same image without its tag.
				want := tt.want
				want.Tag = ""
				g.Expect(ParseImageName(got.String())).To(Equal(want))
			})
		}
	}

	for _, tt := range []struct {
		err  error
		refs []string
	}{
		{
			err: ErrImageReference,
			refs: []string{
				"",
				d,
				"sha256:" + strings.ToUpper(hex),
				"sha256:1789cb9924bd",
				sha384,
				sha512,
				"sha256:",
				hex,
				"docker://docker.io/valkey/valkey@" + d,
				"docker-pullable://docker.io/valkey/valkey@" + d,
				"containerd://" + hex,
				"https://docker.io/valkey/valkey",
				"oci://ghcr.io/nubis-weather/nubis:v1",
				" busybox",
				"docker.io/valkey/valkey :8.1",
				"docker.io/Valkey/valkey",
				"docker.io/../valkey@" + d,
				"docker.io/valkey/valkey:",
				"docker.io/valkey/valkey@sha256:1789cb99",
				"docker.io/valkey/valkey@md5:" + hex[:32],
				"ghcr.io/" + strings.Repeat("a", 256),
				"ghcr.io/FluxCD/source-controller",
				"docker.io/valkey/valkey@sha256:9c1f2d6e",
				vexHex,
				"sha256:9C1F2D6E0B7A4C3D8E5F60718293A4B5C6D7E8F9011223344556677889900AAB",
				"sha256:9c1f2d6e0b7a",
				"sha384:" + vexHex + vexHex[:32],
				"sha512:" + vexHex + vexHex,
				"containerd://" + vexHex,
				"docker://docker.io/valkey/valkey:8.1",
				"docker-pullable://docker.io/valkey/valkey@" + vexDigest,
				busyboxDigest,
				"sha512:" + hex + strings.Repeat("0", 64),
				strings.Repeat("a", 64),
				"https://docker.io/valkey/valkey@" + d,
				"oci://docker.io/valkey/valkey@" + d,
				"docker.io/Valkey/valkey@" + busyboxDigest,
				"../../etc/cron.d@" + d,
				"docker.io/valkey/..@" + d,
				"docker.io/./valkey@" + d,
				"/etc/passwd@" + d,
				"docker.io//valkey@" + d,
				"docker.io/valkey/@" + d,
				"docker.io/%2e%2e/valkey@" + d,
				".../valkey@" + d,
				"docker.io:../valkey@" + d,
				"docker.io/valkey/valkey:../../etc@" + d,
				"docker.io/Valkey/valkey@" + d,
				"docker.io/valkey/valkey\n@" + d,
				"docker.io/" + strings.Repeat("a", 256) + "@" + d,
				"docker.io/valkey/valkey@sha256:1789cb9924bd",
				"docker.io/valkey/valkey@sha256:" + strings.Repeat("A", 64),
				"docker.io/valkey/valkey@md5:" + strings.Repeat("a", 64),
				"docker.io/valkey/valkey@" + d + "@" + d,
				"docker.io/valkey/valkey@",
				"containerd://docker.io/valkey/valkey@" + vexDigest,
				"docker.io/valkey/valkey@sha256:9c1f",
			},
		},
		{
			err: ErrImageName,
			refs: []string{
				"Team/app@" + d,
				"Registry/team/app:v1",
				"Docker.IO/" + strings.Repeat("a", 255),
				"Docker.IO/" + strings.Repeat("a", 255) + "@" + busyboxDigest,
				"Registry/team/app:v1@" + busyboxDigest,
			},
		},
	} {
		for _, ref := range tt.refs {
			t.Run(ref, func(t *testing.T) {
				g := NewWithT(t)
				got, err := ParseImageName(ref)
				g.Expect(err).To(MatchError(tt.err))
				g.Expect(got).To(Equal(ImageName{}))
			})
		}
	}
}
