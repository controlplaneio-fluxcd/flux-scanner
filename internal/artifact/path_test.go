// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package artifact

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
)

func Test_parseImageName(t *testing.T) {
	d := digest("5047a8649f16")
	sha512 := "sha512:1789cb9924bd" + strings.Repeat("0", 116)
	sha384 := "sha384:1789cb9924bd" + strings.Repeat("0", 84)

	tests := []struct {
		name      string
		reference string
		want      string
		wantErr   error
	}{
		{
			name:      "a registry, a repository and a digest",
			reference: valkeyImage,
			want:      valkeyImage,
		},
		{
			name:      "a tag is ignored",
			reference: "docker.io/library/busybox:1.37@" + d,
			want:      "docker.io/library/busybox@" + d,
		},
		{
			name:      "no registry is Docker Hub, and its official images are under library",
			reference: "busybox@" + d,
			want:      "docker.io/library/busybox@" + d,
		},
		{
			name:      "no registry and a tag",
			reference: "busybox:1.37@" + d,
			want:      "docker.io/library/busybox@" + d,
		},
		{
			name:      "no registry and a repository of two segments",
			reference: "team/app@" + d,
			want:      "docker.io/team/app@" + d,
		},
		{
			name:      "an official image of Docker Hub without library",
			reference: "docker.io/busybox@" + d,
			want:      "docker.io/library/busybox@" + d,
		},
		{
			name:      "the old name of Docker Hub",
			reference: "index.docker.io/busybox@" + d,
			want:      "docker.io/library/busybox@" + d,
		},
		{
			name:      "the registry of Docker Hub",
			reference: "registry-1.docker.io/team/app:v1@" + d,
			want:      "docker.io/team/app@" + d,
		},
		{
			name:      "the registry of Docker Hub and an official image",
			reference: "registry-1.docker.io/busybox@" + d,
			want:      "docker.io/library/busybox@" + d,
		},
		{
			name:      "Docker Hub in another letter case",
			reference: "Docker.IO/busybox@" + d,
			want:      "docker.io/library/busybox@" + d,
		},
		{
			name:      "the old name of Docker Hub in another letter case",
			reference: "INDEX.Docker.io/team/app:v1@" + d,
			want:      "docker.io/team/app@" + d,
		},
		{
			name:      "a name that looks like a host is a repository of Docker Hub",
			reference: "docker.io@" + d,
			want:      "docker.io/library/docker.io@" + d,
		},
		{
			name:      "the registry is lower-cased",
			reference: "GHCR.io/nubis-weather/nubis:v1@" + d,
			want:      "ghcr.io/nubis-weather/nubis@" + d,
		},
		{
			name:      "localhost is a registry",
			reference: "localhost/app@" + d,
			want:      "localhost/app@" + d,
		},
		{
			name:      "a registry with a port",
			reference: "registry:5000/app@" + d,
			want:      "registry:5000/app@" + d,
		},
		{
			name:      "a registry by IPv4 address",
			reference: "10.0.0.1:5000/app@" + d,
			want:      "10.0.0.1:5000/app@" + d,
		},
		{
			name:      "a registry by IPv6 address",
			reference: "[FD00::1]:5000/app@" + d,
			want:      "[fd00::1]:5000/app@" + d,
		},
		{
			name:      "the separators of a repository",
			reference: "quay.io/a.b/c_d/e__f/g--h@" + d,
			want:      "quay.io/a.b/c_d/e__f/g--h@" + d,
		},
		{
			name:      "a sha512 digest",
			reference: "docker.io/valkey/valkey@" + sha512,
			want:      "docker.io/valkey/valkey@" + sha512,
		},
		{
			name:      "the longest repository",
			reference: "ghcr.io/" + strings.Repeat("a", 255) + "@" + d,
			want:      "ghcr.io/" + strings.Repeat("a", 255) + "@" + d,
		},
		{
			name:      "the longest registry",
			reference: strings.Repeat("a.", 126) + "com/app@" + d,
			want:      strings.Repeat("a.", 126) + "com/app@" + d,
		},
		{
			name:      "no reference",
			reference: "",
			wantErr:   errBadReference,
		},
		{
			name:      "a digest on its own",
			reference: d,
			wantErr:   errBadReference,
		},
		{
			name:      "a sha512 digest on its own",
			reference: sha512,
			wantErr:   errBadReference,
		},
		{
			name:      "the ID of an image",
			reference: strings.Repeat("a", 64),
			wantErr:   errBadReference,
		},
		{
			name:      "the scheme of the container runtime",
			reference: "docker://" + valkeyImage,
			wantErr:   errBadReference,
		},
		{
			name:      "the scheme of the Docker runtime",
			reference: "docker-pullable://" + valkeyImage,
			wantErr:   errBadReference,
		},
		{
			name:      "the scheme of a web address",
			reference: "https://" + valkeyImage,
			wantErr:   errBadReference,
		},
		{
			name:      "the scheme of an OCI artifact",
			reference: "oci://" + valkeyImage,
			wantErr:   errBadReference,
		},
		{
			name:      "a repository that leaves the directory",
			reference: "docker.io/../valkey@" + d,
			wantErr:   errBadReference,
		},
		{
			name:      "a repository with an upper-case letter",
			reference: "docker.io/Valkey/valkey@" + d,
			wantErr:   errBadReference,
		},
		{
			name:      "a repository that starts with a separator",
			reference: "docker.io/-valkey@" + d,
			wantErr:   errBadReference,
		},
		{
			name:      "a registry that is not a host",
			reference: "-registry.io-/valkey@" + d,
			wantErr:   errBadReference,
		},
		{
			name:      "a repository that is too long",
			reference: "ghcr.io/" + strings.Repeat("a", 256) + "@" + d,
			wantErr:   errBadReference,
		},
		{
			name:      "a repository that is too long under library",
			reference: "Docker.IO/" + strings.Repeat("a", 255) + "@" + d,
			wantErr:   errBadName,
		},
		{
			name:      "a registry that is too long",
			reference: strings.Repeat("a.", 127) + "io/app@" + d,
			wantErr:   errBadName,
		},
		{
			name:      "a registry by its upper-case letter only",
			reference: "Team/app@" + d,
			wantErr:   errBadName,
		},
		{
			name:      "a registry by its upper-case letter only, and a tag",
			reference: "Registry/team/app:v1@" + d,
			wantErr:   errBadName,
		},
		{
			name:      "a tag and no digest",
			reference: "docker.io/library/git-signer:trial",
			wantErr:   errNoDigest,
		},
		{
			name:      "a name and nothing else",
			reference: "busybox",
			wantErr:   errNoDigest,
		},
		{
			name:      "a sha384 digest",
			reference: "docker.io/valkey/valkey@" + sha384,
			wantErr:   errBadDigest,
		},
		{
			name:      "a digest of another length",
			reference: "docker.io/valkey/valkey@sha256:1789cb9924bd" + strings.Repeat("0", 116),
			wantErr:   errBadDigest,
		},
		{
			name:      "a digest in upper case",
			reference: "docker.io/valkey/valkey@sha256:" + strings.Repeat("A", 64),
			wantErr:   errBadDigest,
		},
		{
			name:      "an algorithm that is not known",
			reference: "docker.io/valkey/valkey@md5:" + strings.Repeat("a", 32),
			wantErr:   errBadDigest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			got, err := parseImageName(tt.reference)
			if tt.wantErr != nil {
				g.Expect(err).To(MatchError(tt.wantErr))
				g.Expect(got).To(Equal(imageName{}))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(got.String()).To(Equal(tt.want))

			// A name is read as itself: it is the one spelling of the image.
			again, err := parseImageName(got.String())
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(again).To(Equal(got))
		})
	}
}

// What the comment of parseImageName says about the grammar of the reference
// package: whatever is put together from pieces that have no place in a
// path, a reference that is accepted gives a registry and a repository of
// safe segments in lower case, and a file under the images directory.
func Test_parseImageName_Grammar(t *testing.T) {
	g := NewWithT(t)

	registry := regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*` +
		`|\[[a-f0-9:]+\])(?::[0-9]+)?$`)
	segment := regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)

	pieces := []string{
		"", ".", "..", "...", "/", "//", `\`, `..\`, "%2e%2e", "~", "*", "?", " ", "\t", "\x00", ":", "@", "#",
		"a", "A", "app", "a-b", "a_b", "a__b", "a.b", "a..b", "a___b", "-a", "a-", ".a", "a.", "_a",
		"docker.io", "Docker.IO", "index.docker.io", "registry-1.docker.io", "localhost", "localhost:5000", "ghcr.io:", "ghcr.io:x",
		"[::1]", "[::1]:5000", "[../..]", "10.0.0.1", "library", "é", "a\nb",
	}
	suffixes := []string{
		"@" + digest("5047a8649f16"),
		":v1@" + digest("5047a8649f16"),
		":../v1@" + digest("5047a8649f16"),
		"@" + digest("5047a8649f16") + "/../..",
	}

	accepted, refused := 0, 0
	check := func(name string) {
		for _, suffix := range suffixes {
			reference := name + suffix
			got, err := parseImageName(reference)
			if err != nil {
				refused++
				continue
			}
			accepted++
			g.Expect(got.registry).To(MatchRegexp(registry.String()), reference)
			g.Expect(len(got.registry)).To(BeNumerically("<=", maxNameLength), reference)
			g.Expect(len(got.repository)).To(BeNumerically("<=", maxNameLength), reference)
			for part := range strings.SplitSeq(got.repository, "/") {
				g.Expect(part).To(MatchRegexp(segment.String()), reference)
			}
			g.Expect(got.digest).To(Equal(digest("5047a8649f16")), reference)

			file, err := imageFile(got, "linux", "arm64")
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(file).To(HavePrefix(ImagesDir+"/"+got.registry+"/"), reference)
			g.Expect(filepath.IsLocal(filepath.FromSlash(file))).To(BeTrue(), reference)
			g.Expect(file).To(Equal(strings.ToLower(file)), reference)
		}
	}
	last := []string{"", ".", "..", `\`, "a", "A", "a..b", "docker.io"}
	for _, a := range pieces {
		check(a)
		for _, b := range pieces {
			check(a + "/" + b)
			check(a + b)
			for _, c := range last {
				check(a + "/" + b + "/" + c)
			}
		}
	}
	g.Expect(accepted).To(BeNumerically(">", 500))
	g.Expect(refused).To(BeNumerically(">", 50000))
}

func Test_safeSegments(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{name: "a registry and a repository", in: "docker.io/valkey/valkey", want: true},
		{name: "a registry with a port", in: "[fd00::1]:5000/app", want: true},
		{name: "one segment", in: "app", want: true},
		{name: "dots inside a segment", in: "a..b/c", want: true},
		{name: "empty", in: ""},
		{name: "an empty segment", in: "docker.io//valkey"},
		{name: "an empty first segment", in: "/etc/passwd"},
		{name: "an empty last segment", in: "docker.io/valkey/"},
		{name: "a dot segment", in: "docker.io/./valkey"},
		{name: "a parent segment", in: "docker.io/../valkey"},
		{name: "a parent segment at the end", in: "docker.io/valkey/.."},
		{name: "a backslash", in: `docker.io/valkey\..\valkey`},
		{name: "a zero byte", in: "docker.io/val\x00key"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(safeSegments(tt.in)).To(Equal(tt.want))
		})
	}
}

func Test_imageFile(t *testing.T) {
	valkey := imageName{registry: "docker.io", repository: "valkey/valkey", digest: digest("1789cb9924bd")}
	long := strings.Repeat("a", 32)

	tests := []struct {
		name    string
		image   imageName
		os      string
		arch    string
		want    string
		wantErr error
	}{
		{
			name:  "the example of the spec",
			image: valkey,
			os:    "linux",
			arch:  "arm64",
			want:  "images/docker.io/valkey/valkey/1789cb9924bd-linux-arm64.csv",
		},
		{
			name:  "another platform",
			image: valkey,
			os:    "windows",
			arch:  "amd64",
			want:  "images/docker.io/valkey/valkey/1789cb9924bd-windows-amd64.csv",
		},
		{
			name:  "an architecture with a variant",
			image: valkey,
			os:    "linux",
			arch:  "arm/v7",
			want:  "images/docker.io/valkey/valkey/1789cb9924bd-linux-arm-v7.csv",
		},
		{
			name:  "an architecture with an underscore",
			image: valkey,
			os:    "linux",
			arch:  "x86_64",
			want:  "images/docker.io/valkey/valkey/1789cb9924bd-linux-x86_64.csv",
		},
		{
			name:  "the longest platform",
			image: valkey,
			os:    long,
			arch:  long + "/" + long,
			want:  "images/docker.io/valkey/valkey/1789cb9924bd-" + long + "-" + long + "-" + long + ".csv",
		},
		{
			name:  "a registry with a port and a repository of several segments",
			image: imageName{registry: "[fd00::1]:5000", repository: "a/b/c", digest: digest("5047a8649f16")},
			os:    "linux",
			arch:  "arm64",
			want:  "images/[fd00::1]:5000/a/b/c/5047a8649f16-linux-arm64.csv",
		},
		{
			name:  "a sha512 digest",
			image: imageName{registry: "ghcr.io", repository: "app", digest: "sha512:" + strings.Repeat("ab", 64)},
			os:    "linux",
			arch:  "arm64",
			want:  "images/ghcr.io/app/abababababab-linux-arm64.csv",
		},
		{name: "no operating system", image: valkey, os: "", arch: "arm64", wantErr: errBadPlatform},
		{name: "no architecture", image: valkey, os: "linux", arch: "", wantErr: errBadPlatform},
		{name: "no architecture before the variant", image: valkey, os: "linux", arch: "/v7", wantErr: errBadPlatform},
		{name: "no variant after the slash", image: valkey, os: "linux", arch: "arm/", wantErr: errBadPlatform},
		{name: "two variants", image: valkey, os: "linux", arch: "arm/v7/x", wantErr: errBadPlatform},
		{name: "two slashes", image: valkey, os: "linux", arch: "arm//v7", wantErr: errBadPlatform},
		{name: "a parent segment as the variant", image: valkey, os: "linux", arch: "arm/..", wantErr: errBadPlatform},
		{name: "a variant with a dash", image: valkey, os: "linux", arch: "arm/v-7", wantErr: errBadPlatform},
		{name: "an architecture with a dash", image: valkey, os: "linux", arch: "arm-v7", wantErr: errBadPlatform},
		{name: "an architecture with a path", image: valkey, os: "linux", arch: "../arm64", wantErr: errBadPlatform},
		{name: "an architecture in upper case", image: valkey, os: "linux", arch: "ARM64", wantErr: errBadPlatform},
		{name: "an architecture that is too long", image: valkey, os: "linux", arch: long + "a", wantErr: errBadPlatform},
		{name: "a variant that is too long", image: valkey, os: "linux", arch: "arm/" + long + "a", wantErr: errBadPlatform},
		{name: "an operating system with a dash", image: valkey, os: "linux-gnu", arch: "arm64", wantErr: errBadPlatform},
		{name: "an operating system with a variant", image: valkey, os: "linux/v1", arch: "arm64", wantErr: errBadPlatform},
		{name: "an operating system of dots", image: valkey, os: "..", arch: "arm64", wantErr: errBadPlatform},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			got, err := imageFile(tt.image, tt.os, tt.arch)
			if tt.wantErr != nil {
				g.Expect(err).To(MatchError(tt.wantErr))
				g.Expect(got).To(BeEmpty())
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(got).To(Equal(tt.want))
			g.Expect(filepath.IsLocal(filepath.FromSlash(got))).To(BeTrue())
		})
	}
}

func Test_fileSet(t *testing.T) {
	tests := []struct {
		name  string
		taken []string
		file  string
		want  bool
	}{
		{
			name: "the first file",
			file: "images/docker.io/a/b/1789cb9924bd-linux-arm64.csv",
			want: true,
		},
		{
			name:  "another file of the directory",
			taken: []string{"images/docker.io/a/b/1789cb9924bd-linux-arm64.csv"},
			file:  "images/docker.io/a/b/1789cb9924bd-linux-amd64.csv",
			want:  true,
		},
		{
			name:  "a file in a directory below",
			taken: []string{"images/docker.io/a/b/1789cb9924bd-linux-arm64.csv"},
			file:  "images/docker.io/a/b/c/1789cb9924bd-linux-arm64.csv",
			want:  true,
		},
		{
			name:  "the same file",
			taken: []string{"images/docker.io/a/b/1789cb9924bd-linux-arm64.csv"},
			file:  "images/docker.io/a/b/1789cb9924bd-linux-arm64.csv",
		},
		{
			name:  "a file that is a directory of another",
			taken: []string{"images/docker.io/a/b/c/1789cb9924bd-linux-arm64.csv"},
			file:  "images/docker.io/a/b/c",
		},
		{
			name:  "a file below the file of another",
			taken: []string{"images/docker.io/a/b/1789cb9924bd-linux-arm64.csv"},
			file:  "images/docker.io/a/b/1789cb9924bd-linux-arm64.csv/88a0bd7f3e80-linux-arm64.csv",
		},
		{
			name:  "a file far below the file of another",
			taken: []string{"images/docker.io/a/b/1789cb9924bd-linux-arm64.csv"},
			file:  "images/docker.io/a/b/1789cb9924bd-linux-arm64.csv/c/d/88a0bd7f3e80-linux-arm64.csv",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			set := newFileSet()
			for _, file := range tt.taken {
				g.Expect(set.add(file)).To(BeTrue())
			}
			g.Expect(set.add(tt.file)).To(Equal(tt.want))
			// Asking again gives nothing: the file is taken or still refused.
			g.Expect(set.add(tt.file)).To(BeFalse())
		})
	}
}
