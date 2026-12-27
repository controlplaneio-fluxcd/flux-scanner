// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"testing"

	. "github.com/onsi/gomega"
	"github.com/package-url/packageurl-go"
)

const (
	// sqliteGrype is a Debian package as Grype writes it.
	sqliteGrype = "pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2?arch=arm64&distro=debian-13&upstream=sqlite3"

	// sqliteTrivy is the same package as Trivy writes it, without the upstream qualifier.
	sqliteTrivy = "pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2?arch=arm64&distro=debian-13"

	// stdlibGrype is the Go standard library as Grype writes it.
	stdlibGrype = "pkg:golang/stdlib@1.27.4"

	// stdlibTrivy is the Go standard library as Trivy writes it, with a leading v.
	stdlibTrivy = "pkg:golang/stdlib@v1.27.4"
)

func TestMatchPURL(t *testing.T) {
	tests := []struct {
		name      string
		statement string
		finding   string
		want      bool
	}{
		{
			name:      "the same package URL",
			statement: sqliteGrype,
			finding:   sqliteGrype,
			want:      true,
		},
		{
			name:      "no qualifiers in the statement",
			statement: "pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2",
			finding:   sqliteGrype,
			want:      true,
		},
		{
			name:      "no version in the statement",
			statement: "pkg:deb/debian/libsqlite3-0",
			finding:   sqliteGrype,
			want:      true,
		},
		{
			name:      "no version in the statement and one qualifier",
			statement: "pkg:deb/debian/libsqlite3-0?arch=arm64",
			finding:   sqliteGrype,
			want:      true,
		},
		{
			name:      "a plus sign that is not encoded",
			statement: "pkg:deb/debian/libsqlite3-0@3.46.1-7+deb13u2",
			finding:   sqliteGrype,
			want:      true,
		},
		{
			name:      "a qualifier key in upper case",
			statement: "pkg:deb/debian/libsqlite3-0?ARCH=arm64",
			finding:   sqliteGrype,
			want:      true,
		},
		{
			name:      "a qualifier without a value in the finding is no qualifier",
			statement: "pkg:deb/debian/libsqlite3-0?arch=arm64",
			finding:   sqliteTrivy + "&upstream=",
			want:      true,
		},
		{
			name:      "a qualifier whose value the finding does not give",
			statement: "pkg:deb/debian/libsqlite3-0?upstream=sqlite3",
			finding:   sqliteTrivy + "&upstream=",
		},
		{
			name:      "the upstream qualifier, on Grype",
			statement: "pkg:deb/debian/libsqlite3-0?upstream=sqlite3",
			finding:   sqliteGrype,
			want:      true,
		},
		{
			name:      "the upstream qualifier, on Trivy which does not write it",
			statement: "pkg:deb/debian/libsqlite3-0?upstream=sqlite3",
			finding:   sqliteTrivy,
		},
		{
			name:      "the package URL of Grype, on Trivy",
			statement: sqliteGrype,
			finding:   sqliteTrivy,
		},
		{
			name:      "the package URL of Trivy, on Grype",
			statement: sqliteTrivy,
			finding:   sqliteGrype,
			want:      true,
		},
		{
			name:      "a qualifier with another value",
			statement: "pkg:deb/debian/libsqlite3-0?arch=amd64",
			finding:   sqliteGrype,
		},
		{
			name:      "another name",
			statement: "pkg:deb/debian/libsqlite3-1@3.46.1-7%2Bdeb13u2",
			finding:   sqliteGrype,
		},
		{
			name:      "another version",
			statement: "pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u3",
			finding:   sqliteGrype,
		},
		{
			name:      "another namespace",
			statement: "pkg:deb/ubuntu/libsqlite3-0",
			finding:   sqliteGrype,
		},
		{
			name:      "no namespace",
			statement: "pkg:deb/libsqlite3-0",
			finding:   sqliteGrype,
		},
		{
			name:      "another type",
			statement: "pkg:rpm/debian/libsqlite3-0",
			finding:   sqliteGrype,
		},
		{
			name:      "a version in the statement and none in the finding",
			statement: "pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2",
			finding:   "pkg:deb/debian/libsqlite3-0?arch=arm64",
		},
		{
			name:      "the Go standard library without v, on Grype",
			statement: "pkg:golang/stdlib@1.27.4",
			finding:   stdlibGrype,
			want:      true,
		},
		{
			name:      "the Go standard library without v, on Trivy",
			statement: "pkg:golang/stdlib@1.27.4",
			finding:   stdlibTrivy,
			want:      true,
		},
		{
			name:      "the Go standard library with v, on Grype",
			statement: "pkg:golang/stdlib@v1.27.4",
			finding:   stdlibGrype,
			want:      true,
		},
		{
			name:      "the Go standard library with v, on Trivy",
			statement: "pkg:golang/stdlib@v1.27.4",
			finding:   stdlibTrivy,
			want:      true,
		},
		{
			name:      "the Go standard library without version, on Trivy",
			statement: "pkg:golang/stdlib",
			finding:   stdlibTrivy,
			want:      true,
		},
		{
			name:      "another version of the Go standard library",
			statement: "pkg:golang/stdlib@1.27.5",
			finding:   stdlibTrivy,
		},
		{
			name:      "only one leading v is ignored",
			statement: "pkg:golang/stdlib@vv1.27.4",
			finding:   stdlibTrivy,
		},
		{
			name:      "a version that is only a v and no version in the finding",
			statement: "pkg:golang/stdlib@v",
			finding:   "pkg:golang/stdlib",
		},
		{
			name:      "a version that is only a v and an empty version in the finding",
			statement: "pkg:golang/stdlib@v",
			finding:   "pkg:golang/stdlib@",
		},
		{
			name:      "a v that no digit follows is part of the version, in the statement",
			statement: "pkg:generic/tool@vnext",
			finding:   "pkg:generic/tool@next",
		},
		{
			name:      "a v that no digit follows is part of the version, in the finding",
			statement: "pkg:generic/tool@next",
			finding:   "pkg:generic/tool@vnext",
		},
		{
			name:      "the same version with a v that no digit follows",
			statement: "pkg:generic/tool@vnext",
			finding:   "pkg:generic/tool@vnext",
			want:      true,
		},
		{
			name:      "a v in upper case is part of the version",
			statement: "pkg:golang/stdlib@V1.27.4",
			finding:   stdlibGrype,
		},
		{
			name:      "an encoded slash in the version is the same version",
			statement: "pkg:generic/tool@1.0%2Frc1",
			finding:   "pkg:generic/tool@1.0/rc1",
			want:      true,
		},
		{
			// Deliberate: the parser lower-cases the path of a Go module, and
			// the package URL specification defines the two as the same package.
			name:      "a Go module with upper case letters",
			statement: "pkg:golang/GitHub.com/Example/Module",
			finding:   "pkg:golang/github.com/example/module@v1.2.3",
			want:      true,
		},
		{
			name:      "an npm package with upper case letters",
			statement: "pkg:npm/Example",
			finding:   "pkg:npm/example@1.2.3",
		},
		{
			name:      "an Alpine package",
			statement: "pkg:apk/alpine/busybox",
			finding:   "pkg:apk/alpine/busybox@1.37.0-r12?arch=x86_64&distro=alpine-3.21",
			want:      true,
		},
		{
			name:      "a subpath in the statement and none in the finding",
			statement: "pkg:golang/github.com/example/module#pkg/sub",
			finding:   "pkg:golang/github.com/example/module@v1.2.3",
			want:      false,
		},
		{
			name:      "the same subpath",
			statement: "pkg:golang/github.com/example/module#pkg/sub",
			finding:   "pkg:golang/github.com/example/module@v1.2.3#pkg/sub",
			want:      true,
		},
		{
			name:      "a subpath in the finding only",
			statement: "pkg:golang/github.com/example/module",
			finding:   "pkg:golang/github.com/example/module@v1.2.3#pkg/sub",
			want:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			statement, err := parsePURL(tt.statement)
			g.Expect(err).NotTo(HaveOccurred())
			finding, err := parsePackage(tt.finding)
			g.Expect(err).NotTo(HaveOccurred())

			g.Expect(matchPURL(&statement, &finding)).To(Equal(tt.want))
		})
	}
}

func TestParsePURL(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		want    string
		wantErr string
	}{
		{
			name: "a package",
			id:   sqliteGrype,
			want: sqliteGrype,
		},
		{
			name: "an image",
			id:   "pkg:oci/valkey",
			want: "pkg:oci/valkey",
		},
		{
			name: "an image with a repository",
			id:   "pkg:oci/valkey?repository_url=docker.io/valkey/valkey",
			want: "pkg:oci/valkey?repository_url=docker.io%2Fvalkey%2Fvalkey",
		},
		{
			name: "the repository of an image is normalized",
			id:   "pkg:oci/valkey?repository_url=Index.Docker.io/valkey&tag=8.1",
			want: "pkg:oci/valkey?repository_url=docker.io%2Flibrary%2Fvalkey&tag=8.1",
		},
		{
			name: "the repository_url of a package is kept",
			id:   "pkg:deb/debian/libsqlite3-0?repository_url=Index.Docker.io/valkey",
			want: "pkg:deb/debian/libsqlite3-0?repository_url=Index.Docker.io%2Fvalkey",
		},
		{
			name: "an image with a repository whose slashes are encoded",
			id:   "pkg:oci/img?repository_url=ghcr.io%2Forg%2Fimg",
			want: "pkg:oci/img?repository_url=ghcr.io%2Forg%2Fimg",
		},
		{
			name: "an encoded slash in the version",
			id:   "pkg:generic/tool@1.0%2Frc1",
			want: "pkg:generic/tool@1.0%2Frc1",
		},
		{
			name: "an encoded slash in the value of a qualifier, after an at sign",
			id:   "pkg:generic/tool?download_url=https://user@example.com%2Ftool",
			want: "pkg:generic/tool?download_url=https:%2F%2Fuser%40example.com%2Ftool",
		},
		{
			name: "an npm package with a scope",
			id:   "pkg:npm/@example/tool@1.2.3",
			want: "pkg:npm/%40example/tool@1.2.3",
		},
		{
			name: "a version, qualifiers and a subpath",
			id:   "pkg:golang/github.com/example/module@v1.2.3?goos=linux&goarch=arm64#pkg/sub",
			want: "pkg:golang/github.com/example/module@v1.2.3?goarch=arm64&goos=linux#pkg/sub",
		},
		{
			name:    "empty",
			id:      "",
			wantErr: `"" is not a package URL`,
		},
		{
			name:    "an empty version",
			id:      "pkg:golang/stdlib@",
			wantErr: "has an empty version",
		},
		{
			name:    "an empty version before the qualifiers",
			id:      "pkg:deb/debian/libsqlite3-0@?arch=arm64",
			wantErr: "has an empty version",
		},
		{
			name:    "an empty version before the subpath",
			id:      "pkg:golang/github.com/example/module@#pkg/sub",
			wantErr: "has an empty version",
		},
		{
			name:    "an empty version of an npm package with a scope",
			id:      "pkg:npm/@example/tool@",
			wantErr: "has an empty version",
		},
		{
			name:    "an image with an empty repository",
			id:      "pkg:oci/valkey?repository_url=",
			wantErr: "has a qualifier without a value",
		},
		{
			name:    "a qualifier with an empty value after another",
			id:      "pkg:deb/debian/libsqlite3-0?arch=arm64&upstream=",
			wantErr: "has a qualifier without a value",
		},
		{
			name:    "a qualifier without an equals sign",
			id:      "pkg:deb/debian/libsqlite3-0?arch",
			wantErr: "has a qualifier without a value",
		},
		{
			name:    "a question mark without qualifiers",
			id:      "pkg:oci/valkey?",
			wantErr: "has a qualifier without a value",
		},
		{
			name:    "an ampersand without a qualifier",
			id:      "pkg:deb/debian/libsqlite3-0?arch=arm64&",
			wantErr: "has a qualifier without a value",
		},
		{
			name:    "an empty subpath",
			id:      "pkg:golang/github.com/example/module#",
			wantErr: "has an empty subpath",
		},
		{
			name:    "a subpath that is only a slash",
			id:      "pkg:golang/github.com/example/module@v1.2.3#/",
			wantErr: "has an empty subpath",
		},
		{
			name:    "an encoded slash in the namespace",
			id:      "pkg:generic/a%2Fb/lib",
			wantErr: "has a percent-encoded slash in its name or subpath",
		},
		{
			name:    "an encoded slash in lower case in the namespace",
			id:      "pkg:generic/a%2fb/lib@1.0.0",
			wantErr: "has a percent-encoded slash in its name or subpath",
		},
		{
			name:    "an encoded slash in the name",
			id:      "pkg:generic/a/b%2Flib@1.0.0?arch=arm64",
			wantErr: "has a percent-encoded slash in its name or subpath",
		},
		{
			name:    "an encoded slash in the scope of an npm package",
			id:      "pkg:npm/@a%2Fb/lib",
			wantErr: "has a percent-encoded slash in its name or subpath",
		},
		{
			name:    "an encoded slash in the name and an at sign in a qualifier",
			id:      "pkg:generic/a%2Fb/lib?download_url=https://user@example.com/tool",
			wantErr: "has a percent-encoded slash in its name or subpath",
		},
		{
			name:    "an encoded slash in the subpath",
			id:      "pkg:golang/github.com/example/module#pkg%2Fsub",
			wantErr: "has a percent-encoded slash in its name or subpath",
		},
		{
			name:    "no type",
			id:      "pkg:libsqlite3-0",
			wantErr: "is not a package URL",
		},
		{
			name:    "no name",
			id:      "pkg:deb/",
			wantErr: "is not a package URL",
		},
		{
			name:    "an escape that is not valid",
			id:      "pkg:deb/debian/libsqlite3-0@3.46%zz",
			wantErr: "is not a package URL",
		},
		{
			name:    "a qualifier listed twice",
			id:      "pkg:deb/debian/libsqlite3-0?arch=arm64&arch=amd64",
			wantErr: "is not a package URL",
		},
		{
			name:    "not a package URL",
			id:      "docker.io/valkey/valkey",
			wantErr: "is not a package URL",
		},
		{
			name:    "an image with a repository that has a tag",
			id:      "pkg:oci/valkey?repository_url=docker.io/valkey/valkey:8.1",
			wantErr: "has a repository_url that is not a registry and repository",
		},
		{
			name:    "an image with a repository that is a URL",
			id:      "pkg:oci/valkey?repository_url=https://docker.io/valkey/valkey",
			wantErr: "has a repository_url that is not a registry and repository",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			got, err := parsePURL(tt.id)
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				g.Expect(got).To(Equal(packageurl.PackageURL{}))
				return
			}
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(got.String()).To(Equal(tt.want))
		})
	}
}
