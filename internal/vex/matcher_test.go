// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"fmt"
	"sync"
	"testing"

	. "github.com/onsi/gomega"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// testCVE is the vulnerability of the finding in the tests.
	testCVE = "CVE-2026-119586"

	// valkeyDigestPURL is the image of the tests as a package URL with its digest.
	valkeyDigestPURL = "pkg:oci/valkey@sha256%3A" + testDigestHex
)

// newStatement returns a not_affected statement about a vulnerability.
func newStatement(name string, products ...fluxcdv1.VEXProduct) fluxcdv1.VEXStatement {
	return fluxcdv1.VEXStatement{
		Vulnerability: fluxcdv1.VEXVulnerability{Name: name},
		Products:      products,
		Status:        fluxcdv1.VEXStatusNotAffected,
		Justification: fluxcdv1.VEXVulnerableCodeNotInExecutePath,
	}
}

// newMatcher returns a Matcher for statements that can all be parsed.
func newMatcher(g Gomega, statements ...fluxcdv1.VEXStatement) *Matcher {
	m, err := NewMatcher(statements)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(m).NotTo(BeNil())
	return m
}

// newProduct returns a product with the given subcomponents.
func newProduct(id string, subcomponents ...string) fluxcdv1.VEXProduct {
	product := fluxcdv1.VEXProduct{ID: id}
	for _, subcomponent := range subcomponents {
		product.Subcomponents = append(product.Subcomponents, fluxcdv1.VEXSubcomponent{ID: subcomponent})
	}
	return product
}

// newFinding returns a finding of a package.
func newFinding(id, purl string, aliases ...string) scanner.Finding {
	return scanner.Finding{
		ID:       id,
		Aliases:  aliases,
		Severity: fluxcdv1.SeverityHigh,
		State:    scanner.FixStateWontFix,
		Package:  "libsqlite3-0",
		Version:  "3.46.1-7+deb13u2",
		PURL:     purl,
	}
}

// TestMatcher_Match_MeasuredProducts holds the rows of the table
// "How the product matches" of the API spec, measured with Grype
// on the valkey image. A row that left 233 findings of 234 suppressed one.
func TestMatcher_Match_MeasuredProducts(t *testing.T) {
	tests := []struct {
		name    string
		product fluxcdv1.VEXProduct
		want    bool
	}{
		{
			name:    "package purl, exact",
			product: newProduct(sqliteGrype),
			want:    true,
		},
		{
			name:    "package purl without qualifiers",
			product: newProduct("pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2"),
			want:    true,
		},
		{
			name:    "package purl without version",
			product: newProduct("pkg:deb/debian/libsqlite3-0"),
			want:    true,
		},
		{
			name:    "pkg:oci/valkey",
			product: newProduct("pkg:oci/valkey"),
			want:    true,
		},
		{
			name: "pkg:oci/valkey with repository_url and package subcomponent",
			product: newProduct("pkg:oci/valkey?repository_url=docker.io/valkey/valkey",
				"pkg:deb/debian/libsqlite3-0"),
			want: true,
		},
		{
			name:    "image with digest and package subcomponent",
			product: newProduct(valkeyDigestPURL, "pkg:deb/debian/libsqlite3-0"),
			want:    true,
		},
		{
			name:    "wrong package name",
			product: newProduct("pkg:deb/debian/libsqlite3-1@3.46.1-7%2Bdeb13u2?arch=arm64"),
		},
		{
			name:    "wrong package version",
			product: newProduct("pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u1?arch=arm64"),
		},
		{
			name:    "pkg:oci/redis",
			product: newProduct("pkg:oci/redis"),
		},
		{
			name:    "pkg:oci/valkey with the repository_url of another registry",
			product: newProduct("pkg:oci/valkey?repository_url=ghcr.io/other/valkey"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			statement := newStatement(testCVE, tt.product)
			m := newMatcher(g, statement)

			got := m.Match(valkeyImage, newFinding(testCVE, sqliteGrype))
			if !tt.want {
				g.Expect(got).To(BeNil())
				return
			}
			g.Expect(got).NotTo(BeNil())
			g.Expect(*got).To(Equal(statement))
		})
	}
}

func TestMatcher_Match_PackageProduct(t *testing.T) {
	tests := []struct {
		name    string
		product fluxcdv1.VEXProduct
		image   string
		purl    string
		want    bool
	}{
		{
			name:    "the package in the valkey image",
			product: newProduct("pkg:deb/debian/libsqlite3-0"),
			image:   valkeyImage,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the package in another image",
			product: newProduct("pkg:deb/debian/libsqlite3-0"),
			image:   "ghcr.io/fluxcd/source-controller:v1.8.0",
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "another package",
			product: newProduct("pkg:deb/debian/libsqlite3-0"),
			image:   valkeyImage,
			purl:    "pkg:deb/debian/zlib1g@1.3.1-1?arch=arm64&distro=debian-13",
		},
		{
			name:    "no version in the statement and a version in the finding",
			product: newProduct("pkg:deb/debian/libsqlite3-0"),
			image:   valkeyImage,
			purl:    sqliteTrivy,
			want:    true,
		},
		{
			name:    "the version of the finding",
			product: newProduct("pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2"),
			image:   valkeyImage,
			purl:    sqliteTrivy,
			want:    true,
		},
		{
			name:    "the version before the upgrade",
			product: newProduct("pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u1"),
			image:   valkeyImage,
			purl:    sqliteTrivy,
		},
		{
			name:    "a version in the statement and none in the finding",
			product: newProduct("pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2"),
			image:   valkeyImage,
			purl:    "pkg:deb/debian/libsqlite3-0?arch=arm64",
		},
		{
			name:    "the upstream qualifier, on Grype",
			product: newProduct("pkg:deb/debian/libsqlite3-0?upstream=sqlite3"),
			image:   valkeyImage,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the upstream qualifier, on Trivy which does not write it",
			product: newProduct("pkg:deb/debian/libsqlite3-0?upstream=sqlite3"),
			image:   valkeyImage,
			purl:    sqliteTrivy,
		},
		{
			name:    "the Go standard library without v, on Grype",
			product: newProduct("pkg:golang/stdlib@1.27.4"),
			image:   valkeyImage,
			purl:    stdlibGrype,
			want:    true,
		},
		{
			name:    "the Go standard library without v, on Trivy",
			product: newProduct("pkg:golang/stdlib@1.27.4"),
			image:   valkeyImage,
			purl:    stdlibTrivy,
			want:    true,
		},
		{
			name:    "the Go standard library with v, on Grype",
			product: newProduct("pkg:golang/stdlib@v1.27.4"),
			image:   valkeyImage,
			purl:    stdlibGrype,
			want:    true,
		},
		{
			name:    "the Go standard library with v, on Trivy",
			product: newProduct("pkg:golang/stdlib@v1.27.4"),
			image:   valkeyImage,
			purl:    stdlibTrivy,
			want:    true,
		},
		{
			name:    "another version of the Go standard library",
			product: newProduct("pkg:golang/stdlib@1.27.5"),
			image:   valkeyImage,
			purl:    stdlibTrivy,
		},
		{
			name:    "a version that starts with v and no digit",
			product: newProduct("pkg:generic/tool@vnext"),
			image:   valkeyImage,
			purl:    "pkg:generic/tool@next",
		},
		{
			name:    "a Go module in upper case, which the specification takes as the same package",
			product: newProduct("pkg:golang/GitHub.com/Example/Module"),
			image:   valkeyImage,
			purl:    "pkg:golang/github.com/example/module@v1.2.3",
			want:    true,
		},
		{
			// Deliberate: a finding does not say what its package is part of.
			name:    "a package with a subcomponent",
			product: newProduct("pkg:deb/debian/libsqlite3-0", "pkg:deb/debian/libsqlite3-0"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
		{
			name:    "an image of the docker type is not an image product",
			product: newProduct("pkg:docker/valkey/valkey"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			m := newMatcher(g, newStatement(testCVE, tt.product))

			got := m.Match(tt.image, newFinding(testCVE, tt.purl))
			g.Expect(got != nil).To(Equal(tt.want))
		})
	}
}

func TestMatcher_Match_ImageProduct(t *testing.T) {
	const (
		valkeyTag          = "docker.io/valkey/valkey:8.1"
		valkeyTagAndDigest = "docker.io/valkey/valkey:8.1@" + testDigest
		valkeyMirror       = "registry.example.com/mirror/valkey@" + testDigest
		otherDigest        = "sha256%3A0000000000000000000000000000000000000000000000000000000000000000"
	)

	tests := []struct {
		name    string
		product fluxcdv1.VEXProduct
		image   string
		purl    string
		want    bool
	}{
		// The name.
		{
			name:    "the name of the image",
			product: newProduct("pkg:oci/valkey"),
			image:   valkeyImage,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "every package of the image",
			product: newProduct("pkg:oci/valkey"),
			image:   valkeyImage,
			purl:    stdlibTrivy,
			want:    true,
		},
		{
			name:    "the image pulled from a mirror",
			product: newProduct("pkg:oci/valkey"),
			image:   valkeyMirror,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the image pulled from a mirror that keeps the path of the origin",
			product: newProduct("pkg:oci/valkey"),
			image:   "registry.example.com:5000/cache/docker.io/valkey/valkey:8.1",
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the official image named without a registry",
			product: newProduct("pkg:oci/valkey"),
			image:   "valkey:8.1",
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "another image",
			product: newProduct("pkg:oci/redis"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
		{
			name:    "an image whose name starts with the name",
			product: newProduct("pkg:oci/valkey"),
			image:   "docker.io/valkey/valkey-bundle:8.1",
			purl:    sqliteGrype,
		},
		{
			name:    "an image with the name in its path",
			product: newProduct("pkg:oci/valkey"),
			image:   "docker.io/valkey/server:8.1",
			purl:    sqliteGrype,
		},
		{
			name:    "the name in upper case",
			product: newProduct("pkg:oci/Valkey"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
		{
			name:    "a namespace, which an image does not have",
			product: newProduct("pkg:oci/valkey/valkey"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
		{
			name:    "a subpath, which an image does not have",
			product: newProduct("pkg:oci/valkey#usr/bin"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},

		// The repository_url qualifier.
		{
			name:    "the registry and repository of the image",
			product: newProduct("pkg:oci/valkey?repository_url=docker.io/valkey/valkey"),
			image:   valkeyImage,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the registry and repository with encoded slashes",
			product: newProduct("pkg:oci/valkey?repository_url=docker.io%2Fvalkey%2Fvalkey"),
			image:   valkeyImage,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "another repository with encoded slashes",
			product: newProduct("pkg:oci/valkey?repository_url=ghcr.io%2Fother%2Fvalkey"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
		{
			name:    "the repository with the old name of Docker Hub",
			product: newProduct("pkg:oci/valkey?repository_url=index.docker.io/valkey/valkey"),
			image:   valkeyImage,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the image with the old name of Docker Hub",
			product: newProduct("pkg:oci/valkey?repository_url=docker.io/valkey/valkey"),
			image:   "index.docker.io/valkey/valkey:8.1",
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the repository and the image without a registry",
			product: newProduct("pkg:oci/valkey?repository_url=valkey/valkey"),
			image:   "valkey/valkey:8.1",
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the official image",
			product: newProduct("pkg:oci/valkey?repository_url=docker.io/library/valkey"),
			image:   "valkey:8.1",
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the registry of the repository in upper case",
			product: newProduct("pkg:oci/source-controller?repository_url=GHCR.io/fluxcd/source-controller"),
			image:   "ghcr.io/fluxcd/source-controller:v1.8.0",
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the registry of the image in upper case",
			product: newProduct("pkg:oci/source-controller?repository_url=ghcr.io/fluxcd/source-controller"),
			image:   "GHCR.io/fluxcd/source-controller:v1.8.0",
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the short form of an official image",
			product: newProduct("pkg:oci/valkey?repository_url=docker.io/valkey"),
			image:   "registry-1.docker.io/library/valkey:8.1",
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "another registry",
			product: newProduct("pkg:oci/valkey?repository_url=ghcr.io/valkey/valkey"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
		{
			name:    "another repository of the registry",
			product: newProduct("pkg:oci/valkey?repository_url=docker.io/other/valkey"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
		{
			name:    "the repository of the origin and the image pulled from a mirror",
			product: newProduct("pkg:oci/valkey?repository_url=docker.io/valkey/valkey"),
			image:   valkeyMirror,
			purl:    sqliteGrype,
		},
		{
			name:    "the official image is not the image of an organization",
			product: newProduct("pkg:oci/valkey?repository_url=docker.io/valkey"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},

		// The version, which is the digest.
		{
			name:    "the digest of the image",
			product: newProduct(valkeyDigestPURL),
			image:   valkeyImage,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the digest that is not encoded",
			product: newProduct("pkg:oci/valkey@" + testDigest),
			image:   valkeyImage,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the digest of an image with a tag and a digest",
			product: newProduct(valkeyDigestPURL),
			image:   valkeyTagAndDigest,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the digest and the repository",
			product: newProduct(valkeyDigestPURL + "?repository_url=docker.io/valkey/valkey"),
			image:   valkeyTagAndDigest,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the digest of the image pulled from a mirror",
			product: newProduct(valkeyDigestPURL),
			image:   valkeyMirror,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "another digest",
			product: newProduct("pkg:oci/valkey@" + otherDigest),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
		{
			name:    "a digest and an image named by its tag only",
			product: newProduct(valkeyDigestPURL),
			image:   valkeyTag,
			purl:    sqliteGrype,
		},
		{
			name:    "the digest with a leading v",
			product: newProduct("pkg:oci/valkey@v" + testDigest),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
		{
			name:    "the tag as the version",
			product: newProduct("pkg:oci/valkey@8.1"),
			image:   valkeyTagAndDigest,
			purl:    sqliteGrype,
		},

		// The other qualifiers. The tag of the reference is left out on purpose:
		// the runtime runs the digest, and the tag says nothing about the content.
		{
			name:    "a tag and an image named by the same tag",
			product: newProduct("pkg:oci/valkey?tag=8.1"),
			image:   valkeyTag,
			purl:    sqliteGrype,
		},
		{
			name:    "a tag and an image named by its digest",
			product: newProduct("pkg:oci/valkey?tag=8.1"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
		{
			name:    "a tag and an image named by the same tag and a digest",
			product: newProduct("pkg:oci/valkey?tag=8.1"),
			image:   valkeyTagAndDigest,
			purl:    sqliteGrype,
		},
		{
			name:    "a tag that says patched on the digest that is not",
			product: newProduct("pkg:oci/app?tag=patched"),
			image:   "registry.example.com/team/app:patched@" + testDigest,
			purl:    sqliteGrype,
		},
		{
			name:    "the latest tag and an image named without a tag",
			product: newProduct("pkg:oci/valkey?tag=latest"),
			image:   "docker.io/valkey/valkey",
			purl:    sqliteGrype,
		},
		{
			name:    "the architecture, which the reference does not show",
			product: newProduct("pkg:oci/valkey?arch=arm64"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},

		// The subcomponents.
		{
			name:    "the package of the finding as subcomponent",
			product: newProduct("pkg:oci/valkey", "pkg:deb/debian/libsqlite3-0"),
			image:   valkeyImage,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "the package of the finding as one of the subcomponents",
			product: newProduct("pkg:oci/valkey", "pkg:golang/stdlib", "pkg:deb/debian/libsqlite3-0"),
			image:   valkeyImage,
			purl:    sqliteGrype,
			want:    true,
		},
		{
			name:    "a subcomponent with the version of the finding, a leading v ignored",
			product: newProduct("pkg:oci/valkey", "pkg:golang/stdlib@1.27.4"),
			image:   valkeyImage,
			purl:    stdlibTrivy,
			want:    true,
		},
		{
			name:    "another package as subcomponent",
			product: newProduct("pkg:oci/valkey", "pkg:golang/stdlib"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
		{
			name:    "a subcomponent with another version",
			product: newProduct("pkg:oci/valkey", "pkg:golang/stdlib@1.27.5"),
			image:   valkeyImage,
			purl:    stdlibTrivy,
		},
		{
			name:    "a subcomponent with a qualifier the finding does not have",
			product: newProduct("pkg:oci/valkey", "pkg:deb/debian/libsqlite3-0?upstream=sqlite3"),
			image:   valkeyImage,
			purl:    sqliteTrivy,
		},
		{
			name:    "the package of the finding as subcomponent of another image",
			product: newProduct("pkg:oci/redis", "pkg:deb/debian/libsqlite3-0"),
			image:   valkeyImage,
			purl:    sqliteGrype,
		},
		{
			name: "the package of the finding as subcomponent of another repository",
			product: newProduct("pkg:oci/valkey?repository_url=ghcr.io/other/valkey",
				"pkg:deb/debian/libsqlite3-0"),
			image: valkeyImage,
			purl:  sqliteGrype,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			m := newMatcher(g, newStatement(testCVE, tt.product))

			got := m.Match(tt.image, newFinding(testCVE, tt.purl))
			g.Expect(got != nil).To(Equal(tt.want))
		})
	}
}

func TestMatcher_Match_Vulnerability(t *testing.T) {
	tests := []struct {
		name          string
		vulnerability fluxcdv1.VEXVulnerability
		id            string
		aliases       []string
		want          bool
	}{
		// The rows of the table "How the vulnerability matches" of the API spec:
		// one finding filed as GO-2026-7052, whose alias is CVE-2026-97047.
		{
			// Grype does not suppress here, as it does not read the aliases of
			// a finding. The controller does, so that a statement which names
			// the CVE works whichever ID the database files the finding under.
			name:          "the name is the alias of the finding",
			vulnerability: fluxcdv1.VEXVulnerability{Name: "CVE-2026-97047"},
			id:            "GO-2026-7052",
			aliases:       []string{"CVE-2026-97047"},
			want:          true,
		},
		{
			name:          "the name is the ID of the finding",
			vulnerability: fluxcdv1.VEXVulnerability{Name: "GO-2026-7052"},
			id:            "GO-2026-7052",
			aliases:       []string{"CVE-2026-97047"},
			want:          true,
		},
		{
			name: "the name is the alias of the finding and an alias is its ID",
			vulnerability: fluxcdv1.VEXVulnerability{
				Name:    "CVE-2026-97047",
				Aliases: []string{"GO-2026-7052"},
			},
			id:      "GO-2026-7052",
			aliases: []string{"CVE-2026-97047"},
			want:    true,
		},

		// The three ways that match.
		{
			name:          "the name is the ID of the finding, without aliases",
			vulnerability: fluxcdv1.VEXVulnerability{Name: "CVE-2026-97047"},
			id:            "CVE-2026-97047",
			want:          true,
		},
		{
			name:          "the name is the second alias of the finding",
			vulnerability: fluxcdv1.VEXVulnerability{Name: "CVE-2026-97047"},
			id:            "GO-2026-7052",
			aliases:       []string{"GHSA-xxxx-yyyy-zzzz", "CVE-2026-97047"},
			want:          true,
		},
		{
			name: "an alias is the ID of the finding",
			vulnerability: fluxcdv1.VEXVulnerability{
				Name:    "CVE-2026-97047",
				Aliases: []string{"GHSA-xxxx-yyyy-zzzz", "GO-2026-7052"},
			},
			id:   "GO-2026-7052",
			want: true,
		},

		// The way that does not: an alias of the statement is not compared
		// with the aliases of the finding.
		{
			name: "an alias is an alias of the finding",
			vulnerability: fluxcdv1.VEXVulnerability{
				Name:    "CVE-2026-97047",
				Aliases: []string{"GHSA-xxxx-yyyy-zzzz"},
			},
			id:      "GO-2026-7052",
			aliases: []string{"CVE-2026-11111", "GHSA-xxxx-yyyy-zzzz"},
		},
		{
			// Two CVEs of one Red Hat advisory: a statement about CVE-A with
			// the alias RHSA-X must not reach a finding of CVE-B.
			name: "another CVE with the same advisory as alias",
			vulnerability: fluxcdv1.VEXVulnerability{
				Name:    "CVE-2026-97047",
				Aliases: []string{"RHSA-2026:1234"},
			},
			id:      "CVE-2026-97048",
			aliases: []string{"RHSA-2026:1234"},
		},
		{
			name: "no ID in common",
			vulnerability: fluxcdv1.VEXVulnerability{
				Name:    "CVE-2026-97047",
				Aliases: []string{"GO-2026-7052"},
			},
			id:      "CVE-2026-11111",
			aliases: []string{"GO-2026-1111"},
		},

		// One step and never chained: a statement about one CVE of an
		// advisory does not reach the other CVE through the advisory.
		{
			name:          "another CVE of the same advisory",
			vulnerability: fluxcdv1.VEXVulnerability{Name: "CVE-2026-97047"},
			id:            "CVE-2026-97048",
			aliases:       []string{"RHSA-2026:1234"},
		},
		{
			name:          "another CVE of the same advisory, filed under the advisory",
			vulnerability: fluxcdv1.VEXVulnerability{Name: "CVE-2026-97047"},
			id:            "RHSA-2026:1234",
			aliases:       []string{"CVE-2026-97048"},
		},
		{
			// A statement that names the advisory is about all of its CVEs.
			name:          "the name is the advisory, which is an alias of the finding",
			vulnerability: fluxcdv1.VEXVulnerability{Name: "RHSA-2026:1234"},
			id:            "CVE-2026-97048",
			aliases:       []string{"RHSA-2026:1234"},
			want:          true,
		},
		{
			name: "an alias is the advisory, which is the ID of the finding",
			vulnerability: fluxcdv1.VEXVulnerability{
				Name:    "CVE-2026-97047",
				Aliases: []string{"RHSA-2026:1234"},
			},
			id:      "RHSA-2026:1234",
			aliases: []string{"CVE-2026-97048"},
			want:    true,
		},

		// The comparison is exact.
		{
			name:          "the name in lower case",
			vulnerability: fluxcdv1.VEXVulnerability{Name: "cve-2026-97047"},
			id:            "CVE-2026-97047",
		},
		{
			name:          "the name is the start of the ID",
			vulnerability: fluxcdv1.VEXVulnerability{Name: "CVE-2026-9704"},
			id:            "CVE-2026-97047",
		},
		{
			name:          "a space after the name",
			vulnerability: fluxcdv1.VEXVulnerability{Name: "CVE-2026-97047 "},
			id:            "CVE-2026-97047",
		},
		{
			name:          "the name is an alias of the finding in lower case",
			vulnerability: fluxcdv1.VEXVulnerability{Name: "CVE-2026-97047"},
			id:            "GO-2026-7052",
			aliases:       []string{"cve-2026-97047"},
		},
		{
			name: "an alias is the ID of the finding in lower case",
			vulnerability: fluxcdv1.VEXVulnerability{
				Name:    "CVE-2026-97047",
				Aliases: []string{"go-2026-7052"},
			},
			id: "GO-2026-7052",
		},

		// An empty ID is not an ID.
		{
			name:          "a finding without ID",
			vulnerability: fluxcdv1.VEXVulnerability{Name: "CVE-2026-97047"},
			id:            "",
		},
		{
			name:          "a statement without name and a finding without ID",
			vulnerability: fluxcdv1.VEXVulnerability{Name: ""},
			id:            "",
		},
		{
			name:          "a statement without name and a finding with an empty alias",
			vulnerability: fluxcdv1.VEXVulnerability{Name: ""},
			id:            "CVE-2026-11111",
			aliases:       []string{""},
		},
		{
			name: "a statement with an empty alias and a finding without ID",
			vulnerability: fluxcdv1.VEXVulnerability{
				Name:    "CVE-2026-97047",
				Aliases: []string{""},
			},
			id: "",
		},
		{
			name: "a statement and a finding with an empty alias",
			vulnerability: fluxcdv1.VEXVulnerability{
				Name:    "CVE-2026-97047",
				Aliases: []string{""},
			},
			id:      "CVE-2026-11111",
			aliases: []string{""},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			statement := newStatement("", newProduct("pkg:oci/valkey"), newProduct("pkg:golang/stdlib"))
			statement.Vulnerability = tt.vulnerability
			m := newMatcher(g, statement)

			got := m.Match(valkeyImage, newFinding(tt.id, stdlibGrype, tt.aliases...))
			g.Expect(got != nil).To(Equal(tt.want))
		})
	}
}

func TestMatcher_Match_Status(t *testing.T) {
	tests := []struct {
		status fluxcdv1.VEXStatus
		want   bool
	}{
		{status: fluxcdv1.VEXStatusNotAffected, want: true},
		{status: fluxcdv1.VEXStatusFixed, want: true},
		{status: "affected"},
		{status: "under_investigation"},
		{status: "NOT_AFFECTED"},
		{status: ""},
	}

	for _, tt := range tests {
		t.Run(string(tt.status), func(t *testing.T) {
			products := []fluxcdv1.VEXProduct{
				newProduct("pkg:oci/valkey"),
				newProduct("pkg:deb/debian/libsqlite3-0"),
			}
			for _, product := range products {
				g := NewWithT(t)

				statement := newStatement(testCVE, product)
				statement.Status = tt.status
				statement.Justification = ""
				statement.ImpactStatement = "The fix is backported"
				m := newMatcher(g, statement)

				got := m.Match(valkeyImage, newFinding(testCVE, sqliteGrype))
				if !tt.want {
					g.Expect(got).To(BeNil())
					continue
				}
				g.Expect(got).NotTo(BeNil())
				g.Expect(got.Status).To(Equal(tt.status))
				g.Expect(got.ImpactStatement).To(Equal("The fix is backported"))
			}
		})
	}
}

func TestMatcher_Match_Precedence(t *testing.T) {
	// labeled returns a statement that can be told apart by its impact statement.
	labeled := func(label, name string, products ...fluxcdv1.VEXProduct) fluxcdv1.VEXStatement {
		statement := newStatement(name, products...)
		statement.ImpactStatement = label
		return statement
	}

	var (
		byPackage     = newProduct("pkg:deb/debian/libsqlite3-0")
		byImage       = newProduct("pkg:oci/valkey")
		byImageScoped = newProduct("pkg:oci/valkey", "pkg:deb/debian/libsqlite3-0")
		otherPackage  = newProduct("pkg:deb/debian/zlib1g")
		otherImage    = newProduct("pkg:oci/redis")
		otherSubcomp  = newProduct("pkg:oci/valkey", "pkg:deb/debian/zlib1g")
	)

	tests := []struct {
		name       string
		statements []fluxcdv1.VEXStatement
		want       string
	}{
		{
			name: "no statements",
		},
		{
			name: "the image is tried before the package",
			statements: []fluxcdv1.VEXStatement{
				labeled("package", testCVE, byPackage),
				labeled("image", testCVE, byImage),
			},
			want: "image",
		},
		{
			name: "the image with a subcomponent is tried before the package",
			statements: []fluxcdv1.VEXStatement{
				labeled("package", testCVE, byPackage),
				labeled("image and package", testCVE, byImageScoped),
			},
			want: "image and package",
		},
		{
			name: "the first of two images",
			statements: []fluxcdv1.VEXStatement{
				labeled("first", testCVE, byImage),
				labeled("second", testCVE, byImageScoped),
			},
			want: "first",
		},
		{
			name: "the first of two images, in the other order",
			statements: []fluxcdv1.VEXStatement{
				labeled("first", testCVE, byImageScoped),
				labeled("second", testCVE, byImage),
			},
			want: "first",
		},
		{
			name: "the first of two packages",
			statements: []fluxcdv1.VEXStatement{
				labeled("first", testCVE, byPackage),
				labeled("second", testCVE, newProduct(sqliteGrype)),
			},
			want: "first",
		},
		{
			name: "the first of two equal statements",
			statements: []fluxcdv1.VEXStatement{
				labeled("first", testCVE, byPackage),
				labeled("second", testCVE, byPackage),
			},
			want: "first",
		},
		{
			// Deliberate: the order of the spec decides and the timestamps
			// play no part. Grype takes the oldest statement.
			name: "the first of two statements when the second is older",
			statements: []fluxcdv1.VEXStatement{
				func() fluxcdv1.VEXStatement {
					statement := labeled("first", testCVE, byPackage)
					statement.Timestamp = "2026-12-27T14:02:11Z"
					return statement
				}(),
				func() fluxcdv1.VEXStatement {
					statement := labeled("second", testCVE, byPackage)
					statement.Timestamp = "2025-01-01T00:00:00Z"
					return statement
				}(),
			},
			want: "first",
		},
		{
			name: "the package when the image does not match",
			statements: []fluxcdv1.VEXStatement{
				labeled("package", testCVE, byPackage),
				labeled("other image", testCVE, otherImage),
				labeled("other subcomponent", testCVE, otherSubcomp),
			},
			want: "package",
		},
		{
			name: "the package when the image is about another vulnerability",
			statements: []fluxcdv1.VEXStatement{
				labeled("package", testCVE, byPackage),
				labeled("image", "CVE-2026-11111", byImage),
			},
			want: "package",
		},
		{
			name: "the statements that do not match are passed over",
			statements: []fluxcdv1.VEXStatement{
				labeled("other vulnerability", "CVE-2026-11111", byPackage),
				labeled("other package", testCVE, otherPackage),
				labeled("package with a subcomponent", testCVE, newProduct("pkg:deb/debian/libsqlite3-0", sqliteGrype)),
				labeled("package", testCVE, byPackage),
				labeled("later", testCVE, byPackage),
			},
			want: "package",
		},
		{
			name: "the second product of a statement",
			statements: []fluxcdv1.VEXStatement{
				labeled("package", testCVE, otherPackage, otherImage, byPackage),
			},
			want: "package",
		},
		{
			name: "a statement with both kinds of product, by its image",
			statements: []fluxcdv1.VEXStatement{
				labeled("package", testCVE, byPackage),
				labeled("both", testCVE, otherPackage, byImage),
			},
			want: "both",
		},
		{
			name: "a status that does not suppress is passed over",
			statements: []fluxcdv1.VEXStatement{
				func() fluxcdv1.VEXStatement {
					statement := labeled("affected", testCVE, byImage)
					statement.Status = "affected"
					return statement
				}(),
				labeled("package", testCVE, byPackage),
			},
			want: "package",
		},
		{
			name: "nothing matches",
			statements: []fluxcdv1.VEXStatement{
				labeled("other vulnerability", "CVE-2026-11111", byPackage, byImage),
				labeled("other package", testCVE, otherPackage),
				labeled("other image", testCVE, otherImage),
				labeled("other subcomponent", testCVE, otherSubcomp),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			m := newMatcher(g, tt.statements...)

			got := m.Match(valkeyImage, newFinding(testCVE, sqliteGrype))
			if tt.want == "" {
				g.Expect(got).To(BeNil())
				return
			}
			g.Expect(got).NotTo(BeNil())
			g.Expect(got.ImpactStatement).To(Equal(tt.want))
		})
	}
}

// TestMatcher_Match_Unparsable checks that a package URL of a finding and an
// image reference that cannot be parsed do not match, and are never taken as
// something that matches more.
func TestMatcher_Match_Unparsable(t *testing.T) {
	tests := []struct {
		name    string
		product fluxcdv1.VEXProduct
		image   string
		purl    string
		want    bool
	}{
		// The package URL of the finding.
		{
			name:    "a package and a finding without package URL",
			product: newProduct("pkg:deb/debian/libsqlite3-0"),
			image:   valkeyImage,
			purl:    "",
		},
		{
			name:    "an image with a subcomponent and a finding without package URL",
			product: newProduct("pkg:oci/valkey", "pkg:deb/debian/libsqlite3-0"),
			image:   valkeyImage,
			purl:    "",
		},
		{
			// The statement is about every package of the image,
			// so the package of the finding is not compared.
			name:    "an image without subcomponents and a finding without package URL",
			product: newProduct("pkg:oci/valkey"),
			image:   valkeyImage,
			purl:    "",
			want:    true,
		},
		{
			name:    "a package and a finding whose package URL cannot be parsed",
			product: newProduct("pkg:deb/debian/libsqlite3-0"),
			image:   valkeyImage,
			purl:    "deb/debian/libsqlite3-0",
		},
		{
			name:    "an image with a subcomponent and a finding whose package URL cannot be parsed",
			product: newProduct("pkg:oci/valkey", "pkg:deb/debian/libsqlite3-0"),
			image:   valkeyImage,
			purl:    "pkg:deb/debian/libsqlite3-0@3.46%zz",
		},
		{
			name:    "an image without subcomponents and a finding whose package URL cannot be parsed",
			product: newProduct("pkg:oci/valkey"),
			image:   valkeyImage,
			purl:    "pkg:deb/debian/libsqlite3-0@3.46%zz",
			want:    true,
		},

		{
			// Decoded, the namespace would be a/b, as in the statement.
			name:    "a package and a finding with an encoded slash in its namespace",
			product: newProduct("pkg:generic/a/b/lib"),
			image:   valkeyImage,
			purl:    "pkg:generic/a%2Fb/lib@1.0.0",
		},
		{
			name:    "a package and a finding with an encoded slash in its subpath",
			product: newProduct("pkg:generic/a/b/lib#dir/sub"),
			image:   valkeyImage,
			purl:    "pkg:generic/a/b/lib@1.0.0#dir%2fsub",
		},
		{
			name:    "a package and the same finding without the encoded slash",
			product: newProduct("pkg:generic/a/b/lib#dir/sub"),
			image:   valkeyImage,
			purl:    "pkg:generic/a/b/lib@1.0.0#dir/sub",
			want:    true,
		},

		// The image reference.
		{
			// It would read as the image sha256 of Docker Hub, with a tag.
			name:    "an image named sha256 and a reference that is only a digest",
			product: newProduct("pkg:oci/sha256"),
			image:   testDigest,
			purl:    sqliteGrype,
		},
		{
			name:    "an image named sha512 and a reference that is only a digest",
			product: newProduct("pkg:oci/sha512"),
			image:   "sha512:" + testDigestHex + testDigestHex,
			purl:    sqliteGrype,
		},
		{
			name:    "an image and a reference with the scheme of a container ID",
			product: newProduct("pkg:oci/valkey"),
			image:   "containerd://docker.io/valkey/valkey@" + testDigest,
			purl:    sqliteGrype,
		},
		{
			name:    "an image and no image reference",
			product: newProduct("pkg:oci/valkey"),
			image:   "",
			purl:    sqliteGrype,
		},
		{
			name:    "an image and a reference that cannot be parsed",
			product: newProduct("pkg:oci/valkey"),
			image:   "docker-pullable://docker.io/valkey/valkey@" + testDigest,
			purl:    sqliteGrype,
		},
		{
			name:    "an image and a reference with a broken digest",
			product: newProduct("pkg:oci/valkey"),
			image:   "docker.io/valkey/valkey@sha256:9c1f",
			purl:    sqliteGrype,
		},
		{
			name:    "an image with a subcomponent and a reference that cannot be parsed",
			product: newProduct("pkg:oci/valkey", "pkg:deb/debian/libsqlite3-0"),
			image:   "docker.io/Valkey/valkey",
			purl:    sqliteGrype,
		},
		{
			// The statement is about the package in every image,
			// so the image is not compared.
			name:    "a package and a reference that cannot be parsed",
			product: newProduct("pkg:deb/debian/libsqlite3-0"),
			image:   "",
			purl:    sqliteGrype,
			want:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			m := newMatcher(g, newStatement(testCVE, tt.product))

			var got *fluxcdv1.VEXStatement
			g.Expect(func() {
				got = m.Match(tt.image, newFinding(testCVE, tt.purl))
			}).NotTo(Panic())
			g.Expect(got != nil).To(Equal(tt.want))
		})
	}
}

func TestMatcher_Match_Statement(t *testing.T) {
	g := NewWithT(t)

	statements := []fluxcdv1.VEXStatement{
		{
			Vulnerability: fluxcdv1.VEXVulnerability{
				Name:    "CVE-2026-97047",
				Aliases: []string{"GO-2026-7052"},
			},
			Timestamp: "2026-12-27T14:02:11Z",
			Products: []fluxcdv1.VEXProduct{
				newProduct("pkg:oci/valkey?repository_url=docker.io/valkey/valkey", "pkg:golang/stdlib"),
			},
			Status:          fluxcdv1.VEXStatusNotAffected,
			Justification:   fluxcdv1.VEXVulnerableCodeNotInExecutePath,
			ImpactStatement: "The vulnerable function is never called",
		},
	}
	want := *statements[0].DeepCopy()

	m := newMatcher(g, statements...)

	// The matcher keeps its own copy of the statements, on purpose.
	statements[0].Vulnerability.Name = "CVE-2026-11111"
	statements[0].Vulnerability.Aliases[0] = "GO-2026-1111"
	statements[0].Products[0].ID = "pkg:oci/redis"
	statements[0].Products[0].Subcomponents[0].ID = "pkg:golang/other"
	statements[0].ImpactStatement = "Changed"

	got := m.Match(valkeyImage, newFinding("GO-2026-7052", stdlibGrype, "CVE-2026-97047"))
	g.Expect(got).NotTo(BeNil())
	g.Expect(*got).To(Equal(want))

	// Every match returns a pointer to that copy, on purpose.
	again := m.Match(valkeyImage, newFinding("CVE-2026-97047", stdlibTrivy))
	g.Expect(again).To(BeIdenticalTo(got))

	g.Expect(m.Match(valkeyImage, newFinding("CVE-2026-11111", stdlibGrype))).To(BeNil())
}

func TestNewMatcher_NoStatements(t *testing.T) {
	g := NewWithT(t)

	for _, statements := range [][]fluxcdv1.VEXStatement{nil, {}, {{}}} {
		m := newMatcher(g, statements...)
		g.Expect(m.Match(valkeyImage, newFinding(testCVE, sqliteGrype))).To(BeNil())
		g.Expect(m.Match("", scanner.Finding{})).To(BeNil())
	}
}

func TestMatcher_Match_Concurrent(t *testing.T) {
	g := NewWithT(t)

	m := newMatcher(g,
		newStatement(testCVE, newProduct("pkg:oci/valkey", "pkg:deb/debian/libsqlite3-0")),
		newStatement("CVE-2026-97047", newProduct("pkg:golang/stdlib")),
	)

	var wg sync.WaitGroup
	results := make([]bool, 16)
	for i := range results {
		wg.Go(func() {
			results[i] = true
			for range 100 {
				sqlite := m.Match(valkeyImage, newFinding(testCVE, sqliteGrype))
				stdlib := m.Match(valkeyImage, newFinding("GO-2026-7052", stdlibTrivy, "CVE-2026-97047"))
				other := m.Match(valkeyImage, newFinding("CVE-2026-11111", stdlibTrivy))
				if sqlite == nil || stdlib == nil || other != nil {
					results[i] = false
				}
			}
		})
	}
	wg.Wait()

	g.Expect(results).To(HaveEach(BeTrue()))
}

// TestNewMatcher_Errors checks that a statement with an @id that cannot be
// matched is refused, so that it can never match less or more than written.
func TestNewMatcher_Errors(t *testing.T) {
	tests := []struct {
		name       string
		statements []fluxcdv1.VEXStatement
		wantErr    []string
	}{
		{
			name: "packages and images",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct(sqliteGrype), newProduct("pkg:golang/stdlib")),
				newStatement(testCVE,
					newProduct("pkg:oci/valkey"),
					newProduct("pkg:oci/valkey?repository_url=docker.io/valkey/valkey", "pkg:golang/stdlib@v1.27.4"),
					newProduct(valkeyDigestPURL+"?repository_url=docker.io%2Fvalkey%2Fvalkey", sqliteTrivy),
				),
			},
		},
		{
			name: "products that never match but can be parsed",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE,
					newProduct("pkg:oci/valkey/valkey?arch=arm64&tag=8.1"),
					newProduct("pkg:deb/debian/libsqlite3-0", "pkg:deb/debian/libsqlite3-0"),
				),
			},
		},
		{
			name: "a product that is not a package URL",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct("pkg:libsqlite3-0")),
			},
			wantErr: []string{
				`vex[0].products[0].@id: "pkg:libsqlite3-0" is not a package URL: purl is missing type or name`,
			},
		},
		{
			name: "a product with an escape that is not valid",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct("pkg:deb/debian/libsqlite3-0@3.46%zz")),
			},
			wantErr: []string{
				`vex[0].products[0].@id: "pkg:deb/debian/libsqlite3-0@3.46%zz" is not a package URL`,
			},
		},
		{
			name: "an empty product",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct("")),
			},
			wantErr: []string{
				`vex[0].products[0].@id: "" is not a package URL`,
			},
		},
		{
			name: "a subcomponent that is not a package URL",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct("pkg:oci/valkey", "pkg:golang/stdlib", "pkg:golang/")),
			},
			wantErr: []string{
				`vex[0].products[0].subcomponents[1].@id: "pkg:golang/" is not a package URL: purl is missing name`,
			},
		},
		{
			// Without the error the image would be left with no
			// subcomponent, and apply to every package.
			name: "an image whose only subcomponent is not a package URL",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct("pkg:oci/valkey", "pkg:deb")),
			},
			wantErr: []string{
				`vex[0].products[0].subcomponents[0].@id: "pkg:deb" is not a package URL`,
			},
		},
		{
			name: "an image with a repository_url that has a tag",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct("pkg:oci/valkey?repository_url=docker.io/valkey/valkey:8.1")),
			},
			wantErr: []string{
				`vex[0].products[0].@id: "pkg:oci/valkey?repository_url=docker.io/valkey/valkey:8.1" ` +
					`has a repository_url that is not a registry and repository: ` +
					`it must not have a tag or a digest`,
			},
		},
		{
			name: "an image with a repository_url that is a URL",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct("pkg:oci/valkey?repository_url=https://docker.io/valkey/valkey")),
			},
			wantErr: []string{
				`vex[0].products[0].@id: "pkg:oci/valkey?repository_url=https://docker.io/valkey/valkey" ` +
					`has a repository_url that is not a registry and repository`,
			},
		},
		{
			// The parser drops the qualifier, and the image
			// would match in every registry.
			name: "an image with an empty repository_url",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct("pkg:oci/valkey?repository_url=")),
			},
			wantErr: []string{
				`vex[0].products[0].@id: "pkg:oci/valkey?repository_url=" has a qualifier without a value`,
			},
		},
		{
			// The parser drops the version, and the package
			// would match in every version.
			name: "a package with an empty version",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct("pkg:golang/stdlib@")),
			},
			wantErr: []string{
				`vex[0].products[0].@id: "pkg:golang/stdlib@" has an empty version`,
			},
		},
		{
			name: "a subcomponent with an empty subpath",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct("pkg:oci/valkey", "pkg:golang/github.com/example/module#")),
			},
			wantErr: []string{
				`vex[0].products[0].subcomponents[0].@id: "pkg:golang/github.com/example/module#" has an empty subpath`,
			},
		},
		{
			name: "a package with an encoded slash in its namespace",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct("pkg:generic/a%2Fb/lib")),
			},
			wantErr: []string{
				`vex[0].products[0].@id: "pkg:generic/a%2Fb/lib" has a percent-encoded slash in its name or subpath`,
			},
		},
		{
			name: "every failure is reported with its field",
			statements: []fluxcdv1.VEXStatement{
				newStatement(testCVE, newProduct("pkg:golang/stdlib")),
				newStatement(testCVE,
					newProduct("pkg:oci/valkey"),
					newProduct("pkg:oci", "pkg:deb", "pkg:golang/stdlib", "pkg:apk/alpine/busybox@1.37%zz"),
				),
				func() fluxcdv1.VEXStatement {
					// A statement that does not suppress is checked like the others.
					statement := newStatement(testCVE, newProduct("pkg:golang/stdlib@"))
					statement.Status = "affected"
					return statement
				}(),
			},
			wantErr: []string{
				`vex[1].products[1].subcomponents[0].@id: "pkg:deb" is not a package URL`,
				`vex[1].products[1].subcomponents[2].@id: "pkg:apk/alpine/busybox@1.37%zz" is not a package URL`,
				`vex[1].products[1].@id: "pkg:oci" is not a package URL`,
				`vex[2].products[0].@id: "pkg:golang/stdlib@" has an empty version`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			m, err := NewMatcher(tt.statements)
			if len(tt.wantErr) == 0 {
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(m).NotTo(BeNil())
				return
			}
			g.Expect(err).To(HaveOccurred())
			g.Expect(m).To(BeNil())

			lines := []string{}
			if joined, ok := err.(interface{ Unwrap() []error }); ok {
				for _, e := range joined.Unwrap() {
					lines = append(lines, e.Error())
				}
			}
			g.Expect(lines).To(HaveLen(len(tt.wantErr)))
			for i, want := range tt.wantErr {
				g.Expect(lines[i]).To(ContainSubstring(want))
			}
		})
	}
}

// BenchmarkMatcher measures the largest list the API accepts, 500 statements
// of 64 products each, against the 1000 findings of an image.
func BenchmarkMatcher(b *testing.B) {
	statements := make([]fluxcdv1.VEXStatement, 0, 500)
	for i := range 500 {
		products := make([]fluxcdv1.VEXProduct, 0, 64)
		for j := range 64 {
			products = append(products, newProduct(
				fmt.Sprintf("pkg:oci/image-%d?repository_url=ghcr.io/example/image-%d", j, j),
				fmt.Sprintf("pkg:deb/debian/package-%d@1.%d.0", j, i),
			))
		}
		statement := newStatement(fmt.Sprintf("CVE-2026-%05d", i), products...)
		statement.Vulnerability.Aliases = []string{fmt.Sprintf("GHSA-%04d-xxxx-yyyy", i)}
		statements = append(statements, statement)
	}

	// The first 500 findings are about a vulnerability of a statement,
	// and 7 of them are in the package the statement names for the image.
	findings := make([]scanner.Finding, 0, 1000)
	for i := range 1000 {
		findings = append(findings, newFinding(
			fmt.Sprintf("GO-2026-%04d", i),
			fmt.Sprintf("pkg:deb/debian/package-%d@1.%d.0?arch=arm64&distro=debian-13", i%64, i),
			fmt.Sprintf("CVE-2026-%05d", i),
			fmt.Sprintf("GHSA-%04d-xxxx-yyyy", i),
		))
	}

	const image = "ghcr.io/example/image-63:v1.0.0@" + testDigest

	b.Run("NewMatcher", func(b *testing.B) {
		for b.Loop() {
			if _, err := NewMatcher(statements); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Match", func(b *testing.B) {
		m, err := NewMatcher(statements)
		if err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			suppressed := 0
			for i := range findings {
				if m.Match(image, findings[i]) != nil {
					suppressed++
				}
			}
			if suppressed != 7 {
				b.Fatalf("suppressed %d findings, want 7", suppressed)
			}
		}
	})
}
