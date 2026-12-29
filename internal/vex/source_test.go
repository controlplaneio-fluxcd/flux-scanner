// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	. "github.com/onsi/gomega"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

func parsedDocument(t *testing.T, path string, statements ...any) *Document {
	t.Helper()
	doc, skips := readDocument(t, path, documentData(t, docTime, statements...))
	g := NewWithT(t)
	g.Expect(doc).NotTo(BeNil())
	g.Expect(skips).To(BeNil())
	return doc
}

func TestSource_NewestMatchingStatement(t *testing.T) {
	image := newProduct("pkg:oci/valkey")
	pkg := newProduct("pkg:deb/debian/libsqlite3-0")
	other := newProduct("pkg:oci/redis")
	for _, tt := range []struct {
		name, older, newer string
		oldProd, newProd   fluxcdv1.VEXProduct
		want               string
	}{
		{"investigation then not affected", "under_investigation", "not_affected", image, image, "newer"},
		{"not affected then affected", "not_affected", "affected", image, image, ""},
		{"not affected then fixed", "not_affected", "fixed", image, image, "newer"},
		{"fixed then affected", "fixed", "affected", pkg, pkg, ""},
		{"not affected then investigation", "not_affected", "under_investigation", pkg, pkg, ""},
		{"newer package over image", "not_affected", "fixed", image, pkg, "newer"},
		{"newer nonmatching image", "fixed", "affected", pkg, other, "older"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			older := newStatement(testCVE, tt.oldProd)
			older.Status = fluxcdv1.VEXStatus(tt.older)
			older.Justification = ""
			older.ImpactStatement = "older"
			older.Timestamp = "2026-12-29T12:00:00+03:00"
			newer := newStatement(testCVE, tt.newProd)
			newer.Status = fluxcdv1.VEXStatus(tt.newer)
			newer.Justification = ""
			newer.ImpactStatement = "newer"
			newer.Timestamp = "2026-12-29T04:00:01-05:00"
			source := NewSource([]*Document{parsedDocument(t, docPath, newer, older)})
			got, path := source.Match(valkeyImage, newFinding(testCVE, sqliteGrype))
			switch tt.want {
			case "":
				g.Expect(got).To(BeNil())
				g.Expect(path).To(BeEmpty())
			case "newer":
				g.Expect(path).To(Equal(docPath))
				g.Expect(*got).To(Equal(newer))
			case "older":
				g.Expect(path).To(Equal(docPath))
				g.Expect(*got).To(Equal(older))
			}
		})
	}
}

func TestSource_ReadingOrder(t *testing.T) {
	for _, tt := range []struct {
		name, first, last string
		suppressed        bool
	}{
		{"affected in later path", "not_affected", "affected", false},
		{"not affected in later path", "affected", "not_affected", true},
		{"two suppressions", "fixed", "not_affected", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			first := newStatement("CVE", newProduct("pkg:oci/valkey"))
			first.Vulnerability.Aliases = []string{"GHSA", "GHSA"}
			first.Status = fluxcdv1.VEXStatus(tt.first)
			first.Justification = ""
			first.ImpactStatement = "B"
			first.Timestamp = "2026-12-29T12:00:00+02:00"
			last := newStatement("GHSA", newProduct("pkg:oci/valkey"))
			last.Status = fluxcdv1.VEXStatus(tt.last)
			last.ImpactStatement = "a"
			last.Timestamp = docTime
			earlyDoc := parsedDocument(t, "B.json", first)
			lateDoc := parsedDocument(t, "a.json", last)
			input := []*Document{lateDoc, earlyDoc}
			source := NewSource(input)
			g.Expect(input).To(Equal([]*Document{lateDoc, earlyDoc}))
			lateDoc.Path = "changed"
			for _, f := range []scanner.Finding{
				newFinding("CVE", "", "GHSA"),
				newFinding("GHSA", "", "CVE", "CVE"),
			} {
				got, path := source.Match(valkeyImage, f)
				if tt.suppressed {
					g.Expect(path).To(Equal("a.json"))
					g.Expect(*got).To(Equal(last))
				} else {
					g.Expect(got).To(BeNil())
					g.Expect(path).To(BeEmpty())
				}
			}
		})
	}

	t.Run("later statement within a document", func(t *testing.T) {
		g := NewWithT(t)
		first := newStatement(testCVE, newProduct("pkg:oci/valkey"))
		last := first
		last.ImpactStatement = "later in the file"
		source := NewSource([]*Document{parsedDocument(t, docPath, first, last)})
		got, path := source.Match(valkeyImage, newFinding(testCVE, ""))
		g.Expect(path).To(Equal(docPath))
		g.Expect(got.ImpactStatement).To(Equal(last.ImpactStatement))
	})

	t.Run("later document at the same path", func(t *testing.T) {
		g := NewWithT(t)
		st := newStatement(testCVE, newProduct("pkg:oci/valkey"))
		first := parsedDocument(t, docPath, st)
		st.ImpactStatement = "second document"
		last := parsedDocument(t, docPath, st)
		input := []*Document{first, nil, last}
		got, path := NewSource(input).Match(valkeyImage, newFinding(testCVE, ""))
		g.Expect(input).To(Equal([]*Document{first, nil, last}))
		g.Expect(path).To(Equal(docPath))
		g.Expect(got.ImpactStatement).To(Equal(st.ImpactStatement))
	})
}

func TestSource_Vulnerability(t *testing.T) {
	st := newStatement("CVE-A", newProduct("pkg:oci/app"))
	st.Vulnerability.Aliases = []string{"", "RHSA-X", "RHSA-X"}
	source := NewSource([]*Document{parsedDocument(t, docPath, st)})
	for _, tt := range []struct {
		name string
		f    scanner.Finding
		want bool
	}{
		{"name equals ID", newFinding("CVE-A", ""), true},
		{"name in finding aliases", newFinding("GO-X", "", "GO-Y", "CVE-A"), true},
		{"statement alias equals ID", newFinding("RHSA-X", ""), true},
		{"alias only in finding aliases", newFinding("CVE-B", "", "RHSA-X"), false},
		{"both lookups find one statement", newFinding("RHSA-X", "", "CVE-A", "CVE-A"), true},
		{"empty ID cannot match an empty alias", newFinding("", "", ""), false},
		{"nonempty alias still names the vulnerability", newFinding("", "", "CVE-A"), true},
		{"case sensitive", newFinding("cve-a", ""), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			got, path := source.Match("app", tt.f)
			if tt.want {
				g.Expect(path).To(Equal(docPath))
				g.Expect(got.Vulnerability).To(Equal(st.Vulnerability))
			} else {
				g.Expect(got).To(BeNil())
				g.Expect(path).To(BeEmpty())
			}
		})
	}
}

func TestSource_Products(t *testing.T) {
	for _, tt := range []struct {
		name, image, purl string
		product           fluxcdv1.VEXProduct
		want              bool
	}{
		{"whole image without finding purl", valkeyImage, "", newProduct("pkg:oci/valkey"), true},
		{"package without finding purl", valkeyImage, "", newProduct("pkg:golang/stdlib"), false},
		{"subcomponent without finding purl", valkeyImage, "", newProduct("pkg:oci/valkey", "pkg:golang/stdlib"), false},
		{"package with invalid image", "", stdlibTrivy, newProduct("pkg:golang/stdlib"), true},
		{"package qualifier required", "", "pkg:generic/lib", newProduct("pkg:generic/lib?arch=arm64"), false},
		{"image with matching digest", valkeyImage, "", newProduct(valkeyDigestPURL), true},
		{"image without required digest", "valkey", "", newProduct(valkeyDigestPURL), false},
		{"repository matches", valkeyImage, "", newProduct("pkg:oci/valkey?repository_url=index.docker.io/valkey/valkey"), true},
		{"different repository", "mirror.example/valkey", "", newProduct("pkg:oci/valkey?repository_url=docker.io/valkey/valkey"), false},
		{"OCI subcomponent treated as package", valkeyImage, "pkg:oci/ns/child@1.2", newProduct("pkg:oci/valkey", "pkg:oci/ns/child@v1.2"), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			doc := parsedDocument(t, docPath, newStatement(testCVE, tt.product))
			got, path := NewSource([]*Document{doc}).Match(tt.image, newFinding(testCVE, tt.purl))
			if tt.want {
				g.Expect(got).NotTo(BeNil())
				g.Expect(path).To(Equal(docPath))
			} else {
				g.Expect(got).To(BeNil())
				g.Expect(path).To(BeEmpty())
			}
		})
	}
}

func TestSource_TakeBackWithNullFields(t *testing.T) {
	older := newStatement(testCVE, newProduct("pkg:oci/app"))
	older.Timestamp = "2026-12-28T10:00:00Z"
	old := parsedDocument(t, "old.json", older)
	for _, tt := range []struct {
		name, field string
		value       any
	}{
		{"justification", "justification", nil},
		{"impact statement", "impact_statement", nil},
		{"timestamp", "timestamp", nil},
		{"aliases", "vulnerability", map[string]any{"name": testCVE, "aliases": nil}},
		{"subcomponents", "products", json.RawMessage(`[{"@id":"pkg:oci/app","subcomponents":null}]`)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			st := map[string]any{
				"vulnerability": map[string]string{"name": testCVE},
				"status":        "affected",
				"products":      []fluxcdv1.VEXProduct{newProduct("pkg:oci/app")},
			}
			st[tt.field] = tt.value
			newer := parsedDocument(t, docPath, st)
			g.Expect(newer.statements[0].statement.Timestamp).To(Equal(docTime))
			got, path := NewSource([]*Document{newer, old}).Match("app", newFinding(testCVE, ""))
			g.Expect(got).To(BeNil())
			g.Expect(path).To(BeEmpty())
		})
	}
}

func TestSource_SkippedTakeBack(t *testing.T) {
	old := parsedDocument(t, "old.json", newStatement(testCVE, newProduct("pkg:oci/app")))
	for _, tt := range []struct {
		name, timestamp string
		product         fluxcdv1.VEXProduct
		badContext      bool
		want            []Skip
	}{
		{"wrong document version", "", newProduct("pkg:oci/app"), true,
			[]Skip{{SkipDocument, docPath, -1, "@context", `unsupported OpenVEX context "https://openvex.dev/ns/old"`}}},
		{"invalid own timestamp", "bad", newProduct("pkg:oci/app"), false,
			[]Skip{{SkipStatement, docPath, 0, "timestamp", "statement needs an RFC 3339 timestamp"}}},
		{"unusable package URL", "", newProduct("bad"), false,
			[]Skip{{SkipProduct, docPath, 0, "products[0].@id", `"bad" is not a package URL`},
				{SkipStatement, docPath, 0, "products", "statement needs at least one usable product"}}},
		{"package with subcomponents", "", newProduct("pkg:pypi/app", "pkg:pypi/lib"), false,
			[]Skip{{SkipProduct, docPath, 0, "products[0].subcomponents", "a package product cannot have subcomponents"},
				{SkipStatement, docPath, 0, "products", "statement needs at least one usable product"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			st := newStatement(testCVE, tt.product)
			st.Status = statusAffected
			st.Timestamp = tt.timestamp
			data := documentData(t, "2026-12-30T00:00:00Z", st)
			if tt.badContext {
				data, _ = json.Marshal(map[string]any{
					"@context": openVEXNamespace + "/old", "timestamp": docTime, "statements": []any{st},
				})
			}
			doc, skips := readDocument(t, docPath, data)
			g.Expect(skips).To(Equal(tt.want))
			got, path := NewSource([]*Document{old, doc}).Match("app", newFinding(testCVE, "pkg:pypi/lib"))
			g.Expect(got).NotTo(BeNil())
			g.Expect(path).To(Equal("old.json"))
		})
	}
}

func TestSource_Distribution(t *testing.T) {
	g := NewWithT(t)
	files, err := filepath.Glob("testdata/distribution/*.json")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(files).To(HaveLen(9))
	budget := Budget{38, 135 + 199 + 21}
	docs := make([]*Document, 0, len(files))
	var statements, products int
	for _, file := range files {
		data, err := os.ReadFile(file)
		g.Expect(err).NotTo(HaveOccurred())
		doc, skips, err := ParseDocument("vex/"+filepath.Base(file), data, &budget)
		g.Expect(err).NotTo(HaveOccurred(), file)
		g.Expect(skips).To(BeNil(), file)
		g.Expect(doc).NotTo(BeNil(), file)
		statements += doc.Len()
		for i := range doc.statements {
			products += len(doc.statements[i].images) + len(doc.statements[i].packages)
		}
		docs = append(docs, doc)
	}
	g.Expect(statements).To(Equal(38))
	g.Expect(products).To(Equal(135))
	g.Expect(budget).To(Equal(Budget{}))
	slices.Reverse(docs)
	source := NewSource(docs)
	const (
		zlib   = "pkg:apk/alpine/zlib@1.3.1-r2?arch=aarch64"
		mirror = "registry.example/cache/flux/source-controller"
	)
	for _, tt := range []struct {
		name, image, id, purl, path string
	}{
		{"private registry", mirror, "CVE-2026-22184", zlib, "vex/v2.8.json"},
		{"kustomize controller", "ghcr.io/fluxcd/kustomize-controller", "CVE-2026-22184", zlib, "vex/v2.8.json"},
		{"unrelated Alpine image", "docker.io/library/alpine", "CVE-2026-22184", zlib, ""},
		{"different package version", mirror, "CVE-2026-22184", "pkg:apk/alpine/zlib@9.0", ""},
		{"Go package by advisory", mirror, "GHSA-f83f-xpx7-ffpw", "pkg:golang/github.com/sigstore/fulcio@1.7.1", "vex/v2.7.json"},
		{"Go package by CVE", mirror, "CVE-2025-66506", "pkg:golang/github.com/sigstore/fulcio@v1.7.1", "vex/v2.7.json"},
		{"backport at equal timestamps", mirror, "CVE-2026-47680", "", "vex/v2.7.json"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			got, path := source.Match(tt.image, newFinding(tt.id, tt.purl))
			g.Expect(path).To(Equal(tt.path))
			g.Expect(got != nil).To(Equal(tt.path != ""))
		})
	}
}

func TestSource_Nil(t *testing.T) {
	for _, source := range []*Source{nil, {}, NewSource(nil)} {
		g := NewWithT(t)
		got, path := source.Match(valkeyImage, newFinding(testCVE, sqliteGrype))
		g.Expect(got).To(BeNil())
		g.Expect(path).To(BeEmpty())
	}
}

func TestSource_Concurrent(t *testing.T) {
	g := NewWithT(t)
	st := newStatement(testCVE, newProduct("pkg:oci/valkey", "pkg:golang/stdlib"))
	st.Vulnerability.Aliases = []string{"GO-X"}
	source := NewSource([]*Document{parsedDocument(t, docPath, st)})
	want, path := source.Match(valkeyImage, newFinding(testCVE, stdlibGrype))
	g.Expect(path).To(Equal(docPath))
	g.Expect(want).NotTo(BeNil())
	var wg sync.WaitGroup
	results := make([]bool, 16)
	for i := range results {
		wg.Go(func() {
			for range 100 {
				got, path := source.Match(valkeyImage, newFinding("GO-X", stdlibTrivy, testCVE))
				miss, empty := source.Match("other", newFinding(testCVE, stdlibGrype))
				if got != want || path != docPath || miss != nil || empty != "" {
					return
				}
			}
			results[i] = true
		})
	}
	wg.Wait()
	g.Expect(results).To(HaveEach(BeTrue()))
}
