// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type riskJSON = map[string]any

func riskEntry() riskJSON {
	return riskJSON{
		"vulnerability": riskJSON{"name": "CVE-A"},
		"products":      []any{riskJSON{"@id": "pkg:oci/app"}},
		"reason":        "Waiting for a fix.",
		"expires":       "2027-02-01T00:00:00Z",
	}
}

func riskDocument(entries ...any) riskJSON {
	return riskJSON{"@context": acceptedRiskContext, "author": "team", "timestamp": docTime, "accepted_risks": entries}
}

func riskData(t *testing.T, doc riskJSON) []byte {
	t.Helper()
	data, err := json.Marshal(doc)
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	return data
}

func readRisks(t *testing.T, path string, data []byte) ([]AcceptedRisk, []Skip) {
	t.Helper()
	entries, skips, err := ParseAcceptedRisks(path, data, &Budget{10_000, 100_000})
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	return entries, skips
}

func riskSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	s, err := c.Compile("../../docs/schemas/accepted-risks-v1.json")
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	return s
}

func TestAcceptedRiskSchema(t *testing.T) {
	schema := riskSchema(t)
	check := func(t *testing.T, data []byte, schemaOK, readerOK bool, count int) {
		t.Helper()
		g := NewWithT(t)
		value, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(schema.Validate(value) == nil).To(Equal(schemaOK))
		entries, skips := readRisks(t, docPath, data)
		g.Expect(len(skips) == 0).To(Equal(readerOK))
		g.Expect(entries).To(HaveLen(count))
	}
	for _, tt := range []struct {
		file               string
		schemaOK, readerOK bool
		entries            int
	}{
		{"apps.json", true, true, 2},
		{"package.json", true, true, 1},
		{"typo.json", false, false, 0},
		{"bare-day.json", false, false, 0},
		{"expires-at-start.json", true, false, 0},
		{"expires-too-late.json", true, false, 0},
	} {
		t.Run(tt.file, func(t *testing.T) {
			g := NewWithT(t)
			file := filepath.Join("testdata", "accepted-risks", tt.file)
			data, err := os.ReadFile(file)
			g.Expect(err).NotTo(HaveOccurred())
			check(t, data, tt.schemaOK, tt.readerOK, tt.entries)
		})
	}
	for _, tt := range []struct {
		name               string
		product            any
		schemaOK, readerOK bool
	}{
		{"missing name", newProduct("pkg:x"), false, false},
		{"empty version", newProduct("pkg:pypi/lib@"), false, false},
		{"empty qualifier", newProduct("pkg:pypi/lib?"), false, false},
		{"empty qualifier value", newProduct("pkg:pypi/lib?arch=arm64&os="), false, false},
		{"empty subpath", newProduct("pkg:pypi/lib#"), false, false},
		{"uppercase OCI with namespace", newProduct("pkg:OCI/ns/app"), false, false},
		{"uppercase OCI with subcomponents", newProduct("pkg:OCI/app", "pkg:pypi/lib"), false, false},
		{"empty OCI namespace", newProduct("pkg:oci//app"), false, false},
		{"uppercase repository qualifier", newProduct("pkg:oci/app?Repository_URL=example.org/app"), false, false},
		{"uppercase scheme", newProduct("PKG:pypi/lib"), false, false},
		{"slash before type", newProduct("pkg:/oci/app"), false, false},
		{"package constraints", newProduct(sqliteGrype + "#bin/perl"), true, true},
		{"scoped package", newProduct("pkg:npm/@scope/lib"), true, true},
		{"encoded slash in version", newProduct("pkg:pypi/lib@1%2Frc"), true, true},
		{"registry with port", newProduct("pkg:oci/app?repository_url=example.org:5000/app"), true, true},
		{"encoded repository path", newProduct("pkg:oci/app?repository_url=example.org%2Fapp"), true, true},
		{"encoded slash in package name", newProduct("pkg:pypi/a%2Fb"), false, false},
		{"encoded slash in image name", newProduct("pkg:oci/a%2Fb"), false, false},
		{"encoded slash in subcomponent", newProduct("pkg:oci/app", "pkg:pypi/a%2Fb"), false, false},
		{"encoded slash in subpath", newProduct("pkg:pypi/lib#src/a%2fb"), false, false},
		{"encoded slash in scoped package name", newProduct("pkg:npm/@scope/a%2Fb"), true, false},
		{"tag in repository qualifier", newProduct("pkg:oci/app?repository_url=example.org/app:tag"), true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			entry := riskEntry()
			entry["products"] = []any{tt.product}
			count := 0
			if tt.readerOK {
				count = 1
			}
			check(t, riskData(t, riskDocument(entry)), tt.schemaOK, tt.readerOK, count)
		})
	}
}

func TestAcceptedRiskDocumentRecognition(t *testing.T) {
	openVEX := documentData(t, docTime, newStatement("CVE-A", newProduct("pkg:oci/app")))
	longName := strings.Repeat("界", 64)
	for _, tt := range []struct{ data, field, reason string }{
		{`{`, "document", "invalid JSON document"},
		{`{} {}`, "document", "invalid JSON document"},
		{`[]`, "document", "expected a JSON object"},
		{`null`, "document", "expected a JSON object"},
		{`{"author":"me"}`, "@context", "expected an accepted risks document"},
		{`{"foo":1}`, "@context", "expected an accepted risks document"},
		{`{"@context":null}`, "@context", "expected an accepted risks document"},
		{`{"@context":["wrong"]}`, "@context", "expected an accepted risks document"},
		{string(openVEX), "@context", "expected an accepted risks document"},
		{`{"future_field":true,"@context":"` + acceptedRiskNamespace + `v2"}`, "@context", `unsupported accepted risks version "v2"`},
		{`{"@context":"` + acceptedRiskContext + `","a\nb":1}`, `"a\nb"`, "unknown field"},
		{`{"@context":"` + acceptedRiskContext + `","` + longName + `x":1}`, `"` + longName + `"`, "unknown field"},
		{`{"@context":"` + acceptedRiskContext + `","":1}`, `""`, "empty field name"},
	} {
		t.Run(tt.data, func(t *testing.T) {
			g := NewWithT(t)
			entries, skips, err := ParseAcceptedRisks(docPath, []byte(tt.data), nil)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(entries).To(BeNil())
			g.Expect(skips).To(HaveLen(1))
			g.Expect(skips[0].Kind).To(Equal(SkipDocument))
			g.Expect(skips[0].Field).To(Equal(tt.field))
			g.Expect(skips[0].Reason).To(Equal(tt.field + ": " + tt.reason))
		})
	}
}

func TestAcceptedRiskDuplicateFields(t *testing.T) {
	entry := riskEntry()
	entry["products"] = []any{newProduct("pkg:oci/app", "pkg:pypi/lib")}
	data := string(riskData(t, riskDocument(entry)))
	for _, tt := range []struct{ level, member string }{
		{"document", `"author":"team"`},
		{"entry", `"reason":"Waiting for a fix."`},
		{"vulnerability", `"name":"CVE-A"`},
		{"product", `"@id":"pkg:oci/app"`},
		{"subcomponent", `"@id":"pkg:pypi/lib"`},
	} {
		t.Run(tt.level, func(t *testing.T) {
			g := NewWithT(t)
			duplicate := strings.Replace(data, tt.member, tt.member+","+tt.member, 1)
			entries, skips := readRisks(t, docPath, []byte(duplicate))
			g.Expect(entries).To(BeNil())
			g.Expect(skips).To(HaveLen(1))
			g.Expect(skips[0].Kind).To(Equal(SkipDocument))
			g.Expect(skips[0].Reason).To(Equal("document: duplicate field in JSON document"))
		})
	}
}

func TestAcceptedRiskFields(t *testing.T) {
	type missing struct{}
	schema := riskSchema(t)
	maxID := strings.Repeat("界", 128)
	maxAuthor := strings.Repeat("界", 256)
	maxReason := strings.Repeat("界", 1024)
	maxPURL := "pkg:generic/" + strings.Repeat("界", 512-len("pkg:generic/"))
	subs := []any{riskJSON{"@id": "pkg:pypi/lib"}}
	products := []any{riskJSON{"@id": "pkg:oci/app"}}
	const (
		entry = "accepted_risks[0]"
		vuln  = entry + ".vulnerability"
		prod  = entry + ".products[0]"
		sub   = prod + ".subcomponents[0]"
	)
	for _, tt := range []struct {
		scope, key string
		value      any
		wantSkip   string
	}{
		{"", "statements", []any{}, `"statements": unknown field`},
		{"", "author", missing{}, "author"},
		{"", "author", "", "author"},
		{"", "author", "\u00a0", "author"},
		{"", "author", maxAuthor, ""},
		{"", "author", maxAuthor + "x", "author"},
		{"", "timestamp", missing{}, "timestamp"},
		{"", "timestamp", "2026-12-29", "timestamp"},
		{"", "timestamp", "2026-12-29T12:00:00", "timestamp"},
		{"", "timestamp", "2026-12-29T12:00:00+24:00", "timestamp"},
		{"", "timestamp", "2026-12-29T12:00:00+01:60", "timestamp"},
		{"", "timestamp", "2026-12-29T12:00:00,1Z", "timestamp"},
		{"", "timestamp", "2026-12-29t12:00:00z", "timestamp"},
		{"", "timestamp", "2026-02-29T12:00:00Z", "timestamp"},
		{"", "timestamp", "2026-12-31T23:59:60Z", "timestamp"},
		{"", "timestamp", "2026-12-29T12:00:00.123456789Z", ""},
		{"", "timestamp", "2026-12-29T12:00:00.1234567890Z", "timestamp"},
		{"", "timestamp", "2026-12-29T12:00:00." + strings.Repeat("0", 45) + "Z", "timestamp"},
		{"", "last_updated", "2026-12-29", "last_updated"},
		{"", "accepted_risks", missing{}, "accepted_risks"},
		{"", "accepted_risks", nil, "accepted_risks"},
		{"", "accepted_risks", []any{}, ""},
		{"", "@id", "", "@id"},
		{"", "version", nil, "version"},
		{"", "version", 0, "version"},
		{"", "version", -1, "version"},
		{"", "version", "1", "version"},
		{"", "version", 1.2, "version"},
		{"", "version", json.RawMessage("1.00e2"), ""},
		{"", "version", json.RawMessage("10e-1"), ""},
		{"", "version", json.RawMessage("0.01e1"), "version"},
		{"", "version", json.RawMessage("1.00000000000000001"), "version"},
		{"", "$schema", nil, "$schema"},
		{"", "tooling", 2, "tooling"},
		{"", "role", true, "role"},
		{entry, "status", "affected", entry + `."status": unknown field`},
		{entry, "Expires", "2027-02-01T00:00:00Z", entry + `."Expires": unknown field`},
		{entry, "vulnerability", missing{}, vuln},
		{entry, "vulnerability", nil, vuln},
		{entry, "products", missing{}, entry + ".products"},
		{entry, "products", []any{}, entry + ".products"},
		{entry, "products", []any{nil}, prod},
		{entry, "products", slices.Repeat(products, 64), ""},
		{entry, "products", slices.Repeat(products, 65), entry + ".products"},
		{entry, "author", maxAuthor, ""},
		{entry, "author", maxAuthor + "x", entry + ".author"},
		{entry, "author", "\t", entry + ".author"},
		{entry, "author", nil, entry + ".author"},
		{entry, "timestamp", nil, entry + ".timestamp"},
		{entry, "timestamp", "2026-12-29", entry + ".timestamp"},
		{entry, "reason", missing{}, entry + ".reason"},
		{entry, "reason", " \t\n", entry + ".reason"},
		{entry, "reason", "\u00a0", entry + ".reason"},
		{entry, "reason", "", entry + ".reason"},
		{entry, "reason", maxReason, ""},
		{entry, "reason", maxReason + "x", entry + ".reason"},
		{entry, "expires", missing{}, entry + ".expires"},
		{entry, "expires", "2027-02-01", entry + ".expires"},
		{entry, "expires", "2027-02-01T00:00:00.0000000001Z", entry + ".expires"},
		{vuln, "@id", "C", vuln + `."@id": unknown field`},
		{vuln, "name", "", vuln + ".name"},
		{vuln, "name", missing{}, vuln + ".name"},
		{vuln, "name", maxID, ""},
		{vuln, "name", maxID + "x", vuln + ".name"},
		{vuln, "aliases", nil, vuln + ".aliases"},
		{vuln, "aliases", slices.Repeat([]string{maxID}, 16), ""},
		{vuln, "aliases", slices.Repeat([]string{"x"}, 17), vuln + ".aliases"},
		{vuln, "aliases", []string{""}, vuln + ".aliases[0]"},
		{vuln, "aliases", []string{maxID + "x"}, vuln + ".aliases[0]"},
		{vuln, "aliases", []any{1}, vuln + ".aliases[0]"},
		{prod, "@id", missing{}, prod + ".@id"},
		{prod, "@id", "not-pkg", prod + ".@id"},
		{prod, "@id", "pkg:oci/ns/app", prod + ".@id"},
		{prod, "@id", "pkg:oci/app@latest", prod + ".@id"},
		{prod, "@id", "pkg:oci/app?tag=v1", prod + ".@id"},
		{prod, "@id", "pkg:oci/app#bin", prod + ".@id"},
		{prod, "@id", "pkg:oci/app@sha256%3A1234", ""},
		{prod, "@id", maxPURL + "x", prod + ".@id"},
		{prod, "subcomponent", subs, prod + `."subcomponent": unknown field`},
		{prod, "Subcomponents", subs, prod + `."Subcomponents": unknown field`},
		{prod, "subcomponents", nil, prod + ".subcomponents"},
		{prod, "subcomponents", []any{}, prod + ".subcomponents"},
		{prod, "subcomponents", slices.Repeat(subs, 64), ""},
		{prod, "subcomponents", slices.Repeat(subs, 65), prod + ".subcomponents"},
		{sub, "@id", maxPURL, ""},
		{sub, "@id", maxPURL + "x", sub + ".@id"},
		{sub, "@id", nil, sub + ".@id"},
		{sub, "unknown", true, sub + `."unknown": unknown field`},
	} {
		t.Run(tt.scope+"/"+tt.key, func(t *testing.T) {
			g := NewWithT(t)
			first := riskEntry()
			doc := riskDocument(first, riskEntry())
			product := first["products"].([]any)[0].(riskJSON)
			child := riskJSON{"@id": "pkg:pypi/first"}
			product["subcomponents"] = []any{child, subs[0]}
			obj := map[string]riskJSON{"": doc, entry: first, vuln: first["vulnerability"].(riskJSON), prod: product, sub: child}[tt.scope]
			if _, absent := tt.value.(missing); absent {
				delete(obj, tt.key)
			} else {
				obj[tt.key] = tt.value
			}
			data := riskData(t, doc)
			value, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(schema.Validate(value) == nil).To(Equal(tt.wantSkip == ""))
			entries, skips := readRisks(t, docPath, data)
			if tt.wantSkip == "" {
				g.Expect(entries).NotTo(BeNil())
				g.Expect(skips).To(BeEmpty())
				return
			}
			g.Expect(skips).NotTo(BeEmpty())
			field, reason, _ := strings.Cut(tt.wantSkip, ": ")
			g.Expect(skips[0].Field).To(Equal(field))
			g.Expect(skips[0].Reason).To(HavePrefix(field + ": " + reason))
			switch tt.scope {
			case "":
				g.Expect(entries).To(BeNil())
				g.Expect(skips[0].Kind).To(Equal(SkipDocument))
			case sub:
				g.Expect(entries).To(HaveLen(2))
				g.Expect(skips[0].Kind).To(Equal(SkipProduct))
				m := NewAcceptedRiskMatcher(entries[:1])
				now := riskTime(t, docTime)
				g.Expect(m.Match("app", newFinding("CVE-A", "pkg:pypi/lib"), now)).NotTo(BeNil())
				g.Expect(m.Match("app", newFinding("CVE-A", "pkg:pypi/first"), now)).To(BeNil())
				g.Expect(m.Match("app", newFinding("CVE-A", ""), now)).To(BeNil())
			default:
				g.Expect(entries).To(HaveLen(1))
				g.Expect(skips[len(skips)-1].Kind).To(Equal(SkipEntry))
			}
		})
	}
}

func TestAcceptedRiskProductSkipsDoNotWiden(t *testing.T) {
	for _, tt := range []struct {
		product riskJSON
		field   string
	}{
		{riskJSON{"@id": "pkg:oci/app", "subcomponent": []any{}}, `."subcomponent"`},
		{riskJSON{"@id": "pkg:oci/app", "subcomponents": []any{}}, ".subcomponents"},
		{riskJSON{"@id": "pkg:oci/app", "subcomponents": []any{nil, riskJSON{"@id": "pkg:bad"}}}, ".subcomponents"},
		{riskJSON{"@id": "pkg:pypi/lib", "subcomponents": []any{riskJSON{"@id": "pkg:pypi/sub"}}}, ".subcomponents"},
		{riskJSON{"@id": "pkg:oci/app?repository_url=example.org/app:tag"}, ".@id"},
		{riskJSON{"@id": "pkg:pypi/lib@"}, ".@id"},
	} {
		t.Run(tt.field, func(t *testing.T) {
			g := NewWithT(t)
			entry := riskEntry()
			entry["products"] = []any{tt.product, riskJSON{"@id": "pkg:oci/kept"}}
			entries, skips := readRisks(t, docPath, riskData(t, riskDocument(entry)))
			g.Expect(entries).To(HaveLen(1))
			g.Expect(skips).To(HaveLen(1))
			g.Expect(skips[0].Field).To(Equal("accepted_risks[0].products[0]" + tt.field))
			m := NewAcceptedRiskMatcher(entries)
			f := newFinding("CVE-A", "pkg:pypi/lib")
			now := entries[0].start
			g.Expect(m.Match("kept", f, now)).NotTo(BeNil())
			g.Expect(m.Match("app", f, now)).To(BeNil())
			g.Expect(m.Match("other", f, now)).To(BeNil())
		})
	}
}

func TestAcceptedRiskBudget(t *testing.T) {
	bad := riskEntry()
	bad["unknown"] = true
	bad["vulnerability"].(riskJSON)["aliases"] = []any{false, "A"}
	bad["products"] = []any{riskJSON{"subcomponents": []any{false, nil}}, nil}
	data := riskData(t, riskDocument(bad, riskEntry()))
	for _, b := range []*Budget{nil, {1, 7}, {2, 5}, {2, 6}, {2, 7}} {
		g := NewWithT(t)
		exact := b != nil && *b == (Budget{2, 7})
		entries, skips, err := ParseAcceptedRisks(docPath, data, b)
		if exact {
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(entries).To(HaveLen(1))
			g.Expect(skips).To(HaveLen(1))
			g.Expect(*b).To(Equal(Budget{}))
		} else {
			g.Expect(err).To(MatchError(ErrOverLimit))
			g.Expect(entries).To(BeNil())
			g.Expect(skips).To(BeNil())
		}
	}
	g := NewWithT(t)
	empty := riskData(t, riskDocument([]any{}...))
	entries, skips, err := ParseAcceptedRisks(docPath, empty, nil)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(entries).NotTo(BeNil())
	g.Expect(skips).To(BeNil())
}

func TestAcceptedRiskDocumentLimits(t *testing.T) {
	g := NewWithT(t)
	path := strings.Repeat("界", 256)
	empty := riskData(t, riskDocument([]any{}...))
	_, skips := readRisks(t, path, empty)
	g.Expect(skips).To(BeEmpty())
	_, skips = readRisks(t, path+"x", empty)
	g.Expect(skips).To(HaveLen(1))
	g.Expect(skips[0].Path).To(Equal(path))
	g.Expect(skips[0].Field).To(Equal("path"))

	data := riskData(t, riskDocument(make([]any, 10_001)...))
	entries, skips, err := ParseAcceptedRisks(docPath, data, &Budget{Statements: 10_001})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(entries).To(BeNil())
	g.Expect(skips).To(HaveLen(1))
	g.Expect(skips[0].Kind).To(Equal(SkipDocument))
	g.Expect(skips[0].Field).To(Equal("accepted_risks"))
}

func TestAcceptedRiskExpiryAgainstEntryTimestamp(t *testing.T) {
	const start = "2027-03-01T01:00:00+01:00"
	for _, tt := range []struct{ expires, reason string }{
		{"2027-02-28T23:59:59.999999999Z", "must be after the timestamp"},
		{"2027-03-01T00:00:00Z", "must be after the timestamp"},
		{"2027-03-01T00:00:00.000000001Z", ""},
		{"2028-03-01T00:00:00Z", ""},
		{"2028-03-01T00:00:00.000000001Z", "more than 366 days after the timestamp"},
	} {
		t.Run(tt.expires, func(t *testing.T) {
			g := NewWithT(t)
			entry := riskEntry()
			entry["timestamp"], entry["expires"] = start, tt.expires
			entries, skips := readRisks(t, docPath, riskData(t, riskDocument(entry)))
			if tt.reason == "" {
				g.Expect(entries).To(HaveLen(1))
				g.Expect(skips).To(BeEmpty())
			} else {
				g.Expect(entries).To(BeEmpty())
				g.Expect(skips).To(HaveLen(1))
				g.Expect(skips[0].Reason).To(Equal("accepted_risks[0].expires: " + tt.reason))
			}
		})
	}
}
