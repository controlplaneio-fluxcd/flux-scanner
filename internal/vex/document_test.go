// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	. "github.com/onsi/gomega"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

const (
	docPath = "vex/example.json"
	docTime = "2026-12-29T10:00:00Z"
)

func documentData(t *testing.T, timestamp string, statements ...any) []byte {
	t.Helper()
	doc := map[string]any{"@context": openVEXContext, "statements": statements}
	if timestamp != "" {
		doc["timestamp"] = timestamp
	}
	data, err := json.Marshal(doc)
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	return data
}

func readDocument(t *testing.T, path string, data []byte) (*Document, []Skip) {
	t.Helper()
	doc, skips, err := ParseDocument(path, data, &Budget{Statements: 10_000, Entries: 100_000})
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	return doc, skips
}

func TestParseDocument_Header(t *testing.T) {
	const header = `"@context":"https://openvex.dev/ns/v0.2.0"`
	longPath := strings.Repeat("界", 256)
	contextPrefix := openVEXNamespace + strings.Repeat("界", 64-len(openVEXNamespace))
	tests := []struct {
		name, data, path string
		usable           bool
		field, reason    string
	}{
		{name: "not JSON", data: "// comment"},
		{name: "truncated JSON", data: `{` + header + `,"statements":[{},`},
		{name: "trailing value", data: `{` + header + `} null`},
		{name: "invalid JSON after statements before budget check", data: `{` + header + `,"statements":[{}],"bad":]}`},
		{name: "not an object", data: `[]`},
		{name: "no context", data: `{"name":"package"}`},
		{name: "another context", data: `{"@context":"https://example.com/ns"}`},
		{name: "list context", data: `{"@context":["https://openvex.dev/ns/v0.2.0"]}`},
		{name: "not a document before path check", data: `null`, path: longPath + "x"},
		{name: "path before context", path: longPath + "x", data: `{"@context":"https://openvex.dev/ns"}`,
			field: "path", reason: "document path exceeds 256 characters"},
		{name: "unversioned", data: `{"timestamp":false,"@context":"https://openvex.dev/ns"}`,
			field: "@context", reason: `unsupported OpenVEX context "https://openvex.dev/ns"`},
		{name: "later version", data: `{"@context":"https://openvex.dev/ns/v0.3.0"}`,
			field: "@context", reason: `unsupported OpenVEX context "https://openvex.dev/ns/v0.3.0"`},
		{name: "long context", data: `{"@context":"` + contextPrefix + `!"}`,
			field: "@context", reason: `unsupported OpenVEX context "` + contextPrefix + `"`},
		{name: "lone surrogate in context", data: `{"@context":"` + openVEXNamespace + `/\ud800"}`,
			field: "@context", reason: `unsupported OpenVEX context "https://openvex.dev/ns/�"`},
		{name: "later context replaces the previous one", data: `{` + header + `,"@context":false}`},
		{name: "number timestamp before list check", data: `{"statements":{},"timestamp":1,` + header + `}`,
			field: "timestamp", reason: "document timestamp must be a string"},
		{name: "null timestamp", data: `{` + header + `,"timestamp":null}`,
			field: "timestamp", reason: "document timestamp must be a string"},
		{name: "string statements", data: `{` + header + `,"statements":""}`,
			field: "statements", reason: "statements must be a list or null"},
		{name: "absent statements", data: `{` + header + `}`, usable: true},
		{name: "null statements", data: `{` + header + `,"statements":null}`, usable: true},
		{name: "empty list at path limit", data: `{` + header + `,"statements":[]}`, path: longPath, usable: true},
		{name: "bad document time with no statements", data: `{` + header + `,"timestamp":"yesterday"}`, usable: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			path := tt.path
			if path == "" {
				path = docPath
			}
			doc, skips, err := ParseDocument(path, []byte(tt.data), &Budget{})
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(doc != nil).To(Equal(tt.usable))
			if doc != nil {
				g.Expect(doc.Path).To(Equal(path))
				g.Expect(doc.Len()).To(BeZero())
			}
			if tt.reason == "" {
				g.Expect(skips).To(BeNil())
			} else {
				g.Expect(skips).To(Equal([]Skip{{SkipDocument, fmt.Sprintf("%.256s", path), -1, tt.field, tt.reason}}))
			}
		})
	}
}

func TestParseDocument_RepeatedHeaderFields(t *testing.T) {
	g := NewWithT(t)
	data := []byte(`{"@context":"` + openVEXContext + `","timestamp":false,"statements":[null,null],
		"timestamp":"` + docTime + `","statements":[{"status":"fixed","vulnerability":{"name":"C"},
		"products":[{"@id":"pkg:oci/app"}]}]}`)
	budget := Budget{Statements: 1, Entries: 1}
	doc, skips, err := ParseDocument(docPath, data, &budget)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(skips).To(BeNil())
	g.Expect(doc.Len()).To(Equal(1))
	g.Expect(doc.statements[0].statement.Timestamp).To(Equal(docTime))
}

func TestParseDocument_StatementRules(t *testing.T) {
	statusPrefix := "\n" + strings.Repeat("界", 63)
	for _, status := range []string{"fixed", "affected"} {
		tests := []struct {
			name, field, reason string
			raw                 any
			changes             map[string]any
			withoutDocTime      bool
			productSkip         *Skip
		}{
			{name: "not an object", raw: 3, reason: "expected a JSON object"},
			{name: "null statement", raw: json.RawMessage("null"),
				field: "vulnerability.name", reason: "vulnerability name is required"},
			{name: "null vulnerability", changes: map[string]any{"vulnerability": nil},
				field: "vulnerability.name", reason: "vulnerability name is required"},
			{name: "null name", changes: map[string]any{"vulnerability": map[string]any{"name": nil}},
				field: "vulnerability.name", reason: "vulnerability name is required"},
			{name: "null status", changes: map[string]any{"status": nil},
				field: "status", reason: `unknown OpenVEX status ""`},
			{name: "null products", changes: map[string]any{"products": nil},
				field: "products", reason: "statement needs at least one usable product"},
			{name: "timestamp type", changes: map[string]any{"timestamp": 42, "status": "bad"},
				field: "timestamp", reason: "expected a JSON string"},
			{name: "product type", changes: map[string]any{"products": []any{false}},
				field: "products[0]", reason: "expected a JSON object"},
			{name: "id type", changes: map[string]any{"products": json.RawMessage(`[{"@id":"pkg:oci/app"},{"@id":42}]`)},
				field: "products[1].@id", reason: "expected a JSON string"},
			{name: "text type", changes: map[string]any{"impact_statement": false},
				field: "impact_statement", reason: "expected a JSON string"},
			{name: "subcomponent type", changes: map[string]any{"products": json.RawMessage(`[{"@id":"bad","subcomponents":[false]}]`)},
				field: "products[0].subcomponents[0]", reason: "expected a JSON object"},
			{name: "alias type", changes: map[string]any{"vulnerability": json.RawMessage(`{"name":"x","aliases":["y",1]}`)},
				field: "vulnerability.aliases[1]", reason: "expected a JSON string"},
			{name: "products type", changes: map[string]any{"products": "bad"},
				field: "products", reason: "expected a JSON list"},
			{name: "name before status", changes: map[string]any{"vulnerability": map[string]string{}, "status": "bad"},
				field: "vulnerability.name", reason: "vulnerability name is required"},
			{name: "status before product", changes: map[string]any{"status": "bad\nstatus", "products": []any{}},
				field: "status", reason: `unknown OpenVEX status "bad\nstatus"`},
			{name: "long status", changes: map[string]any{"status": statusPrefix + "!"},
				field: "status", reason: "unknown OpenVEX status " + fmt.Sprintf("%q", statusPrefix)},
			{name: "no product", changes: map[string]any{"products": []any{}},
				field: "products", reason: "statement needs at least one usable product"},
			{name: "no usable product before timestamp", changes: map[string]any{"products": []any{newProduct("bad", "bad")}, "timestamp": "bad"},
				field: "products", reason: "statement needs at least one usable product",
				productSkip: &Skip{SkipProduct, docPath, 0, "products[0].@id", `"bad" is not a package URL`}},
			{name: "bad own time never inherits", changes: map[string]any{"timestamp": "yesterday"},
				field: "timestamp", reason: "statement needs an RFC 3339 timestamp"},
			{name: "empty own time never inherits", changes: map[string]any{"timestamp": ""},
				field: "timestamp", reason: "statement needs an RFC 3339 timestamp"},
			{name: "lowercase time", changes: map[string]any{"timestamp": "2026-12-29t10:00:00z"},
				field: "timestamp", reason: "statement needs an RFC 3339 timestamp"},
			{name: "missing time", withoutDocTime: true,
				field: "timestamp", reason: "statement needs an RFC 3339 timestamp"},
		}
		for _, tt := range tests {
			t.Run(status+"/"+tt.name, func(t *testing.T) {
				g := NewWithT(t)
				st := map[string]any{
					"vulnerability": map[string]string{"name": testCVE},
					"status":        status,
					"products":      []any{newProduct("pkg:oci/app")},
				}
				for k, v := range tt.changes {
					st[k] = v
				}
				raw := tt.raw
				if raw == nil {
					raw = st
				}
				ts := docTime
				if tt.withoutDocTime {
					ts = ""
				}
				good := newStatement("good", newProduct("pkg:oci/app"))
				good.Timestamp = docTime
				doc, skips := readDocument(t, docPath, documentData(t, ts, raw, good))
				want := []Skip{{SkipStatement, docPath, 0, tt.field, tt.reason}}
				if tt.productSkip != nil {
					want = slices.Insert(want, 0, *tt.productSkip)
				}
				g.Expect(skips).To(Equal(want))
				g.Expect(doc.Len()).To(Equal(1))
				got, path := NewSource([]*Document{doc}).Match("app", newFinding("good", ""))
				g.Expect(path).To(Equal(docPath))
				g.Expect(*got).To(Equal(good))
			})
		}
	}
}

func TestParseDocument_Products(t *testing.T) {
	limitID := "pkg:generic/" + strings.Repeat("界", 512-len("pkg:generic/"))
	longID := "a\n" + strings.Repeat("界", 511)
	keyPrefix := strings.Repeat("x", 64)
	tests := []struct {
		name, id, field, reason string
		subs, keptSubs          []string
	}{
		{name: "no id", field: ".@id", reason: `"" is not a package URL`},
		{name: "IRI", id: "https://example.com/id", field: ".@id", reason: `"https://example.com/id" is not a package URL`},
		{name: "invalid first, subcomponents not checked", id: "Unknown Product", subs: []string{"bad"},
			field: ".@id", reason: `"Unknown Product" is not a package URL`},
		{name: "empty version", id: "pkg:pypi/app@", field: ".@id", reason: `"pkg:pypi/app@" has an empty version`},
		{name: "empty qualifier", id: "pkg:oci/app?repository_url=", field: ".@id", reason: `"pkg:oci/app?repository_url=" has a qualifier without a value`},
		{name: "escaped slash", id: "pkg:golang/golang.org%2Fx%2Fcrypto", field: ".@id", reason: `"pkg:golang/golang.org%2Fx%2Fcrypto" has a percent-encoded slash in its name or subpath`},
		{name: "empty subpath", id: "pkg:pypi/app#", field: ".@id", reason: `"pkg:pypi/app#" has an empty subpath`},
		{name: "invalid repository", id: "pkg:oci/app?repository_url=ghcr.io/org/app:tag", field: ".@id",
			reason: `"pkg:oci/app?repository_url=ghcr.io/org/app:tag" has a repository_url that is not a registry and repository`},
		{name: "long id", id: longID, field: ".@id", reason: `package URL "a\n` + strings.Repeat("界", 62) + `" exceeds 512 characters`},
		{name: "package with subcomponent", id: "pkg:golang/stdlib", subs: []string{"bad"},
			field: ".subcomponents", reason: "a package product cannot have subcomponents"},
		{name: "tag qualifier", id: "pkg:oci/app?tag=1", field: ".@id", reason: `unsupported image qualifier "tag"`},
		{name: "arch qualifier", id: "pkg:oci/app?arch=amd64", field: ".@id", reason: `unsupported image qualifier "arch"`},
		{name: "long qualifier", id: "pkg:oci/app?" + keyPrefix + "y=1", field: ".@id", reason: `unsupported image qualifier "` + keyPrefix + `"`},
		{name: "namespace", id: "pkg:oci/ns/app", field: ".@id", reason: "image product cannot have a namespace"},
		{name: "subpath", id: "pkg:oci/app#bin", field: ".@id", reason: "image product cannot have a subpath"},
		{name: "tag version", id: "pkg:oci/app@2.14.1", field: ".@id", reason: "image version must be a digest"},
		{name: "empty digest", id: "pkg:oci/app@sha256:", field: ".@id", reason: "image version must be a digest"},
		{name: "empty vsha digest", id: "pkg:oci/app@vsha256:", field: ".@id", reason: "image version must be a digest"},
		{name: "uppercase digits", id: "pkg:oci/app@sha256:ABCDEF", field: ".@id", reason: "image version must be a digest"},
		{name: "lost all subcomponents", id: "pkg:oci/app", subs: []string{"bad", "also bad"},
			field: ".subcomponents", reason: "image product has no usable subcomponents"},
		{name: "lost one subcomponent", id: "pkg:oci/app", subs: []string{limitID, "bad"}, keptSubs: []string{limitID},
			field: ".subcomponents[1].@id", reason: `"bad" is not a package URL`},
		{name: "escaped subcomponent slash", id: "pkg:oci/app", subs: []string{"pkg:pypi/lib#x%2Fy", limitID}, keptSubs: []string{limitID},
			field: ".subcomponents[0].@id", reason: `"pkg:pypi/lib#x%2Fy" has a percent-encoded slash in its name or subpath`},
		{name: "long subcomponent", id: "pkg:oci/app", subs: []string{longID, "pkg:golang/stdlib"}, keptSubs: []string{"pkg:golang/stdlib"},
			field: ".subcomponents[0].@id", reason: `package URL "a\n` + strings.Repeat("界", 62) + `" exceeds 512 characters`},
		{name: "exact id limit", id: limitID},
		{name: "sha256", id: "pkg:oci/app@sha256:9c1f"},
		{name: "sha512", id: "pkg:oci/app@sha512:01"},
		{name: "digest algorithm grammar", id: "pkg:oci/app@sha3-512:a"},
		{name: "digest algorithm beginning with v", id: "pkg:oci/app@vsha256:a"},
		{name: "OCI subcomponent is a package", id: "pkg:oci/app", subs: []string{"pkg:oci/ns/child@1.0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			good := newProduct("pkg:pypi/kept")
			st := newStatement(testCVE, newProduct(tt.id, tt.subs...), good)
			doc, skips := readDocument(t, docPath, documentData(t, docTime, st))
			want := []fluxcdv1.VEXProduct{good}
			if tt.reason == "" {
				g.Expect(skips).To(BeNil())
				want = st.Products
			} else {
				g.Expect(skips).To(Equal([]Skip{{SkipProduct, docPath, 0, "products[0]" + tt.field, tt.reason}}))
				if tt.keptSubs != nil {
					want = slices.Insert(want, 0, newProduct(tt.id, tt.keptSubs...))
				}
			}
			g.Expect(doc.Len()).To(Equal(1))
			source := NewSource([]*Document{doc})
			got, path := source.Match("other", newFinding(testCVE, good.ID))
			g.Expect(path).To(Equal(docPath))
			g.Expect(got.Products).To(Equal(want))
			if tt.id == "pkg:oci/app" && len(tt.subs) > 0 {
				got, path = source.Match("app", newFinding(testCVE, "pkg:pypi/unrelated"))
				g.Expect(got).To(BeNil())
				g.Expect(path).To(BeEmpty())
			}
		})
	}
}

func TestParseDocument_Text(t *testing.T) {
	limit := strings.Repeat("界", 1024)
	prefix := strings.Repeat("界", 64)
	for _, tt := range []struct {
		status, justification, impact, field, reason string
	}{
		{"not_affected", "", "", "", "not_affected needs a justification or an impact statement"},
		{"fixed", "component_not_present", "", "justification", "justification is only allowed with not_affected"},
		{"not_affected", "other", "explanation", "justification", `unknown justification "other"`},
		{"not_affected", prefix + "!", "", "justification", `unknown justification "` + prefix + `"`},
		{"fixed", "", limit + "界", "impact_statement", "impact statement exceeds 1024 characters"},
		{"not_affected", "", limit, "", ""},
		{"not_affected", "component_not_present", "", "", ""},
		{"not_affected", "vulnerable_code_not_present", "", "", ""},
		{"not_affected", "vulnerable_code_not_in_execute_path", "", "", ""},
		{"not_affected", "vulnerable_code_cannot_be_controlled_by_adversary", "", "", ""},
		{"not_affected", "inline_mitigations_already_exist", "", "", ""},
		{"affected", "", "", "", ""},
		{"affected", "other", limit + "界", "", ""},
		{"under_investigation", "other", limit + "界", "", ""},
	} {
		t.Run(tt.status+"/"+tt.justification+"/"+tt.field, func(t *testing.T) {
			g := NewWithT(t)
			good := newStatement("other", newProduct("pkg:oci/other"))
			st := newStatement(testCVE, newProduct("pkg:oci/app"))
			st.Status = fluxcdv1.VEXStatus(tt.status)
			st.Justification = fluxcdv1.VEXJustification(tt.justification)
			st.ImpactStatement = tt.impact
			doc, skips := readDocument(t, docPath, documentData(t, docTime, good, st))
			if tt.reason != "" {
				g.Expect(skips).To(Equal([]Skip{{SkipStatement, docPath, 1, tt.field, tt.reason}}))
				g.Expect(doc.Len()).To(Equal(1))
			} else {
				g.Expect(skips).To(BeNil())
				g.Expect(doc.Len()).To(Equal(2))
				st.Timestamp = docTime
				g.Expect(doc.statements[1].statement).To(Equal(st))
			}
			got, path := NewSource([]*Document{doc}).Match("other", newFinding("other", ""))
			g.Expect(path).To(Equal(docPath))
			g.Expect(got.Timestamp).To(Equal(docTime))
		})
	}
}

func TestParseDocument_OptionalFields(t *testing.T) {
	g := NewWithT(t)
	const raw = `{
		"vulnerability":{"name":"CVE-example","@id":42},
		"products":[{"@id":"pkg:pypi/app","subcomponents":[],"identifiers":{"purl":"other"},"hashes":false}],
		"status":"fixed","timestamp":"2026-12-29T10:00:00+02:00","unknown":[1,2,3]
	}`
	doc, skips := readDocument(t, docPath, documentData(t, "invalid", json.RawMessage(raw)))
	g.Expect(skips).To(BeNil())
	got, path := NewSource([]*Document{doc}).Match("", newFinding("CVE-example", "pkg:pypi/app"))
	g.Expect(path).To(Equal(docPath))
	g.Expect(got.Timestamp).To(Equal("2026-12-29T10:00:00+02:00"))
}

func TestParseDocument_MissingProductID(t *testing.T) {
	g := NewWithT(t)
	const raw = `{
		"vulnerability":{"name":"CVE-example"}, "status":"fixed",
		"products":[{"identifiers":{"purl":"pkg:pypi/ignored"}},null,{"@id":null},
			{"@id":"pkg:oci/app","subcomponents":[null,{"@id":null},{"@id":"pkg:pypi/lib"}]},{"@id":"pkg:pypi/kept"}]
	}`
	doc, skips := readDocument(t, docPath, documentData(t, docTime, json.RawMessage(raw)))
	const reason = `"" is not a package URL`
	g.Expect(skips).To(Equal([]Skip{
		{SkipProduct, docPath, 0, "products[0].@id", reason},
		{SkipProduct, docPath, 0, "products[1].@id", reason},
		{SkipProduct, docPath, 0, "products[2].@id", reason},
		{SkipProduct, docPath, 0, "products[3].subcomponents[0].@id", reason},
		{SkipProduct, docPath, 0, "products[3].subcomponents[1].@id", reason},
	}))
	got, path := NewSource([]*Document{doc}).Match("", newFinding("CVE-example", "pkg:pypi/kept"))
	g.Expect(path).To(Equal(docPath))
	g.Expect(got.Products).To(Equal([]fluxcdv1.VEXProduct{newProduct("pkg:oci/app", "pkg:pypi/lib"), newProduct("pkg:pypi/kept")}))
}

func TestParseDocument_InvalidUTF8(t *testing.T) {
	for _, tt := range []struct{ name, invalid string }{
		{"invalid byte", "\xff"}, {"lone surrogate", `\ud800`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			padding := strings.Repeat("界", 62)
			data := []byte(`{"@context":"` + openVEXContext + `","timestamp":"` + docTime + `","statements":[{
				"action_statement":"` + tt.invalid + `","vulnerability":{"name":"C"},"status":"fixed",
				"products":[{"@id":"` + tt.invalid + `\n` + padding + `!"},{"@id":"pkg:oci/app"}]}]}`)
			doc, skips := readDocument(t, docPath, data)
			g.Expect(skips).To(Equal([]Skip{{SkipProduct, docPath, 0, "products[0].@id", `"�\n` + padding + `" is not a package URL`}}))
			got, path := NewSource([]*Document{doc}).Match("app", newFinding("C", ""))
			g.Expect(path).To(Equal(docPath))
			g.Expect(got.Products).To(Equal([]fluxcdv1.VEXProduct{newProduct("pkg:oci/app")}))
		})
	}
}

func TestParseDocument_RepeatedStatementFields(t *testing.T) {
	g := NewWithT(t)
	const raw = `{"vulnerability":{"name":"A","aliases":["B"]},"vulnerability":{"name":"C"},"status":"fixed",
		"products":[{"@id":"pkg:oci/old","subcomponents":[{"@id":"pkg:pypi/old"}]},{"@id":"pkg:oci/other"}],
		"products":[{"@id":"pkg:oci/app"}]}`
	const lists = `{"vulnerability":{"name":"D","aliases":["A","B"],"aliases":["E"]},"status":"fixed",
		"products":[{"@id":"pkg:oci/app","subcomponents":[{"@id":"pkg:pypi/old"},{"@id":"pkg:pypi/other"}],
		"subcomponents":[{"@id":"pkg:pypi/lib"}]}]}`
	doc := parsedDocument(t, docPath, json.RawMessage(raw), json.RawMessage(lists))
	first, last := doc.statements[0].statement, doc.statements[1].statement
	g.Expect(first.Vulnerability).To(Equal(fluxcdv1.VEXVulnerability{Name: "C"}))
	g.Expect(first.Products).To(Equal([]fluxcdv1.VEXProduct{newProduct("pkg:oci/app")}))
	g.Expect(last.Vulnerability.Aliases).To(Equal([]string{"E"}))
	g.Expect(last.Products).To(Equal([]fluxcdv1.VEXProduct{newProduct("pkg:oci/app", "pkg:pypi/lib")}))
}

func TestParseDocument_NilBudget(t *testing.T) {
	g := NewWithT(t)
	doc, skips, err := ParseDocument(docPath, documentData(t, docTime, newStatement("C")), nil)
	g.Expect(err).To(BeIdenticalTo(ErrOverLimit))
	g.Expect(doc).To(BeNil())
	g.Expect(skips).To(BeNil())

	doc, skips, err = ParseDocument(docPath, documentData(t, docTime, []any{}...), nil)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(skips).To(BeNil())
	g.Expect(doc.Len()).To(BeZero())
}

func TestParseDocument_Budget(t *testing.T) {
	first := newStatement("first", newProduct("pkg:oci/app"))
	bad := json.RawMessage(`{"status":2,"vulnerability":{"aliases":["a","b"]},
		"products":[{"@id":"bad","subcomponents":[{},null]},false]}`)
	last := newStatement("last", newProduct("pkg:oci/last"))
	data := documentData(t, docTime, first, bad, last)
	for _, tt := range []struct {
		name      string
		start     Budget
		remaining Budget
		over      bool
	}{
		{"no statements", Budget{0, 8}, Budget{0, 8}, true},
		{"no products", Budget{3, 0}, Budget{2, 0}, true},
		{"skipped statement crosses entry limit", Budget{3, 5}, Budget{1, 0}, true},
		{"last statement crosses statement limit", Budget{2, 8}, Budget{0, 1}, true},
		{"last product crosses entry limit", Budget{3, 7}, Budget{}, true},
		{"exact limit", Budget{3, 8}, Budget{}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			budget := tt.start
			doc, skips, err := ParseDocument(docPath, data, &budget)
			g.Expect(budget).To(Equal(tt.remaining))
			if tt.over {
				g.Expect(err).To(BeIdenticalTo(ErrOverLimit))
				g.Expect(doc).To(BeNil())
				g.Expect(skips).To(BeNil())
			} else {
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(doc.Len()).To(Equal(2))
				g.Expect(skips).To(Equal([]Skip{{SkipStatement, docPath, 1, "status", "expected a JSON string"}}))
			}
		})
	}
}

func TestParseDocument_DocumentLimits(t *testing.T) {
	g := NewWithT(t)
	name := strings.Repeat("n", 129)
	alias := strings.Repeat("a", 129)
	st := newStatement(name)
	for range 17 {
		st.Vulnerability.Aliases = append(st.Vulnerability.Aliases, alias)
	}
	product := newProduct("pkg:oci/app")
	for range 65 {
		product.Subcomponents = append(product.Subcomponents, fluxcdv1.VEXSubcomponent{ID: "pkg:pypi/lib"})
	}
	for range 65 {
		st.Products = append(st.Products, product)
	}
	doc, skips := readDocument(t, docPath, documentData(t, docTime, st))
	g.Expect(skips).To(BeNil())
	g.Expect(doc.Len()).To(Equal(1))
	got, path := NewSource([]*Document{doc}).Match("app", newFinding(alias, "pkg:pypi/lib"))
	g.Expect(path).To(Equal(docPath))
	g.Expect(got.Vulnerability.Name).To(Equal(name))
}

func TestParseDocument_LargeStatementList(t *testing.T) {
	g := NewWithT(t)
	data := []byte(`{"statements":[` + strings.Repeat("{},", 1_000_000) + `{}],"@context":"` + openVEXContext + `"}`)
	budget := Budget{Statements: 3}
	doc, skips, err := ParseDocument(docPath, data, &budget)
	g.Expect(err).To(BeIdenticalTo(ErrOverLimit))
	g.Expect(doc).To(BeNil())
	g.Expect(skips).To(BeNil())
	g.Expect(budget).To(Equal(Budget{}))
}

func TestParseDocument_PublisherShapes(t *testing.T) {
	for _, tt := range []struct {
		path       string
		statements int
		products   int
		want       []Skip
	}{
		{"digest-and-tagged-release-products.json", 1, 1, []Skip{
			{Kind: SkipProduct, Field: "products[1].@id", Reason: "image version must be a digest"},
			{Kind: SkipProduct, Field: "products[2].subcomponents", Reason: "a package product cannot have subcomponents"},
		}},
		{"unknown-product-with-escaped-module.json", 0, 0, []Skip{
			{Kind: SkipProduct, Field: "products[0].@id", Reason: `"Unknown Product" is not a package URL`},
			{Kind: SkipStatement, Field: "products", Reason: "statement needs at least one usable product"},
		}},
		{"versioned-main-module.json", 1, 1, nil},
		{"repository-image-with-maven-package.json", 1, 1, nil},
		{"module-with-dependency.json", 0, 0, []Skip{
			{Kind: SkipProduct, Field: "products[0].subcomponents", Reason: "a package product cannot have subcomponents"},
			{Kind: SkipStatement, Field: "products", Reason: "statement needs at least one usable product"},
		}},
	} {
		t.Run(tt.path, func(t *testing.T) {
			g := NewWithT(t)
			data, err := os.ReadFile(filepath.Join("testdata", tt.path))
			g.Expect(err).NotTo(HaveOccurred())
			doc, skips := readDocument(t, tt.path, data)
			for i := range tt.want {
				tt.want[i].Path = tt.path
			}
			g.Expect(skips).To(Equal(tt.want))
			g.Expect(doc.Len()).To(Equal(tt.statements))
			products := 0
			for i := range doc.statements {
				products += len(doc.statements[i].images) + len(doc.statements[i].packages)
			}
			g.Expect(products).To(Equal(tt.products))
		})
	}
}
