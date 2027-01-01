// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	. "github.com/onsi/gomega"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"sigs.k8s.io/yaml"
)

func TestFluxScannerSkill(t *testing.T) {
	g := NewWithT(t)
	const dir = "../../skills/flux-scanner"
	const reference = "references/documents.md"
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(len(data)).To(BeNumerically("<", 30*1024), "%s size in bytes", name)
		return strings.ReplaceAll(string(data), "\r\n", "\n")
	}

	header, body, found := strings.Cut(read("SKILL.md"), "\n---\n")
	g.Expect(header).To(HavePrefix("---\n"))
	g.Expect(found).To(BeTrue(), "missing closing frontmatter delimiter")
	var meta map[string]any
	g.Expect(yaml.Unmarshal([]byte(header), &meta)).To(Succeed())
	g.Expect(meta["name"]).To(Equal(filepath.Base(dir)))
	description, _ := meta["description"].(string)
	g.Expect(strings.TrimSpace(description)).NotTo(BeEmpty())
	g.Expect(utf8.RuneCountInString(description)).To(BeNumerically("<=", 1024))

	g.Expect(body).To(ContainSubstring(reference))
	const fence = "^ {0,3}(?:`{3,}|~{3,})[ \t]*"
	blocks := regexp.MustCompile("(?ms)" + fence + "json[ \t]*\n(.*?)" + fence + "$")
	g.Expect(blocks.MatchString(body)).To(BeFalse(), "JSON example in SKILL.md")
	var kinds []string
	for _, block := range blocks.FindAllStringSubmatch(read(reference), -1) {
		example := block[1]
		value, err := jsonschema.UnmarshalJSON(strings.NewReader(example))
		g.Expect(err).NotTo(HaveOccurred())
		fields, _ := value.(map[string]any)
		switch {
		case fields["@context"] == openVEXContext:
			kinds = append(kinds, "OpenVEX")
			doc, skips := readDocument(t, reference, []byte(example))
			g.Expect(skips).To(BeEmpty(), "OpenVEX example")
			g.Expect(doc).NotTo(BeNil())
			g.Expect(doc.Len()).To(BeNumerically(">", 0))
		case fields["accepted_risks"] != nil:
			kinds = append(kinds, "accepted-risks")
			entries, skips := readRisks(t, reference, []byte(example))
			g.Expect(skips).To(BeEmpty(), "accepted-risks example")
			g.Expect(entries).NotTo(BeEmpty())
			g.Expect(riskSchema(t).Validate(value)).To(Succeed())
		default:
			t.Fatalf("%s contains a JSON example that is neither OpenVEX nor accepted-risks", reference)
		}
	}
	g.Expect(kinds).To(ConsistOf("OpenVEX", "accepted-risks"))
}
