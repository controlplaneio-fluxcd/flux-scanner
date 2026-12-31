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
	const path = "../../skills/flux-scanner/SKILL.md"
	data, err := os.ReadFile(path)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(len(data)).To(BeNumerically("<", 30*1024), "SKILL.md size in bytes")

	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	header, body, found := strings.Cut(text, "\n---\n")
	g.Expect(header).To(HavePrefix("---\n"))
	g.Expect(found).To(BeTrue(), "missing closing frontmatter delimiter")
	var meta map[string]any
	g.Expect(yaml.Unmarshal([]byte(header), &meta)).To(Succeed())
	g.Expect(meta["name"]).To(Equal(filepath.Base(filepath.Dir(path))))
	description, _ := meta["description"].(string)
	g.Expect(strings.TrimSpace(description)).NotTo(BeEmpty())
	g.Expect(utf8.RuneCountInString(description)).To(BeNumerically("<=", 1024))

	var vexCount, riskCount int
	const fence = "^ {0,3}(?:`{3,}|~{3,})[ \t]*"
	blocks := regexp.MustCompile("(?ms)" + fence + "json[ \t]*\n(.*?)" + fence + "$")
	for i, block := range blocks.FindAllStringSubmatch(body, -1) {
		example := block[1]
		value, err := jsonschema.UnmarshalJSON(strings.NewReader(example))
		g.Expect(err).NotTo(HaveOccurred())
		fields, _ := value.(map[string]any)
		if fields["@context"] == openVEXContext {
			vexCount++
			doc, skips := readDocument(t, path, []byte(example))
			g.Expect(skips).To(BeEmpty(), "OpenVEX example")
			g.Expect(doc).NotTo(BeNil())
			g.Expect(doc.Len()).To(BeNumerically(">", 0))
		}
		if _, ok := fields["accepted_risks"]; ok {
			riskCount++
			entries, skips := readRisks(t, path, []byte(example))
			g.Expect(skips).To(BeEmpty(), "accepted-risks example")
			g.Expect(entries).NotTo(BeEmpty())
			g.Expect(riskSchema(t).Validate(value)).To(Succeed())
		} else if fields["@context"] != openVEXContext {
			t.Fatalf("SKILL.md JSON block %d is neither OpenVEX nor accepted-risks", i+1)
		}
	}
	g.Expect(vexCount).To(Equal(1), "number of OpenVEX examples")
	g.Expect(riskCount).To(Equal(1), "number of accepted-risks examples")
}
