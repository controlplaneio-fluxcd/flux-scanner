// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"math"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
)

const (
	vector20 = "AV:N/AC:L/Au:N/C:C/I:C/A:C"
	vector30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	vector31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	vector40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
	zero31   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
)

func TestParseCVSS(t *testing.T) {
	const longest = vector40 + "/E:U/CR:L/IR:H/AR:L/MAV:A/MAC:H/MAT:N/MPR:N/MUI:P/MVC:H/MVI:N/MVA:H/MSC:N/MSI:L/MSA:S" +
		"/S:N/AU:N/R:I/V:C/RE:H/U:Green"
	const unordered = "CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H"
	NewWithT(t).Expect(longest).To(HaveLen(178))
	for _, tt := range []struct {
		name, input string
		want        cvssVector
	}{
		{"2.0", vector20, cvssVector{vector20, 20, 10}},
		{"2.0 with no impact", "AV:L/AC:H/Au:M/C:N/I:N/A:N", cvssVector{"AV:L/AC:H/Au:M/C:N/I:N/A:N", 20, 0}},
		{"3.0 temporal", vector30 + "/E:U", cvssVector{vector30 + "/E:U", 30, 9.8}},
		{"3.1 zero", zero31, cvssVector{zero31, 31, 0}},
		{"3.1 environmental", vector31 + "/MA:N", cvssVector{vector31 + "/MA:N", 31, 9.8}},
		{"original metric order", unordered, cvssVector{unordered, 31, 9.8}},
		{"trailing slash", vector31 + "/", cvssVector{vector31, 31, 9.8}},
		{"4.0", vector40, cvssVector{vector40, 40, 10}},
		{"4.0 with threat score 9.1", vector40 + "/E:U", cvssVector{vector40 + "/E:U", 40, 10}},
		{"longest 4.0", longest, cvssVector{longest, 40, 10}},
		{"invalid optional metric", vector40 + "/E:bad", cvssVector{}},
		{"missing base metrics", "CVSS:4.0/AV:N", cvssVector{}},
		{"garbage", "not a vector", cvssVector{}},
		{"empty", "", cvssVector{}},
		{"long input with no known prefix", strings.Repeat("x", 257), cvssVector{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			got := parseCVSS(tt.input)
			g.Expect(got).To(Equal(tt.want))
			g.Expect(math.Signbit(got.score)).To(BeFalse())
		})
	}
}

func TestSelectCVSS(t *testing.T) {
	const low40 = "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
	for _, tt := range []struct {
		name       string
		candidates []CVSSCandidate
		vector     string
		score      *float64
	}{
		{"no vectors", []CVSSCandidate{{"invalid", true}}, "", nil},
		{"NVD over a newer and higher score", []CVSSCandidate{{zero31, true}, {vector40, false}}, zero31, new(0.0)},
		{"newest NVD", []CVSSCandidate{{zero31, true}, {vector20, true}, {vector40, false}}, zero31, new(0.0)},
		{"newest other", []CVSSCandidate{{"invalid", true}, {vector20, false}, {vector31, false}, {low40, false}}, low40, new(1.0)},
		{"3.1 over 3.0", []CVSSCandidate{{vector30, false}, {zero31, false}}, zero31, new(0.0)},
		{"highest base score", []CVSSCandidate{{zero31, false}, {vector31, false}}, vector31, new(9.8)},
		{"smallest vector", []CVSSCandidate{{vector31 + "/E:U", false}, {vector31 + "/", false}}, vector31, new(9.8)},
		{"ties within NVD", []CVSSCandidate{{zero31, true}, {vector31 + "/E:U", true}, {vector31, true}}, vector31, new(9.8)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			var checkOrders func(int)
			checkOrders = func(i int) {
				if i == len(tt.candidates) {
					vector, score := selectCVSS(tt.candidates)
					g.Expect(vector).To(Equal(tt.vector), "order: %v", tt.candidates)
					g.Expect(score).To(Equal(tt.score))
					return
				}
				for j := i; j < len(tt.candidates); j++ {
					tt.candidates[i], tt.candidates[j] = tt.candidates[j], tt.candidates[i]
					checkOrders(i + 1)
					tt.candidates[i], tt.candidates[j] = tt.candidates[j], tt.candidates[i]
				}
			}
			checkOrders(0)
		})
	}
}

func TestVulnerabilityList_CVSSAcrossMatches(t *testing.T) {
	byID := make(map[string]Vulnerability)
	candidates := make(map[string][]CVSSCandidate)
	for _, m := range []struct {
		record Vulnerability
		cvss   CVSSCandidate
	}{
		{Vulnerability{ID: "A"}, CVSSCandidate{zero31, true}},
		{Vulnerability{ID: "A", Description: "best text", CVSS: new(7.0)}, CVSSCandidate{vector40, false}},
		{Vulnerability{ID: "B", CVSSVector: "invalid", CVSS: new(9.0)}, CVSSCandidate{"invalid", false}},
	} {
		AddVulnerability(byID, m.record)
		candidates[m.record.ID] = append(candidates[m.record.ID], m.cvss)
	}
	NewWithT(t).Expect(VulnerabilityList(byID, candidates)).To(Equal([]Vulnerability{
		{ID: "A", Description: "best text", CVSSVector: zero31, CVSS: new(0.0)},
		{ID: "B"},
	}))
}
