// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package artifact

import (
	"math"
	"testing"

	. "github.com/onsi/gomega"
)

func Test_formatNumber(t *testing.T) {
	tests := []struct {
		name string
		in   *float64
		want string
	}{
		{name: "no score", in: nil, want: ""},
		{name: "one decimal", in: new(1.6), want: "1.6"},
		{name: "two decimals", in: new(1.26), want: "1.26"},
		{name: "a zero at the end", in: new(0.80), want: "0.8"},
		{name: "a whole number", in: new(12.0), want: "12"},
		{name: "a whole number that ends in zero", in: new(100.0), want: "100"},
		{name: "zero", in: new(0.0), want: "0"},
		{name: "rounded down", in: new(0.744), want: "0.74"},
		{name: "rounded up", in: new(0.746), want: "0.75"},
		{name: "rounded up to a whole number", in: new(1.996), want: "2"},
		{name: "rounded to one decimal", in: new(0.299), want: "0.3"},
		{name: "too small to show", in: new(0.004), want: "0"},
		{name: "the smallest that shows", in: new(0.006), want: "0.01"},
		{name: "a float that is not exact", in: new(0.1 + 0.2), want: "0.3"},
		{name: "a large number", in: new(1234567.891), want: "1234567.89"},
		{name: "negative", in: new(-1.5), want: "-1.5"},
		{name: "negative, too small to show", in: new(-0.001), want: "0"},
		{name: "not a number", in: new(math.NaN()), want: ""},
		{name: "infinite", in: new(math.Inf(1)), want: ""},
		{name: "infinite, negative", in: new(math.Inf(-1)), want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(formatNumber(tt.in)).To(Equal(tt.want))
		})
	}
}

func Test_compareFindings(t *testing.T) {
	// row returns a line with what the order reads.
	row := func(severity int, risk string, id, pkg, version string) findingRow {
		r := findingRow{severity: severity, cells: make([]string, len(findingHeader))}
		r.cells[colSeverity] = string(severities[severity])
		r.cells[colID] = id
		r.cells[colPackage] = pkg
		r.cells[colVersion] = version
		r.cells[colRisk] = risk
		switch risk {
		case "":
		case "0.74":
			r.hasRisk, r.risk = true, 0.74
		case "1.26":
			r.hasRisk, r.risk = true, 1.26
		default:
			t.Fatalf("no risk %s in this test", risk)
		}
		return r
	}
	located := func(r findingRow, location string) findingRow {
		r.cells[colLocation] = location
		return r
	}

	tests := []struct {
		name string
		// first comes before second.
		first  findingRow
		second findingRow
	}{
		{
			name:   "the higher risk first, whatever the severity",
			first:  row(3, "1.26", "CVE-2", "b", "2"),
			second: row(0, "0.74", "CVE-1", "a", "1"),
		},
		{
			name:   "a risk before no risk",
			first:  row(3, "0.74", "CVE-2", "b", "2"),
			second: row(0, "", "CVE-1", "a", "1"),
		},
		{
			name:   "the same risk, by ID and not by severity",
			first:  row(3, "0.74", "CVE-1", "b", "2"),
			second: row(0, "0.74", "CVE-2", "a", "1"),
		},
		{
			name:   "the same risk and ID, by package",
			first:  row(3, "0.74", "CVE-1", "a", "2"),
			second: row(0, "0.74", "CVE-1", "b", "1"),
		},
		{
			name:   "the same risk, ID and package, by version",
			first:  row(3, "0.74", "CVE-1", "a", "1"),
			second: row(0, "0.74", "CVE-1", "a", "2"),
		},
		{
			name:   "the same risk, ID, package and version, by severity",
			first:  row(0, "0.74", "CVE-1", "a", "1"),
			second: row(3, "0.74", "CVE-1", "a", "1"),
		},
		{
			name:   "no risk, by severity first",
			first:  row(0, "", "CVE-2", "b", "2"),
			second: row(1, "", "CVE-1", "a", "1"),
		},
		{
			name:   "no risk and the same severity, by ID",
			first:  row(1, "", "CVE-1", "b", "2"),
			second: row(1, "", "CVE-2", "a", "1"),
		},
		{
			name:   "an ID is text: 119586 comes before 97047",
			first:  row(1, "", "CVE-2026-119586", "a", "1"),
			second: row(1, "", "CVE-2026-97047", "a", "1"),
		},
		{
			name:   "the same in all of these, by the other cells",
			first:  located(row(1, "0.74", "CVE-1", "a", "1"), "/a"),
			second: located(row(1, "0.74", "CVE-1", "a", "1"), "/b"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(compareFindings(tt.first, tt.second)).To(Equal(-1))
			g.Expect(compareFindings(tt.second, tt.first)).To(Equal(1))
			g.Expect(compareFindings(tt.first, tt.first)).To(Equal(0))
		})
	}
}
