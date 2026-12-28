// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"encoding/json"
	"strings"
	"testing"

	. "github.com/onsi/gomega"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

func TestCutName(t *testing.T) {
	full := strings.Repeat("a", 64)
	for _, tt := range []struct{ name, want string }{
		{"", ""}, {"debian", "debian"}, {full, full},
		{full + "b", full}, {full[:63] + "é", full[:63]},
	} {
		g := NewWithT(t)
		g.Expect(cutName(tt.name)).To(Equal(tt.want))
	}
}

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		in   string
		want fluxcdv1.Severity
	}{
		{in: "critical", want: fluxcdv1.SeverityCritical},
		{in: "CRITICAL", want: fluxcdv1.SeverityCritical},
		{in: "High", want: fluxcdv1.SeverityHigh},
		{in: "MEDIUM", want: fluxcdv1.SeverityMedium},
		{in: "Low", want: fluxcdv1.SeverityLow},
		{in: "Negligible", want: fluxcdv1.SeverityLow},
		{in: " high ", want: fluxcdv1.SeverityHigh},
		{in: "Unknown", want: fluxcdv1.SeverityUnknown},
		{in: "UNKNOWN", want: fluxcdv1.SeverityUnknown},
		{in: "", want: fluxcdv1.SeverityUnknown},
		{in: "severe", want: fluxcdv1.SeverityUnknown},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(ParseSeverity(tt.in)).To(Equal(tt.want))
		})
	}
}

func TestFinding_Validate(t *testing.T) {
	valid := Finding{
		ID:       "CVE-2026-119586",
		Severity: fluxcdv1.SeverityHigh,
		State:    FixStateWontFix,
		Package:  "libsqlite3-0",
		Version:  "3.46.1-7+deb13u2",
	}

	tests := []struct {
		name    string
		change  func(f *Finding)
		wantErr []string
	}{
		{
			name:   "the required fields only",
			change: func(_ *Finding) {},
		},
		{
			name: "every field",
			change: func(f *Finding) {
				f.Aliases = []string{"GHSA-xxxx-yyyy-zzzz"}
				f.Fix = []string{"1.26.12", "1.27.5"}
				f.PURL = "pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2?arch=arm64"
				f.Type = "deb"
				f.Location = "/var/lib/dpkg/status"
				f.EPSS = new(1.6)
				f.KEV = true
				f.Risk = new(1.26)
			},
		},
		{
			name:   "no version",
			change: func(f *Finding) { f.Version = "" },
		},
		{
			name:    "no id",
			change:  func(f *Finding) { f.ID = "" },
			wantErr: []string{"id is empty"},
		},
		{
			name:    "no package",
			change:  func(f *Finding) { f.Package = "" },
			wantErr: []string{"package is empty"},
		},
		{
			name:    "no severity",
			change:  func(f *Finding) { f.Severity = "" },
			wantErr: []string{`severity "" is not known`},
		},
		{
			name:    "severity of an engine",
			change:  func(f *Finding) { f.Severity = "negligible" },
			wantErr: []string{`severity "negligible" is not known`},
		},
		{
			name:    "no state",
			change:  func(f *Finding) { f.State = "" },
			wantErr: []string{`state "" is not known`},
		},
		{
			name:    "state of an engine",
			change:  func(f *Finding) { f.State = "affected" },
			wantErr: []string{`state "affected" is not known`},
		},
		{
			name: "several errors",
			change: func(f *Finding) {
				f.ID = ""
				f.State = "affected"
			},
			wantErr: []string{"id is empty", `state "affected" is not known`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			f := valid
			tt.change(&f)
			err := f.Validate()
			if len(tt.wantErr) == 0 {
				g.Expect(err).ToNot(HaveOccurred())
				return
			}
			g.Expect(err).To(HaveOccurred())
			for _, want := range tt.wantErr {
				g.Expect(err.Error()).To(ContainSubstring(want))
			}
		})
	}
}

// What an engine does not know is absent from the JSON, and a score of
// zero is not: a reader can tell the two apart.
func TestFinding_JSON(t *testing.T) {
	tests := []struct {
		name    string
		finding Finding
		want    string
	}{
		{
			name: "an engine with no scores",
			finding: Finding{
				ID:       "CVE-2026-97047",
				Severity: fluxcdv1.SeverityHigh,
				State:    FixStateFixed,
				Package:  "stdlib",
				Version:  "v1.27.4",
				Fix:      []string{"1.26.12", "1.27.5"},
				PURL:     "pkg:golang/stdlib@v1.27.4",
				Type:     "golang",
				Location: "agent-sandbox-controller",
			},
			want: `{"id":"CVE-2026-97047","severity":"high","state":"fixed","package":"stdlib","version":"v1.27.4",` +
				`"fix":["1.26.12","1.27.5"],"purl":"pkg:golang/stdlib@v1.27.4","type":"golang","location":"agent-sandbox-controller"}`,
		},
		{
			name: "an engine with scores, one of them zero",
			finding: Finding{
				ID:       "GO-2026-7052",
				Aliases:  []string{"CVE-2026-97047"},
				Severity: fluxcdv1.SeverityHigh,
				State:    FixStateFixed,
				Package:  "stdlib",
				Version:  "go1.27.4",
				Fix:      []string{"1.27.5"},
				EPSS:     new(0.0),
				KEV:      true,
				Risk:     new(0.94),
			},
			want: `{"id":"GO-2026-7052","aliases":["CVE-2026-97047"],"severity":"high","state":"fixed","package":"stdlib",` +
				`"version":"go1.27.4","fix":["1.27.5"],"epss":0,"kev":true,"risk":0.94}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			data, err := json.Marshal(tt.finding)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(string(data)).To(Equal(tt.want))

			var got Finding
			g.Expect(json.Unmarshal(data, &got)).To(Succeed())
			g.Expect(got).To(Equal(tt.finding))
			g.Expect(got.Validate()).To(Succeed())
		})
	}
}
