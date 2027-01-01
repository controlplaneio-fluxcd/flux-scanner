// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

func TestDistributionNamespace(t *testing.T) {
	g := NewWithT(t)
	for _, tt := range []struct{ purl, want string }{
		{"pkg:deb/debian/tar?distro=debian-jessie", "debian"},
		{"pkg:deb/ubuntu/tar", "ubuntu"},
		{"pkg:deb/dhi/coreutils@9.7-3%2Bdhi3?distro=dhi-13", "dhi"},
		{"pkg:apk/alpine/musl?distro=3.20.3", "alpine"},
		{"pkg:apk/wolfi/musl", "wolfi"},
		{"pkg:apk/chainguard/musl", "chainguard"},
		{"pkg:alpm/arch/bash?distro=arch-rolling", "arch"},
		{"pkg:rpm/redhat/bash?distro=rhel-9.4", "redhat"},
		{"pkg:rpm/rocky/bash", "rocky"},
		{"pkg:rpm/amzn/bash", "amzn"},
		{"pkg:rpm/amazon/bash", "amazon"},
		{"pkg:rpm/ol/bash", "ol"},
		{"pkg:rpm/oracle/bash", "oracle"},
		{"pkg:rpm/suse/bash", "suse"},
		{"pkg:rpm/opensuse/bash", "opensuse"},
		{"pkg:rpm/bash?distro=fedora-40", ""},
		{"pkg:bottlerocket/glibc", ""},
		{"pkg:golang/github.com/app", ""},
		{"not a package URL", ""},
	} {
		g.Expect(DistributionNamespace([]string{tt.purl})).To(Equal(tt.want), tt.purl)
	}
	purls := []string{"pkg:rpm/redhat/bash", "pkg:rpm/fedora/tool", "pkg:rpm/redhat/tar"}
	g.Expect(DistributionNamespace(purls)).To(Equal("redhat"))
	purls = purls[:2]
	g.Expect(DistributionNamespace(purls)).To(Equal("fedora"))
	slices.Reverse(purls)
	g.Expect(DistributionNamespace(purls)).To(Equal("fedora"))
}

func TestDistributionName(t *testing.T) {
	long := strings.Repeat("x", 65)
	for _, tt := range []struct{ family, release, want string }{
		{"fedora", "40", "fedora 40"},
		{"wolfi", "", "wolfi"},
		{"", "1", "unknown"},
		{long, long, long[:64] + " " + long[:64]},
	} {
		g := NewWithT(t)
		g.Expect(DistributionName(tt.family, tt.release)).To(Equal(tt.want))
	}
}

func TestImageDistribution(t *testing.T) {
	g := NewWithT(t)
	g.Expect(ImageDistribution("archlinux", "", "arch")).To(Equal("arch"))
	g.Expect(ImageDistribution("rockylinux", "9.4", "")).To(Equal("rockylinux 9.4"))
	g.Expect(ImageDistribution("", "9.4", "rocky")).To(BeEmpty())
	namespace := strings.Repeat("n", 65)
	g.Expect(ImageDistribution("debian", "13", namespace)).To(Equal(namespace[:64] + " 13"))
}

func TestEndOfLifeFinding(t *testing.T) {
	g := NewWithT(t)
	family, release := strings.Repeat("f", 65), strings.Repeat("9", 65)
	g.Expect(EndOfLifeFinding(family, release)).To(Equal(Finding{
		ID: EndOfLifeID, Severity: fluxcdv1.SeverityCritical, State: FixStateWontFix,
		Package: family[:64], Version: release[:64],
	}))
}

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

// A known score of zero is present in the JSON.
func TestFinding_JSON(t *testing.T) {
	g := NewWithT(t)
	finding := Finding{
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
	}
	data, err := json.Marshal(finding)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(string(data)).To(Equal(`{"id":"GO-2026-7052","aliases":["CVE-2026-97047"],"severity":"high","state":"fixed","package":"stdlib",` +
		`"version":"go1.27.4","fix":["1.27.5"],"epss":0,"kev":true,"risk":0.94}`))
	var got Finding
	g.Expect(json.Unmarshal(data, &got)).To(Succeed())
	g.Expect(got).To(Equal(finding))
	g.Expect(got.Validate()).To(Succeed())

	finding.Published = new(time.Date(2026, 12, 30, 14, 5, 0, 0, time.UTC))
	data, err = json.Marshal(finding)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(string(data)).To(ContainSubstring(`"published":"2026-12-30T14:05:00Z"`))
	g.Expect(json.Unmarshal(data, &got)).To(Succeed())
	g.Expect(got).To(Equal(finding))
	g.Expect(got.Validate()).To(Succeed())
}
