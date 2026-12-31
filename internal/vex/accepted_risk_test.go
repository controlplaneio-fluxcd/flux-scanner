// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"os"
	"slices"
	"testing"
	"time"

	. "github.com/onsi/gomega"
)

func riskTime(t *testing.T, value string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339, value)
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	return ts
}

func TestAcceptedRiskExample(t *testing.T) {
	g := NewWithT(t)
	const path = "security/accepted-risks/apps.json"
	data, err := os.ReadFile("testdata/accepted-risks/apps.json")
	g.Expect(err).NotTo(HaveOccurred())
	entries, skips := readRisks(t, path, data)
	g.Expect(skips).To(BeEmpty())
	m := NewAcceptedRiskMatcher(entries)
	now := riskTime(t, "2027-01-04T09:00:00Z")
	perl := newFinding("CVE-2026-148636", "pkg:deb/debian/perl-base@5.40")
	first := m.Match("public.ecr.aws/valkey/valkey:8", perl, now)
	g.Expect(first).NotTo(BeNil())
	g.Expect(first.Path).To(Equal(path))
	g.Expect(first.Author).To(Equal("platform-team@example.org"))
	g.Expect(first.Timestamp).To(BeTemporally("==", riskTime(t, "2026-12-31T10:00:00Z")))
	g.Expect(first.Reason).To(Equal("Debian 13 has no fixed perl-base yet."))
	g.Expect(first.Expires).To(BeTemporally("==", riskTime(t, "2027-02-01T00:00:00Z")))
	g.Expect(m.Match("elsewhere.example/valkey", perl, now)).To(BeNil())
	perl.PURL = "pkg:deb/debian/perl"
	g.Expect(m.Match("public.ecr.aws/valkey/valkey:8", perl, now)).To(BeNil())

	const image = "public.ecr.aws/docker/library/phpmyadmin:5"
	eol := newFinding("END-OF-LIFE", "")
	g.Expect(m.Match(image, eol, now.Add(-time.Nanosecond))).To(BeNil())
	second := m.Match(image, eol, now)
	g.Expect(second).NotTo(BeNil())
	g.Expect(second.Author).To(Equal("security-team@example.org"))
	g.Expect(second.Timestamp).To(BeTemporally("==", now))
	g.Expect(second.Expires).To(BeTemporally("==", riskTime(t, "2027-04-01T00:00:00Z")))
	g.Expect(m.Match("other", eol, now)).To(BeNil())
}

func TestAcceptedRiskFinding(t *testing.T) {
	for _, tt := range []struct {
		name, image, id, purl string
		product               any
		aliases               []string
		match                 bool
	}{
		{"EOL whole image", "app", "END-OF-LIFE", "", newProduct("pkg:oci/app"), nil, true},
		{"EOL image subcomponent", "app", "END-OF-LIFE", "", newProduct("pkg:oci/app", "pkg:pypi/lib"), nil, false},
		{"EOL package", "app", "END-OF-LIFE", "", newProduct("pkg:pypi/lib"), nil, false},
		{"package in any image", "", "CVE-A", "pkg:pypi/lib@v1.0", newProduct("pkg:pypi/lib@1.0"), nil, true},
		{"wrong package version", "", "CVE-A", "pkg:pypi/lib@2.0", newProduct("pkg:pypi/lib@1.0"), nil, false},
		{"finding alias names entry", "app", "GO-X", "", newProduct("pkg:oci/app"), []string{"CVE-A"}, true},
		{"entry alias names finding", "app", "RHSA-X", "", newProduct("pkg:oci/app"), nil, true},
		{"alias shared by unrelated IDs", "app", "GO-X", "", newProduct("pkg:oci/app"), []string{"RHSA-X"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			entry := riskEntry()
			v := entry["vulnerability"].(riskJSON)
			if tt.id == "END-OF-LIFE" {
				v["name"] = tt.id
			}
			v["aliases"] = []string{"RHSA-X"}
			entry["products"] = []any{tt.product}
			entries, skips := readRisks(t, docPath, riskData(t, riskDocument(entry)))
			g.Expect(skips).To(BeEmpty())
			got := NewAcceptedRiskMatcher(entries).Match(tt.image, newFinding(tt.id, tt.purl, tt.aliases...), riskTime(t, docTime))
			g.Expect(got != nil).To(Equal(tt.match))
		})
	}
}

func TestAcceptedRiskBoundaries(t *testing.T) {
	g := NewWithT(t)
	start := riskTime(t, docTime)
	short := riskEntry()
	short["expires"] = start.Add(2 * time.Hour)
	short["reason"] = "short"
	later := riskEntry()
	later["timestamp"] = start.Add(time.Hour)
	later["expires"] = start.Add(3 * time.Hour)
	later["reason"] = "long"
	later["products"] = []any{newProduct("pkg:pypi/lib")}
	unrelated := riskEntry()
	unrelated["vulnerability"] = riskJSON{"name": "other"}
	unrelated["timestamp"] = start.Add(time.Minute)
	unrelated["expires"] = start.Add(4 * time.Hour)
	bad := riskEntry()
	bad["expires"] = start.Add(time.Second)
	bad["reason"] = ""
	entries, skips := readRisks(t, docPath, riskData(t, riskDocument(short, later, unrelated, bad)))
	g.Expect(skips).To(HaveLen(1))
	m := NewAcceptedRiskMatcher(entries)
	for _, tt := range []struct {
		at, next time.Duration
		winner   string
	}{
		{-time.Nanosecond, 0, ""},
		{0, time.Minute, "short"},
		{time.Minute, time.Hour, "short"},
		{time.Hour, 2 * time.Hour, "long"},
		{2 * time.Hour, 3 * time.Hour, "long"},
		{3*time.Hour - time.Nanosecond, 3 * time.Hour, "long"},
		{3 * time.Hour, 4 * time.Hour, ""},
		{4 * time.Hour, -1, ""},
	} {
		t.Run(tt.at.String(), func(t *testing.T) {
			g := NewWithT(t)
			now := start.Add(tt.at)
			winner := m.Match("app", newFinding("CVE-A", "pkg:pypi/lib"), now)
			if tt.winner == "" {
				g.Expect(winner).To(BeNil())
			} else {
				g.Expect(winner).NotTo(BeNil())
				g.Expect(winner.Reason).To(Equal(tt.winner))
			}
			next, ok := m.NextChange(now)
			g.Expect(ok).To(Equal(tt.next >= 0))
			if ok {
				g.Expect(next.Equal(start.Add(tt.next))).To(BeTrue())
			}
		})
	}
	for _, empty := range []*AcceptedRiskMatcher{nil, NewAcceptedRiskMatcher(nil)} {
		_, ok := empty.NextChange(start)
		g.Expect(ok).To(BeFalse())
		g.Expect(empty.Match("app", newFinding("CVE-A", ""), start)).To(BeNil())
	}
}

func TestAcceptedRiskEqualExpiries(t *testing.T) {
	g := NewWithT(t)
	a, b := riskEntry(), riskEntry()
	b["expires"] = "2027-02-01T01:00:00+01:00"
	b["reason"] = "second"
	early, skips := readRisks(t, "A.json", riskData(t, riskDocument(a, b)))
	g.Expect(skips).To(BeEmpty())
	late, skips := readRisks(t, "a.json", riskData(t, riskDocument(b)))
	g.Expect(skips).To(BeEmpty())
	entries := slices.Concat(late, early)
	entries[1], entries[2] = entries[2], entries[1]
	m := NewAcceptedRiskMatcher(entries)
	got := m.Match("app", newFinding("CVE-A", ""), riskTime(t, docTime))
	g.Expect(got).NotTo(BeNil())
	g.Expect(got.Path).To(Equal("A.json"))
	g.Expect(got.Reason).To(Equal(a["reason"]))
}

func TestAcceptedRiskFractionalSeconds(t *testing.T) {
	g := NewWithT(t)
	first, last := riskEntry(), riskEntry()
	first["timestamp"] = "2026-12-29T10:00:00.000000001Z"
	last["timestamp"] = first["timestamp"]
	first["expires"] = "2026-12-29T10:00:00.000000002Z"
	last["expires"] = "2026-12-29T10:00:00.000000003Z"
	entries, skips := readRisks(t, docPath, riskData(t, riskDocument(first, last)))
	g.Expect(skips).To(BeEmpty())
	m := NewAcceptedRiskMatcher(entries)
	t0 := riskTime(t, docTime)
	f := newFinding("CVE-A", "")
	g.Expect(m.Match("app", f, t0)).To(BeNil())
	next, ok := m.NextChange(t0)
	g.Expect(ok).To(BeTrue())
	g.Expect(next.Equal(t0.Add(time.Nanosecond))).To(BeTrue())
	got := m.Match("app", f, next)
	g.Expect(got).NotTo(BeNil())
	g.Expect(got.Expires).To(BeTemporally("==", t0.Add(3*time.Nanosecond)))
	g.Expect(m.Match("app", f, t0.Add(2*time.Nanosecond))).To(BeIdenticalTo(got))
	g.Expect(m.Match("app", f, t0.Add(3*time.Nanosecond))).To(BeNil())
}
