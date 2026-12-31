// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"cmp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/package-url/packageurl-go"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// AcceptedRisk identifies the decision accepting a finding from Timestamp (inclusive)
// until Expires (exclusive). Author and Timestamp include document defaults.
type AcceptedRisk struct {
	Path      string
	Author    string
	Timestamp time.Time
	Expires   time.Time
	Reason    string

	order         int
	vulnerability fluxcdv1.VEXVulnerability
	images        []imageProduct
	packages      []packageurl.PackageURL
}

// AcceptedRiskMatcher indexes usable entries across accepted-risk documents.
type AcceptedRiskMatcher struct {
	index   vulnerabilityIndex[AcceptedRisk]
	changes []time.Time
}

// NewAcceptedRiskMatcher builds a matcher from the combined entries of any number of files.
func NewAcceptedRiskMatcher(entries []AcceptedRisk) *AcceptedRiskMatcher {
	m := &AcceptedRiskMatcher{}
	entries = slices.Clone(entries)
	slices.SortStableFunc(entries, func(a, b AcceptedRisk) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), cmp.Compare(a.order, b.order))
	})
	for i := range entries {
		entry := &entries[i]
		entry.order = i
		m.index.add(&entry.vulnerability, entry)
		m.changes = append(m.changes, entry.Timestamp, entry.Expires)
	}
	slices.SortFunc(m.changes, time.Time.Compare)
	return m
}

// Match returns the active matching entry that expires last, or nil. Equal expiries
// favor the first file in path order, then the first entry. The result must not be changed.
func (m *AcceptedRiskMatcher) Match(image string, finding scanner.Finding, now time.Time) *AcceptedRisk {
	if m == nil {
		return nil
	}
	candidates := m.index.candidates(&finding)
	if len(candidates) == 0 {
		return nil
	}
	products := productsOfFinding(image, finding.PURL)
	var winner *AcceptedRisk
	for entry := range candidates {
		if now.Before(entry.Timestamp) || !now.Before(entry.Expires) {
			continue
		}
		if winner != nil {
			order := entry.Expires.Compare(winner.Expires)
			if order < 0 || (order == 0 && entry.order > winner.order) {
				continue
			}
		}
		if products.matchesImage(entry.images) || products.matchesPackage(entry.packages) {
			winner = entry
		}
	}
	return winner
}

// NextChange returns the next start or expiry strictly after now across all entries.
func (m *AcceptedRiskMatcher) NextChange(now time.Time) (time.Time, bool) {
	if m != nil {
		i := sort.Search(len(m.changes), func(i int) bool { return m.changes[i].After(now) })
		if i < len(m.changes) {
			return m.changes[i], true
		}
	}
	return time.Time{}, false
}
