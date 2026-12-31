// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"slices"
	"strings"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// Source indexes the parsed statements of a source artifact. It is safe for concurrent matches.
type Source struct {
	index vulnerabilityIndex[indexedStatement]
}

// vulnerabilityIndex looks up names against finding IDs and aliases, and aliases only against IDs.
type vulnerabilityIndex[T any] struct {
	byName  map[string][]*T
	byAlias map[string][]*T
}

func (idx *vulnerabilityIndex[T]) add(v *fluxcdv1.VEXVulnerability, entry *T) {
	if idx.byName == nil {
		idx.byName = make(map[string][]*T)
		idx.byAlias = make(map[string][]*T)
	}
	idx.byName[v.Name] = append(idx.byName[v.Name], entry)
	for _, alias := range v.Aliases {
		if alias != "" {
			idx.byAlias[alias] = append(idx.byAlias[alias], entry)
		}
	}
}

func (idx *vulnerabilityIndex[T]) candidates(finding *scanner.Finding) map[*T]struct{} {
	candidates := make(map[*T]struct{})
	add := func(entries []*T) {
		for _, entry := range entries {
			candidates[entry] = struct{}{}
		}
	}
	add(idx.byName[finding.ID])
	add(idx.byAlias[finding.ID])
	for _, alias := range finding.Aliases {
		add(idx.byName[alias])
	}
	return candidates
}

// indexedStatement identifies a parsed statement in the reading order of this source.
type indexedStatement struct {
	*sourceStatement
	path  string
	order int
}

// NewSource indexes the documents in bytewise path order without reordering the caller's slice.
func NewSource(documents []*Document) *Source {
	docs := slices.DeleteFunc(slices.Clone(documents), func(d *Document) bool { return d == nil })
	slices.SortStableFunc(docs, func(a, b *Document) int { return strings.Compare(a.Path, b.Path) })
	s := &Source{}
	order := 0
	for _, doc := range docs {
		for i := range doc.statements {
			st := &indexedStatement{sourceStatement: &doc.statements[i], path: doc.Path, order: order}
			s.index.add(&st.statement.Vulnerability, st)
			order++
		}
	}
	return s
}

// Match returns the newest matching statement and its path if it suppresses the finding.
// A nil Source matches nothing. The returned statement belongs to the Source and must not be changed.
func (s *Source) Match(image string, finding scanner.Finding) (*fluxcdv1.VEXStatement, string) {
	if s == nil {
		return nil, ""
	}
	candidates := s.index.candidates(&finding)
	if len(candidates) == 0 {
		return nil, ""
	}
	products := productsOfFinding(image, finding.PURL)
	var winner *indexedStatement
	for st := range candidates {
		if winner != nil {
			cmp := st.timestamp.Compare(winner.timestamp)
			if cmp < 0 || (cmp == 0 && st.order < winner.order) {
				continue
			}
		}
		if products.matchesPackage(st.packages) || products.matchesImage(st.images) {
			winner = st
		}
	}
	if winner == nil || !suppresses(winner.status) {
		return nil, ""
	}
	return &winner.statement, winner.path
}
