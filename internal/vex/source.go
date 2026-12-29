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
	byName  map[string][]*indexedStatement
	byAlias map[string][]*indexedStatement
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
	s := &Source{
		byName:  make(map[string][]*indexedStatement),
		byAlias: make(map[string][]*indexedStatement),
	}
	order := 0
	for _, doc := range docs {
		for i := range doc.statements {
			st := &indexedStatement{sourceStatement: &doc.statements[i], path: doc.Path, order: order}
			v := &st.statement.Vulnerability
			s.byName[v.Name] = append(s.byName[v.Name], st)
			for _, alias := range v.Aliases {
				if alias != "" {
					s.byAlias[alias] = append(s.byAlias[alias], st)
				}
			}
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
	candidates := make(map[*indexedStatement]struct{})
	add := func(statements []*indexedStatement) {
		for _, st := range statements {
			candidates[st] = struct{}{}
		}
	}
	add(s.byName[finding.ID])
	add(s.byAlias[finding.ID])
	for _, alias := range finding.Aliases {
		add(s.byName[alias])
	}
	if len(candidates) == 0 {
		return nil, ""
	}
	img, hasImage := imagePURL(image)
	pkg, err := parsePackage(finding.PURL)
	var winner *indexedStatement
	for st := range candidates {
		if winner != nil {
			cmp := st.timestamp.Compare(winner.timestamp)
			if cmp < 0 || (cmp == 0 && st.order < winner.order) {
				continue
			}
		}
		if err == nil && matchAny(st.packages, &pkg) {
			winner = st
			continue
		}
		if hasImage {
			for i := range st.images {
				product := &st.images[i]
				if matchImage(&product.purl, &img) &&
					(len(product.subcomponents) == 0 || (err == nil && matchAny(product.subcomponents, &pkg))) {
					winner = st
					break
				}
			}
		}
	}
	if winner == nil || !suppresses(winner.status) {
		return nil, ""
	}
	return &winner.statement, winner.path
}
