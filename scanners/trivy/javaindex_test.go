// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	javaindex "github.com/aquasecurity/trivy-java-db/pkg/db"
	javatypes "github.com/aquasecurity/trivy-java-db/pkg/types"
	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

func TestLookupJava(t *testing.T) {
	index := t.TempDir()
	writeJavaIndex(t, index, metadataTime)
	mystery := sha1Of(javaArchives(t)[digestJarPath])
	cancelled, cancel := context.WithCancel(ctx)
	cancel()

	tests := []struct {
		name    string
		ctx     context.Context
		index   string
		queries []scanner.JavaQuery
		want    []scanner.JavaAnswer
		wantErr string
	}{
		{
			name:    "no queries",
			queries: []scanner.JavaQuery{},
			want:    []scanner.JavaAnswer{},
		},
		{
			name: "the three forms, in the order of the queries",
			queries: []scanner.JavaQuery{
				{ArtifactID: "guess", Version: "3.1.0"},
				{SHA1: mystery},
				{GroupID: "com.acme", ArtifactID: "manifested"},
			},
			want: []scanner.JavaAnswer{
				{Found: true, GroupID: "org.guess", ArtifactID: "guess", Version: "3.1.0"},
				{Found: true, GroupID: "org.example", ArtifactID: "looked-up", Version: "2.0.0"},
				{Found: true, GroupID: "com.acme", ArtifactID: "manifested"},
			},
		},
		{
			name: "what the index does not know",
			queries: []scanner.JavaQuery{
				{SHA1: sha1Of([]byte("unknown"))},
				{GroupID: "com.acme", ArtifactID: "none"},
				{GroupID: "org.other", ArtifactID: "manifested"},
				{ArtifactID: "guess", Version: "9.9.9"},
				{ArtifactID: "none", Version: "3.1.0"},
			},
			want: make([]scanner.JavaAnswer, 5),
		},
		{
			name: "the digest wins over the other fields of a query",
			queries: []scanner.JavaQuery{
				{SHA1: mystery, GroupID: "com.acme", ArtifactID: "manifested", Version: "4.0.0"},
			},
			want: []scanner.JavaAnswer{
				{Found: true, GroupID: "org.example", ArtifactID: "looked-up", Version: "2.0.0"},
			},
		},
		{
			name: "the group that has the most archives of the name",
			queries: []scanner.JavaQuery{
				{ArtifactID: "jstl", Version: "1.2"},
			},
			want: []scanner.JavaAnswer{
				{Found: true, GroupID: "javax.servlet", ArtifactID: "jstl", Version: "1.2"},
			},
		},
		{
			name: "the first group in the alphabet when two have as many",
			queries: []scanner.JavaQuery{
				{ArtifactID: "tie", Version: "1.0"},
			},
			want: []scanner.JavaAnswer{
				{Found: true, GroupID: "org.a", ArtifactID: "tie", Version: "1.0"},
			},
		},
		{
			// Trivy asks for the group of a jar, and counts the versions
			// of the archives that are jars at the version asked for.
			name: "archives that are no jars",
			queries: []scanner.JavaQuery{
				{ArtifactID: "packed", Version: "1.0"},
				{ArtifactID: "mixed", Version: "2.0"},
				{GroupID: "org.packed", ArtifactID: "packed"},
			},
			want: []scanner.JavaAnswer{
				{},
				{Found: true, GroupID: "org.jars", ArtifactID: "mixed", Version: "2.0"},
				{Found: true, GroupID: "org.packed", ArtifactID: "packed"},
			},
		},
		{
			name:    "a query with no form",
			queries: []scanner.JavaQuery{{SHA1: mystery}, {ArtifactID: "guess"}},
			wantErr: "query 1: the query",
		},
		{
			name:    "a digest that is not hex",
			queries: []scanner.JavaQuery{{SHA1: "not-hex"}},
			wantErr: "query 0: the digest of the archive is not hex",
		},
		{
			name:    "an index that is missing",
			index:   filepath.Join(t.TempDir(), "none"),
			queries: []scanner.JavaQuery{{SHA1: mystery}},
			wantErr: "the index of Java archives is missing",
		},
		{
			name:    "a context that has ended",
			ctx:     cancelled,
			queries: []scanner.JavaQuery{{SHA1: mystery}},
			wantErr: "context canceled",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{})
			if tt.ctx == nil {
				tt.ctx = ctx
			}
			if tt.index == "" {
				tt.index = index
			}

			answers, err := engine.LookupJava(tt.ctx, tt.index, tt.queries)

			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				g.Expect(answers).To(BeNil())
				g.Expect(tt.index).To(Or(Equal(index), Not(BeADirectory())))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(answers).To(Equal(tt.want))
		})
	}
}

// A build of the index is a file that a mirror serves. A row with a
// group, a name or a version that is longer than any of Trivy's index is
// no answer, and neither is a longer one of the question.
func TestLookupJava_LongValues(t *testing.T) {
	long := strings.Repeat("x", maxJavaField+1)
	longest := strings.Repeat("g", maxJavaField)
	jar := func(group, name, version string) javatypes.Index {
		return javatypes.Index{
			GroupID: group, ArtifactID: name, Version: version,
			SHA1: textDigest(group + name + version), ArchiveType: javatypes.JarType,
		}
	}
	digest := func(group, name, version string) string {
		return hex.EncodeToString(textDigest(group + name + version))
	}
	dir := t.TempDir()
	writeJavaIndexOf(t, dir, metadataTime, []javatypes.Index{
		jar(long, "long-group", "1.0"),
		jar("org.long", long, "1.0"),
		jar("org.long", "long-version", long),
		jar(longest, "longest", "1.0"),
		// The group with the long name has the most archives of the name.
		jar(long, "shared", "1.0"),
		jar(long, "shared", "1.1"),
		jar("org.short", "shared", "1.0"),
		// No other group publishes it.
		jar(long, "alone", "1.0"),
	})

	tests := []struct {
		name  string
		query scanner.JavaQuery
		want  scanner.JavaAnswer
	}{
		{
			name:  "by digest, a row with a long group",
			query: scanner.JavaQuery{SHA1: digest(long, "long-group", "1.0")},
		},
		{
			name:  "by digest, a row with a long name",
			query: scanner.JavaQuery{SHA1: digest("org.long", long, "1.0")},
		},
		{
			name:  "by digest, a row with a long version",
			query: scanner.JavaQuery{SHA1: digest("org.long", "long-version", long)},
		},
		{
			name:  "by digest, a row with a group of the limit",
			query: scanner.JavaQuery{SHA1: digest(longest, "longest", "1.0")},
			want:  scanner.JavaAnswer{Found: true, GroupID: longest, ArtifactID: "longest", Version: "1.0"},
		},
		{
			name:  "by group and name, a long group",
			query: scanner.JavaQuery{GroupID: long, ArtifactID: "long-group"},
		},
		{
			name:  "by group and name, a long name",
			query: scanner.JavaQuery{GroupID: "org.long", ArtifactID: long},
		},
		{
			name:  "by group and name, a group of the limit",
			query: scanner.JavaQuery{GroupID: longest, ArtifactID: "longest"},
			want:  scanner.JavaAnswer{Found: true, GroupID: longest, ArtifactID: "longest"},
		},
		{
			name:  "the group by name and version, a long version",
			query: scanner.JavaQuery{ArtifactID: "long-version", Version: long},
		},
		{
			name:  "the group by name and version, a long name",
			query: scanner.JavaQuery{ArtifactID: long, Version: "1.0"},
		},
		{
			// The rows of the long group are not counted.
			name:  "the group by name and version, a long group and another",
			query: scanner.JavaQuery{ArtifactID: "shared", Version: "1.0"},
			want:  scanner.JavaAnswer{Found: true, GroupID: "org.short", ArtifactID: "shared", Version: "1.0"},
		},
		{
			name:  "the group by name and version, a long group alone",
			query: scanner.JavaQuery{ArtifactID: "alone", Version: "1.0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{})

			answers, err := engine.LookupJava(ctx, dir, []scanner.JavaQuery{tt.query})

			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(answers).To(Equal([]scanner.JavaAnswer{tt.want}))
		})
	}
}

// The question for the group of an archive counts maxJavaGroupRows rows
// and no more, however many an index holds for the name. The rows are
// read group by group: the first group has fewer rows than the second,
// and more of the rows that are counted.
func TestLookupJava_GroupRows(t *testing.T) {
	g := NewWithT(t)
	first, second := maxJavaGroupRows*6/10, maxJavaGroupRows*7/10
	entries := make([]javatypes.Index, 0, first+second)
	for group, versions := range map[string]int{"org.first": first, "org.second": second} {
		for i := range versions {
			version := fmt.Sprintf("1.%d", i)
			entries = append(entries, javatypes.Index{
				GroupID: group, ArtifactID: "many", Version: version,
				SHA1: textDigest(group + version), ArchiveType: javatypes.JarType,
			})
		}
	}
	dir := t.TempDir()
	writeJavaIndexOf(t, dir, metadataTime, entries)
	engine := newEngine(t, Options{})

	answers, err := engine.LookupJava(ctx, dir, []scanner.JavaQuery{{ArtifactID: "many", Version: "1.0"}})

	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(answers).To(Equal([]scanner.JavaAnswer{
		{Found: true, GroupID: "org.first", ArtifactID: "many", Version: "1.0"},
	}))
}

// The answers are the ones of trivy-java-db's own functions, which the
// engine does not use, and of what Trivy's client makes of them
// (pkg/javadb): the statements are copied from trivy-java-db, and this
// test fails when an upgrade changes them or the tables.
func TestLookupJava_AsTrivy(t *testing.T) {
	dir := t.TempDir()
	writeJavaIndex(t, dir, metadataTime)
	entries := javaIndexEntries(t)
	reference, err := javaindex.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reference.Close()
	engine := newEngine(t, Options{})
	lookup := func(g Gomega, query scanner.JavaQuery) scanner.JavaAnswer {
		answers, err := engine.LookupJava(ctx, dir, []scanner.JavaQuery{query})
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(answers).To(HaveLen(1))
		return answers[0]
	}

	t.Run("by digest", func(t *testing.T) {
		g := NewWithT(t)
		digests := make([]string, 0, 1+len(entries))
		digests = append(digests, sha1Of([]byte("no such archive")))
		for _, entry := range entries {
			digests = append(digests, hex.EncodeToString(entry.SHA1))
		}
		for _, digest := range digests {
			want, err := reference.SelectIndexBySha1(digest)
			g.Expect(err).ToNot(HaveOccurred())

			got := lookup(g, scanner.JavaQuery{SHA1: digest})

			// Trivy's client takes an index without a name as not found.
			g.Expect(got.Found).To(Equal(want.ArtifactID != ""), digest)
			g.Expect(got.GroupID).To(Equal(want.GroupID))
			g.Expect(got.ArtifactID).To(Equal(want.ArtifactID))
			g.Expect(got.Version).To(Equal(want.Version))
		}
	})

	t.Run("by group and name", func(t *testing.T) {
		g := NewWithT(t)
		names := make([][2]string, 0, 2+len(entries))
		names = append(names, [2]string{"com.acme", "none"}, [2]string{"org.none", "manifested"})
		for _, entry := range entries {
			names = append(names, [2]string{entry.GroupID, entry.ArtifactID})
		}
		for _, name := range names {
			want, err := reference.SelectIndexByArtifactIDAndGroupID(name[1], name[0])
			g.Expect(err).ToNot(HaveOccurred())

			got := lookup(g, scanner.JavaQuery{GroupID: name[0], ArtifactID: name[1]})

			g.Expect(got.Found).To(Equal(want.ArtifactID != ""), name[0]+":"+name[1])
			g.Expect(got.GroupID).To(Equal(want.GroupID))
			g.Expect(got.ArtifactID).To(Equal(want.ArtifactID))
		}
	})

	t.Run("the group by name and version", func(t *testing.T) {
		g := NewWithT(t)
		names := make([][2]string, 0, 2+len(entries))
		names = append(names, [2]string{"none", "1.0"}, [2]string{"guess", "9.9.9"})
		for _, entry := range entries {
			names = append(names, [2]string{entry.ArtifactID, entry.Version})
		}
		for _, name := range names {
			rows, err := reference.SelectIndexesByArtifactIDAndFileType(name[0], name[1], javatypes.JarType)
			g.Expect(err).ToNot(HaveOccurred())
			// As Trivy's client: the group with the most rows, and any
			// of them when several have as many.
			counts := map[string]int{}
			most := 0
			for _, row := range rows {
				counts[row.GroupID]++
				most = max(most, counts[row.GroupID])
			}

			got := lookup(g, scanner.JavaQuery{ArtifactID: name[0], Version: name[1]})

			g.Expect(got.Found).To(Equal(len(rows) > 0), name[0]+"@"+name[1])
			if !got.Found {
				g.Expect(got).To(Equal(scanner.JavaAnswer{}))
				continue
			}
			g.Expect(counts).To(HaveKeyWithValue(got.GroupID, most), name[0]+"@"+name[1])
			g.Expect(got.ArtifactID).To(Equal(name[0]))
			g.Expect(got.Version).To(Equal(name[1]))
			// Of the groups with as many, the first in the alphabet.
			for group, count := range counts {
				if count == most {
					g.Expect(got.GroupID <= group).To(BeTrue())
				}
			}
		}
	})
}

// Every lookup opens the index for itself, so lookups run at the same
// time, on one build and on two. The two builds know one archive under
// two names: each lookup is answered from the build it names.
func TestLookupJava_Concurrent(t *testing.T) {
	g := NewWithT(t)
	engine := newEngine(t, Options{})
	mystery := javaArchives(t)[digestJarPath]
	indexes := []string{t.TempDir(), t.TempDir()}
	writeJavaIndex(t, indexes[0], metadataTime)
	writeJavaIndexOf(t, indexes[1], metadataTime, []javatypes.Index{
		{GroupID: "org.renamed", ArtifactID: "renamed", Version: "9.9.9", SHA1: textDigest(string(mystery)), ArchiveType: javatypes.JarType},
		{GroupID: "jstl", ArtifactID: "jstl", Version: "1.2", SHA1: textDigest("jstl-jstl-1.2"), ArchiveType: javatypes.JarType},
	})
	queries := []scanner.JavaQuery{
		{SHA1: sha1Of(mystery)},
		{ArtifactID: "jstl", Version: "1.2"},
		{GroupID: "com.acme", ArtifactID: "manifested"},
	}
	want := [][]scanner.JavaAnswer{
		{
			{Found: true, GroupID: "org.example", ArtifactID: "looked-up", Version: "2.0.0"},
			{Found: true, GroupID: "javax.servlet", ArtifactID: "jstl", Version: "1.2"},
			{Found: true, GroupID: "com.acme", ArtifactID: "manifested"},
		},
		{
			{Found: true, GroupID: "org.renamed", ArtifactID: "renamed", Version: "9.9.9"},
			{Found: true, GroupID: "jstl", ArtifactID: "jstl", Version: "1.2"},
			{},
		},
	}

	var wg sync.WaitGroup
	results := make([][]scanner.JavaAnswer, 32)
	errs := make([]error, len(results))
	for i := range results {
		wg.Go(func() {
			results[i], errs[i] = engine.LookupJava(ctx, indexes[i%len(indexes)], queries)
		})
	}
	wg.Wait()

	for i := range results {
		g.Expect(errs[i]).ToNot(HaveOccurred())
		g.Expect(results[i]).To(Equal(want[i%len(indexes)]))
	}
}
