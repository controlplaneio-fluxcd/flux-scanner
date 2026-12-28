// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquasecurity/trivy/pkg/dependency/parser/java/jar"
	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// lookups is the lookup function of a request that answers from the test
// index of Java archives, as the scanner does, and keeps the batches.
type lookups struct {
	engine *Engine
	index  string

	mu      sync.Mutex
	batches [][]scanner.JavaQuery
}

// newLookups writes the test index and returns the lookups that answer
// from it.
func newLookups(t *testing.T, engine *Engine) *lookups {
	t.Helper()
	index := t.TempDir()
	writeJavaIndex(t, index, time.Now())
	return &lookups{engine: engine, index: index}
}

// lookup answers one batch from the index.
func (l *lookups) lookup(ctx context.Context, queries []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
	l.mu.Lock()
	l.batches = append(l.batches, queries)
	l.mu.Unlock()
	return l.engine.LookupJava(ctx, l.index, queries)
}

// mavenOf returns the package URLs of the Java archives of an SBOM.
func mavenOf(t *testing.T, path string) []string {
	t.Helper()
	return slices.DeleteFunc(purlsOf(t, path), func(purl string) bool {
		return !strings.HasPrefix(purl, "pkg:maven/")
	})
}

func TestCreateSBOM_JavaArchives(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	image := registry.push(t, "java", javaImage(t))
	archives := javaArchives(t)
	engine := newEngine(t, Options{})
	index := newLookups(t, engine)
	req := newRequest(t, image, linuxAMD64)
	req.JavaLookup = index.lookup

	g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())

	// One batch per layer, with every question that Trivy's parser can
	// ask about the archives of that layer, each once: the parser runs
	// twice and the second run is answered from the batch.
	g.Expect(index.batches).To(ConsistOf(
		ConsistOf(
			scanner.JavaQuery{SHA1: sha1Of(archives[digestJarPath])},
		),
		ConsistOf(
			scanner.JavaQuery{SHA1: sha1Of(archives[nameJarPath])},
			scanner.JavaQuery{ArtifactID: "guess", Version: "3.1.0"},
			scanner.JavaQuery{GroupID: "com.acme", ArtifactID: "manifested"},
			scanner.JavaQuery{SHA1: sha1Of(archives[manifestJarPath])},
			scanner.JavaQuery{SHA1: sha1Of(archives[unknownJarPath])},
		),
	))
	// The answers are in the SBOM: all but the first are told by the index.
	g.Expect(mavenOf(t, req.Output)).To(Equal([]string{
		"pkg:maven/com.acme/manifested@4.0.0",
		"pkg:maven/com.example/flux-lib@1.0.0",
		"pkg:maven/org.example/looked-up@2.0.0",
		"pkg:maven/org.guess/guess@3.1.0",
	}))
}

func TestCreateSBOM_JavaLookupFailures(t *testing.T) {
	registry := newRegistry(t)
	image := registry.push(t, "java", javaImage(t))
	archives := javaArchives(t)
	selfDescribed := registry.push(t, "java-pom", newImage(t, linuxAMD64,
		newLayer(t, file{pomJarPath, archives[pomJarPath]})))
	errLookup := errors.New("the scanner is away")

	tests := []struct {
		name    string
		image   string
		lookup  JavaLookupFunc
		want    []string
		wantErr string
	}{
		{
			name:  "a lookup that fails",
			image: image,
			lookup: func(context.Context, []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
				return nil, errLookup
			},
			wantErr: errLookup.Error(),
		},
		{
			name:    "no lookup function",
			image:   image,
			wantErr: errNoJavaLookup.Error(),
		},
		{
			name:  "fewer answers than queries",
			image: image,
			lookup: func(context.Context, []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
				return []scanner.JavaAnswer{}, nil
			},
			wantErr: "gave 0 answers to",
		},
		{
			name:  "no lookup function and archives that need none",
			image: selfDescribed,
			want:  []string{"pkg:maven/com.example/flux-lib@1.0.0"},
		},
		{
			name:  "an index that knows none of the archives",
			image: image,
			lookup: func(_ context.Context, queries []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
				return make([]scanner.JavaAnswer, len(queries)), nil
			},
			want: []string{"pkg:maven/com.example/flux-lib@1.0.0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{})
			req := newRequest(t, tt.image, linuxAMD64)
			req.JavaLookup = tt.lookup

			err := engine.CreateSBOM(ctx, req)

			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				expectNothingLeft(g, req)
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(mavenOf(t, req.Output)).To(Equal(tt.want))
		})
	}
}

func TestJarAnalyzer_Required(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{path: "app/lib/a.jar", want: true},
		{path: "app/a.WAR", want: true},
		{path: "app/a.ear", want: true},
		{path: "app/a.par", want: true},
		{path: "app/a.zip", want: false},
		{path: "app/jar", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			g := NewWithT(t)
			analyzer := &jarAnalyzer{}

			g.Expect(analyzer.Required(tt.path, nil)).To(Equal(tt.want))
			g.Expect(analyzer.Type()).To(Equal(typeJar))
			g.Expect(analyzer.Version()).To(Equal(jarAnalyzerVersion))
		})
	}
}

func TestRecordingClient(t *testing.T) {
	g := NewWithT(t)
	client := &recordingClient{asked: make(map[scanner.JavaQuery]struct{})}

	for range 2 {
		found, err := client.Exists("com.acme", "manifested")
		g.Expect(found).To(BeFalse())
		g.Expect(err).ToNot(HaveOccurred())
		_, err = client.SearchBySHA1("0a")
		g.Expect(err).To(MatchError(jar.ArtifactNotFoundErr))
		_, err = client.SearchByArtifactID("guess", "3.1.0")
		g.Expect(err).To(MatchError(jar.ArtifactNotFoundErr))
	}

	g.Expect(client.queries()).To(Equal([]scanner.JavaQuery{
		{GroupID: "com.acme", ArtifactID: "manifested"},
		{SHA1: "0a"},
		{ArtifactID: "guess", Version: "3.1.0"},
	}))
}

func TestAnsweringClient(t *testing.T) {
	g := NewWithT(t)
	client := &answeringClient{answers: map[scanner.JavaQuery]scanner.JavaAnswer{
		{GroupID: "com.acme", ArtifactID: "manifested"}: {Found: true, GroupID: "com.acme", ArtifactID: "manifested"},
		{GroupID: "com.acme", ArtifactID: "none"}:       {},
		{SHA1: "0a"}:                            {Found: true, GroupID: "org.example", ArtifactID: "looked-up", Version: "2.0.0"},
		{SHA1: "0b"}:                            {},
		{ArtifactID: "guess", Version: "3.1.0"}: {Found: true, GroupID: "org.guess", ArtifactID: "guess", Version: "3.1.0"},
		{ArtifactID: "guess", Version: "9"}:     {},
	}}

	g.Expect(client.Exists("com.acme", "manifested")).To(BeTrue())
	g.Expect(client.Exists("com.acme", "none")).To(BeFalse())
	g.Expect(client.SearchBySHA1("0a")).To(Equal(jar.Properties{GroupID: "org.example", ArtifactID: "looked-up", Version: "2.0.0"}))
	_, err := client.SearchBySHA1("0b")
	g.Expect(err).To(MatchError(jar.ArtifactNotFoundErr))
	g.Expect(client.SearchByArtifactID("guess", "3.1.0")).To(Equal("org.guess"))
	_, err = client.SearchByArtifactID("guess", "9")
	g.Expect(err).To(MatchError(jar.ArtifactNotFoundErr))
	g.Expect(client.err()).ToNot(HaveOccurred())

	// A question that was not part of the batch has no answer.
	_, err = client.SearchBySHA1("0c")
	g.Expect(err).To(MatchError(jar.ArtifactNotFoundErr))
	g.Expect(client.err()).To(MatchError(ContainSubstring("1 questions about Java archives were not part of the lookup")))
}
