// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/aquasecurity/trivy/pkg/dependency/parser/java/jar"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer/language"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/parallel"
	xio "github.com/aquasecurity/trivy/pkg/x/io"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// typeJar is the type of the analyzer of Java archives of this
	// program. Trivy ends the process when a second analyzer is
	// registered under the type of its own, so this one has another
	// type and Trivy's is switched off.
	typeJar analyzer.Type = "flux-jar"

	// jarAnalyzerVersion is the version of the analyzer, which is part
	// of the key of Trivy's layer cache.
	jarAnalyzerVersion = 1
)

// jarExtensions are the extensions of the files that the analyzer reads,
// as Trivy's own does.
var jarExtensions = []string{".jar", ".war", ".ear", ".par"}

// errNoJavaLookup is the error of an SBOM of an image with a Java archive
// that needs a lookup, when the request has no lookup function.
var errNoJavaLookup = errors.New("the image has Java archives that need a lookup in the Java index, " +
	"and the request has no lookup function")

// JavaLookupFunc answers one batch of questions about Java archives,
// as the JavaLookup function of an SBOM request does.
type JavaLookupFunc func(ctx context.Context, queries []scanner.JavaQuery) ([]scanner.JavaAnswer, error)

// javaLookupKey is the key of the lookup function in a context.
type javaLookupKey struct{}

// withJavaLookup returns a context that carries the lookup function of a
// request to the analyzer of Java archives. Trivy creates its analyzers
// itself and gives them nothing of ours but the context.
func withJavaLookup(ctx context.Context, lookup JavaLookupFunc) context.Context {
	if lookup == nil {
		return ctx
	}
	return context.WithValue(ctx, javaLookupKey{}, lookup)
}

// registerJarOnce makes the registration happen once for the process.
var registerJarOnce sync.Once

// registerJarAnalyzer registers the analyzer of Java archives with Trivy.
func registerJarAnalyzer() {
	registerJarOnce.Do(func() {
		analyzer.RegisterPostAnalyzer(typeJar, func(options analyzer.AnalyzerOptions) (analyzer.PostAnalyzer, error) {
			return &jarAnalyzer{
				parallel:          options.Parallel,
				licenseConfidence: options.LicenseScannerOption.ClassifierConfidenceLevel,
			}, nil
		})
	})
}

// jarAnalyzer reads the Java archives of one layer of an image. It is
// Trivy's own analyzer (pkg/fanal/analyzer/language/java/jar) with
// another source of answers: Trivy's opens a Java index on the local
// disk, which it downloads when it is missing. This one asks the lookup
// function of the request, and never the disk or the network.
//
// Trivy's parser asks one question at a time, and it drops an error of
// its client, so a failed lookup would give an SBOM without the archive
// and no error. The analyzer therefore runs the parser twice. The first
// run answers "not found" to everything, which makes the parser ask
// every question it can ask, and records the questions. They are sent as
// one batch, and the second run answers from what came back. An error of
// the batch is the error of the analyzer, which fails the image.
type jarAnalyzer struct {
	parallel          int
	licenseConfidence float64
}

// PostAnalyze reads the Java archives of a layer and returns their
// packages.
func (a *jarAnalyzer) PostAnalyze(ctx context.Context, input analyzer.PostAnalysisInput) (*analyzer.AnalysisResult, error) {
	recorder := &recordingClient{asked: make(map[scanner.JavaQuery]struct{})}
	apps, err := a.parse(ctx, input, recorder)
	if err != nil {
		return nil, err
	}
	queries := recorder.queries()
	if len(queries) == 0 {
		// Every archive says what it is: there is nothing to look up.
		return &analyzer.AnalysisResult{Applications: apps}, nil
	}

	lookup, _ := ctx.Value(javaLookupKey{}).(JavaLookupFunc)
	if lookup == nil {
		return nil, errNoJavaLookup
	}
	answers, err := lookup(ctx, queries)
	if err != nil {
		return nil, fmt.Errorf("the lookup of %d Java archives failed: %w", len(queries), err)
	}
	if len(answers) != len(queries) {
		return nil, fmt.Errorf("the lookup of Java archives gave %d answers to %d queries", len(answers), len(queries))
	}
	if !slices.ContainsFunc(answers, func(answer scanner.JavaAnswer) bool { return answer.Found }) {
		// The index knows none of them, which is what the first run
		// assumed: its result stands.
		return &analyzer.AnalysisResult{Applications: apps}, nil
	}

	client := &answeringClient{answers: make(map[scanner.JavaQuery]scanner.JavaAnswer, len(queries))}
	for i, query := range queries {
		client.answers[query] = answers[i]
	}
	apps, err = a.parse(ctx, input, client)
	if err != nil {
		return nil, err
	}
	if err := client.err(); err != nil {
		return nil, err
	}
	return &analyzer.AnalysisResult{Applications: apps}, nil
}

// parse runs Trivy's parser on every archive of the layer, with a client
// that answers its questions.
func (a *jarAnalyzer) parse(ctx context.Context, input analyzer.PostAnalysisInput, client jar.Client) ([]ftypes.Application, error) {
	onFile := func(path string, info fs.FileInfo, r xio.ReadSeekerAt) (*ftypes.Application, error) {
		parser := jar.NewParser(client,
			jar.WithSize(info.Size()),
			jar.WithFilePath(path),
			jar.WithChecksum(input.Options.FileChecksum),
			jar.WithLicenseClassifierConfidenceLevel(a.licenseConfidence))
		// The parser sets the digest of every archive, nested ones too.
		return language.ParsePackage(ctx, ftypes.Jar, path, r, parser, false)
	}
	var apps []ftypes.Application
	onResult := func(app *ftypes.Application) error {
		if app != nil {
			apps = append(apps, *app)
		}
		return nil
	}
	if err := parallel.WalkDir(ctx, input.FS, ".", a.parallel, onFile, onResult); err != nil {
		return nil, fmt.Errorf("failed to read the Java archives: %w", err)
	}
	return apps, nil
}

// Required says whether a file is a Java archive.
func (a *jarAnalyzer) Required(filePath string, _ os.FileInfo) bool {
	extension := filepath.Ext(filePath)
	return slices.ContainsFunc(jarExtensions, func(required string) bool {
		return strings.EqualFold(extension, required)
	})
}

// Type returns the type of the analyzer.
func (a *jarAnalyzer) Type() analyzer.Type {
	return typeJar
}

// Version returns the version of the analyzer.
func (a *jarAnalyzer) Version() int {
	return jarAnalyzerVersion
}

// existsQuery is the question whether the index knows an archive.
func existsQuery(groupID, artifactID string) scanner.JavaQuery {
	return scanner.JavaQuery{GroupID: groupID, ArtifactID: artifactID}
}

// sha1Query is the question which archive a file is.
func sha1Query(sha1 string) scanner.JavaQuery {
	return scanner.JavaQuery{SHA1: sha1}
}

// groupQuery is the question for the group of an archive.
func groupQuery(artifactID, version string) scanner.JavaQuery {
	return scanner.JavaQuery{ArtifactID: artifactID, Version: version}
}

// recordingClient is the client of the first run of the parser. It
// answers "not found" to every question and records the question.
type recordingClient struct {
	mu    sync.Mutex
	asked map[scanner.JavaQuery]struct{}
	order []scanner.JavaQuery
}

// record keeps a question that was not asked before.
func (c *recordingClient) record(query scanner.JavaQuery) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.asked[query]; ok {
		return
	}
	c.asked[query] = struct{}{}
	c.order = append(c.order, query)
}

// queries returns the questions, each once.
func (c *recordingClient) queries() []scanner.JavaQuery {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.order)
}

// Exists records the question whether the index knows an archive.
func (c *recordingClient) Exists(groupID, artifactID string) (bool, error) {
	c.record(existsQuery(groupID, artifactID))
	return false, nil
}

// SearchBySHA1 records the question which archive a file is.
func (c *recordingClient) SearchBySHA1(sha1 string) (jar.Properties, error) {
	c.record(sha1Query(sha1))
	return jar.Properties{}, jar.ArtifactNotFoundErr
}

// SearchByArtifactID records the question for the group of an archive.
func (c *recordingClient) SearchByArtifactID(artifactID, version string) (string, error) {
	c.record(groupQuery(artifactID, version))
	return "", jar.ArtifactNotFoundErr
}

// answeringClient is the client of the second run of the parser. It
// answers from the answers of the batch.
type answeringClient struct {
	answers map[scanner.JavaQuery]scanner.JavaAnswer

	mu      sync.Mutex
	missing []scanner.JavaQuery
}

// answer returns the answer to a question. A question that the first run
// did not ask has no answer: it is kept, and fails the analyzer.
func (c *answeringClient) answer(query scanner.JavaQuery) scanner.JavaAnswer {
	answer, ok := c.answers[query]
	if !ok {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.missing = append(c.missing, query)
	}
	return answer
}

// err returns an error when the parser asked a question in its second run
// that it did not ask in its first.
func (c *answeringClient) err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.missing) == 0 {
		return nil
	}
	return fmt.Errorf("%d questions about Java archives were not part of the lookup, the first is %+v",
		len(c.missing), c.missing[0])
}

// Exists says whether the index knows an archive.
func (c *answeringClient) Exists(groupID, artifactID string) (bool, error) {
	return c.answer(existsQuery(groupID, artifactID)).Found, nil
}

// SearchBySHA1 says which archive a file is.
func (c *answeringClient) SearchBySHA1(sha1 string) (jar.Properties, error) {
	answer := c.answer(sha1Query(sha1))
	if !answer.Found {
		return jar.Properties{}, jar.ArtifactNotFoundErr
	}
	return jar.Properties{GroupID: answer.GroupID, ArtifactID: answer.ArtifactID, Version: answer.Version}, nil
}

// SearchByArtifactID returns the group of an archive.
func (c *answeringClient) SearchByArtifactID(artifactID, version string) (string, error) {
	answer := c.answer(groupQuery(artifactID, version))
	if !answer.Found {
		return "", jar.ArtifactNotFoundErr
	}
	return answer.GroupID, nil
}
