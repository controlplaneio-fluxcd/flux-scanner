// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package fake_test

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

const (
	valkey = "docker.io/valkey/valkey@sha256:1789cb9924bd0f2b8f1a4c8f4c1e3c1f6e0d6a3a4c1a2b3c4d5e6f708192a3b4"
	nubis  = "ghcr.io/nubis-weather/nubis@sha256:88a0bd7f3e80aa11bb22cc33dd44ee55ff66778899aabbccddeeff0011223344"
)

func TestEngine(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	engine := fake.JavaEngine{Engine: fake.NewEngine(t.TempDir())}
	database := engine.Database()
	built := time.Now()
	g.Expect(engine.PublishDatabase("../db", built)).ToNot(Succeed())
	g.Expect(engine.PublishDatabase("db-1", built)).To(Succeed())
	dbDir := t.TempDir()
	g.Expect(database.Download(ctx, "db-0", dbDir, math.MaxInt64)).ToNot(Succeed())
	failed := errors.New("download interrupted")
	engine.FakeDatabase().FailDownload(failed)
	g.Expect(database.Download(ctx, "db-1", dbDir, math.MaxInt64)).To(MatchError(failed))
	_, err := database.Check(ctx, dbDir)
	g.Expect(err).To(MatchError(ContainSubstring("is damaged")), "a download that breaks off leaves half a build")
	g.Expect(os.WriteFile(filepath.Join(dbDir, "database.json"), []byte(`{}`), 0o644)).To(Succeed())
	_, err = database.Check(ctx, dbDir)
	g.Expect(err).To(MatchError(ContainSubstring("has no build time")))

	jackson := scanner.JavaAnswer{GroupID: "com.fasterxml.jackson.core", ArtifactID: "jackson-databind", Version: "2.21.0"}
	g.Expect(engine.PublishJavaIndex("java-1", built, map[string]scanner.JavaAnswer{fake.JarSHA1(valkey): jackson})).To(Succeed())
	indexDir := t.TempDir()
	_, err = engine.LookupJava(ctx, indexDir, nil)
	g.Expect(err).To(MatchError(os.ErrNotExist))
	g.Expect(engine.JavaIndex().Download(ctx, "java-1", indexDir, math.MaxInt64)).To(Succeed())

	found := jackson
	found.Found = true
	for _, tt := range []struct {
		query scanner.JavaQuery
		want  scanner.JavaAnswer
	}{
		{query: scanner.JavaQuery{SHA1: fake.JarSHA1(valkey)}, want: found},
		{query: scanner.JavaQuery{SHA1: fake.JarSHA1(nubis)}},
		{query: scanner.JavaQuery{ArtifactID: jackson.ArtifactID, Version: jackson.Version}, want: found},
		{query: scanner.JavaQuery{ArtifactID: jackson.ArtifactID, Version: "2.9.0"}},
		{query: scanner.JavaQuery{GroupID: jackson.GroupID, ArtifactID: jackson.ArtifactID},
			want: scanner.JavaAnswer{Found: true, GroupID: jackson.GroupID, ArtifactID: jackson.ArtifactID}},
		{query: scanner.JavaQuery{GroupID: "org.example", ArtifactID: jackson.ArtifactID}},
		{query: scanner.JavaQuery{}},
	} {
		answers, err := engine.LookupJava(ctx, indexDir, []scanner.JavaQuery{tt.query})
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(answers).To(Equal([]scanner.JavaAnswer{tt.want}), "query: %+v", tt.query)
	}

	// A Job asks about the archive of its image, and the SBOM has the
	// package when the index knows it.
	lookups := 0
	req := scanner.SBOMRequest{
		Image:    valkey,
		Platform: scanner.Platform{OS: "linux", Arch: "arm64"},
		Output:   filepath.Join(t.TempDir(), "sbom.json"),
		JavaLookup: func(ctx context.Context, queries []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
			lookups++
			return engine.LookupJava(ctx, indexDir, queries)
		},
	}
	g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())
	g.Expect(lookups).To(Equal(1), "one batch")
	g.Expect(os.ReadFile(req.Output)).To(ContainSubstring("pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.21.0"))

	req.Image = nubis
	g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())
	g.Expect(os.ReadFile(req.Output)).ToNot(ContainSubstring("pkg:maven"))

	// A lookup that fails must fail the SBOM, not make it without the
	// Java packages.
	req.JavaLookup = func(context.Context, []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
		return nil, errors.New("connection refused")
	}
	g.Expect(engine.CreateSBOM(ctx, req)).To(MatchError("java lookup failed: connection refused"))
}
